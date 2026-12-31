/**
 * V3-specific file operations for the mjksig CLI.
 *
 * This module deliberately handles only V3 single-file workflows. Batch maps,
 * TSA tokens, sessions, archive revisions, and anchors remain explicit V1/V2
 * workflows until those protocol schemas are implemented.
 */
import { extname } from "node:path";
import type { KeyId } from "@majikah/majik-key";
import { MajikSignatureEmbedV3 } from "../protocol/v3/embed.js";
import { MajikSignatureEnvelopeV3 } from "../protocol/v3/envelope.js";
import { MajikSignatureRecordV3 } from "../protocol/v3/signature.js";
import { SignatureValidator } from "../core/signature/validator.js";
import { DEFAULT_SIGNATURE_ALGORITHMS, resolveSignatureAlgorithms } from "../core/signature/index.js";
import type { ExpectedSignerV3, EnvelopePolicyOptionsV3 } from "../protocol/v3/types.js";
import type { CliResult, InspectCliOptions, SealCliOptions, SignCliOptions, VerifyCliOptions } from "./types.js";
import {
  getPathKind,
  mimeTypeForPath,
  outputPathForDetachedFile,
  readBlob,
  readJsonFile,
  resolveCliPath,
  writeBlob,
} from "./io.js";
import { loadMajikKey, loadSigningKey, lockKey } from "./key.js";

function makeResult(
  command: string,
  fields: Record<string, unknown>,
  ok: boolean,
  message: string,
): CliResult {
  return { ok, command, message, ...fields };
}

function errorMessage(error: unknown): string {
  return error instanceof Error ? error.message : String(error);
}

function assertV3FileOperation(
  kind: "file" | "directory",
  options: SignCliOptions | VerifyCliOptions,
): void {
  if (kind !== "file") {
    throw new Error(
      "V3 CLI currently supports one file per operation. Use --v2 for folder, MJKSMAP, and batch workflows.",
    );
  }
  if ("mode" in options &&
      (options.mode === "map" || options.mode === "cosign-map" ||
       options.bundle || options.continueOnError || options.tsaTokenPath)) {
    throw new Error(
      "V3 CLI supports embedded and detached single-file workflows only. Use --v2 for MJKSMAP, bundles, batch continuation, and TSA workflows.",
    );
  }
  if ("mapPath" in options && options.mapPath) {
    throw new Error("V3 does not define an MJKSMAP schema. Use --v2 for --map verification.");
  }
  if ("order" in options && (options.order.length > 0 || options.strict)) {
    throw new Error("Signing-order verification is a V1/V2 workflow. Use --v2 for --order.");
  }
}

function canonicalFingerprint(value: unknown, field: string): string {
  if (typeof value !== "string") {
    throw new TypeError(`${field} must be a canonical Base64 32-byte fingerprint`);
  }
  const decoded = Buffer.from(value, "base64");
  if (decoded.byteLength !== 32 || decoded.toString("base64") !== value) {
    throw new TypeError(`${field} must be a canonical Base64 32-byte fingerprint`);
  }
  return value;
}

/** Load and validate a public-key-only ExpectedSignerV3 JSON descriptor. */
async function loadTrustedSignerDescriptorV3(path: string): Promise<ExpectedSignerV3> {
  const value = await readJsonFile<unknown>(resolveCliPath(path));
  if (typeof value !== "object" || value === null || Array.isArray(value)) {
    throw new TypeError(`Trusted signer descriptor "${path}" must be a JSON object.`);
  }
  const descriptor = value as Record<string, unknown>;
  if (Object.keys(descriptor).some((key) => key !== "signerId" && key !== "keys")) {
    throw new TypeError(`Trusted signer descriptor "${path}" may contain only signerId and keys.`);
  }
  const signerId = canonicalFingerprint(descriptor.signerId, "signerId");
  if (!Array.isArray(descriptor.keys) || descriptor.keys.length === 0 || descriptor.keys.length > 32) {
    throw new TypeError(`Trusted signer descriptor "${path}" must contain between 1 and 32 public keys.`);
  }
  const seen = new Set<string>();
  const keys = descriptor.keys.map((entry, index) => {
    if (typeof entry !== "object" || entry === null || Array.isArray(entry)) {
      throw new TypeError(`Trusted signer descriptor "${path}" has an invalid keys[${index}] entry.`);
    }
    const key = entry as Record<string, unknown>;
    if (
      Object.keys(key).some((field) => field !== "id" && field !== "publicKey") ||
      typeof key.id !== "string" ||
      typeof key.publicKey !== "string" ||
      key.publicKey.length === 0 ||
      seen.has(key.id)
    ) {
      throw new TypeError(`Trusted signer descriptor "${path}" has an invalid or duplicate keys[${index}] entry.`);
    }
    const decoded = Buffer.from(key.publicKey, "base64");
    if (decoded.length === 0 || decoded.toString("base64") !== key.publicKey) {
      throw new TypeError(`Trusted signer descriptor "${path}" contains non-canonical Base64 public-key data.`);
    }
    SignatureValidator.validatePublicKey(key.id, key.publicKey, `trustedSigner.keys[${index}].publicKey`);
    seen.add(key.id);
    return { id: key.id as KeyId, publicKey: key.publicKey };
  });
  resolveSignatureAlgorithms(keys.map((entry) => entry.id));
  return { signerId: signerId as ExpectedSignerV3["signerId"], keys };
}

async function buildExpectedSignersV3(
  primaryKey: Awaited<ReturnType<typeof loadMajikKey>>,
  additionalKeyPaths: readonly string[],
  algorithms: readonly KeyId[],
): Promise<ExpectedSignerV3[]> {
  const additional = await Promise.all(additionalKeyPaths.map((path) => loadMajikKey(path)));
  const byId = new Map<string, ExpectedSignerV3>();
  for (const key of [primaryKey, ...additional]) {
    const expected = MajikSignatureRecordV3.expectedSignerFromKey(key, algorithms);
    const previous = byId.get(expected.signerId);
    if (previous && JSON.stringify(previous) !== JSON.stringify(expected)) {
      throw new TypeError(`Conflicting public-key descriptors for signer ${expected.signerId}`);
    }
    byId.set(expected.signerId, expected);
  }
  return [...byId.values()];
}

function mergeTrustedSigners(
  entries: readonly ExpectedSignerV3[],
): ExpectedSignerV3[] {
  const byId = new Map<string, ExpectedSignerV3>();
  for (const entry of entries) {
    const previous = byId.get(entry.signerId);
    if (previous && JSON.stringify(previous) !== JSON.stringify(entry)) {
      throw new TypeError(`Conflicting trusted public-key descriptors for signer ${entry.signerId}`);
    }
    byId.set(entry.signerId, entry);
  }
  return [...byId.values()];
}

function policyForNewEnvelope(
  expectedSigners: readonly ExpectedSignerV3[] | undefined,
  options: SignCliOptions,
): EnvelopePolicyOptionsV3 {
  return {
    signers: expectedSigners
      ? { mode: "allowlist", allowedSigners: expectedSigners }
      : { mode: "open" },
    algorithms: { mode: "issuer" },
    ...(options.requiredSignerIds?.length
      ? { requiredSigners: options.requiredSignerIds as ExpectedSignerV3["signerId"][] }
      : {}),
    ...(options.quorumSize !== undefined
      ? { quorum: { minimumSigners: options.quorumSize } }
      : {}),
  };
}

/** Create or co-sign one embedded or detached V3 file. */
export async function runSignV3(options: SignCliOptions): Promise<CliResult> {
  const inputPath = resolveCliPath(options.input);
  const kind = await getPathKind(inputPath);
  assertV3FileOperation(kind, options);
  if (options.mode !== "embedded" && options.mode !== "detached") {
    throw new Error("V3 CLI supports only embedded and detached single-file signing.");
  }

  const selectedAlgorithms = (options.algorithms ?? DEFAULT_SIGNATURE_ALGORITHMS) as readonly KeyId[];
  resolveSignatureAlgorithms(selectedAlgorithms);
  const signingKey = await loadSigningKey(options.keyPath);

  try {
    const source = await readBlob(inputPath);
    const mimeType = mimeTypeForPath(inputPath);
    const extracted = await MajikSignatureEmbedV3.extractEnvelope(source, { mimeType });
    const existing = extracted.envelope;
    const hasPolicyOptions = options.allowKeyPaths.length > 0 ||
      Boolean(options.requiredSignerIds?.length) ||
      options.quorumSize !== undefined;

    if (existing && hasPolicyOptions) {
      throw new Error(
        "--allow-key, --required-signer, and --quorum can only define a new V3 issuer policy; they cannot rewrite an existing envelope policy.",
      );
    }

    const expectedSigners = !existing && hasPolicyOptions
      ? await buildExpectedSignersV3(signingKey, options.allowKeyPaths, selectedAlgorithms)
      : undefined;
    const policy = existing ? undefined : policyForNewEnvelope(expectedSigners, options);
    const signingOptions = {
      algorithms: selectedAlgorithms,
      issuerAlgorithms: selectedAlgorithms,
      mimeType,
      ...(options.contentType ? { contentType: options.contentType } : {}),
      ...(options.timestamp ? { timestamp: options.timestamp } : {}),
      ...(options.validUntil ? { validUntil: options.validUntil } : {}),
      ...(options.hashAlgorithm ? { hashAlgorithm: options.hashAlgorithm } : {}),
      ...(policy ? { policy } : {}),
    };

    if (options.mode === "embedded") {
      const signed = await MajikSignatureEmbedV3.signFile(source, signingKey, signingOptions);
      let outputBlob = signed.blob;
      let envelope = signed.envelope;
      if (options.seal) {
        const sealed = await MajikSignatureEmbedV3.sealFile(outputBlob, signingKey, {
          mimeType,
          ...(options.timestamp ? { timestamp: options.timestamp } : {}),
          ...(options.hashAlgorithm ? { hashAlgorithm: options.hashAlgorithm } : {}),
        });
        outputBlob = sealed.blob;
        envelope = sealed.envelope;
      }
      const outputPath = options.output ? resolveCliPath(options.output) : inputPath;
      await writeBlob(outputPath, outputBlob, options.overwrite || outputPath === inputPath);
      return makeResult("sign", {
        mode: "embedded",
        schemaVersion: 3,
        input: inputPath,
        output: outputPath,
        signerId: signingKey.fingerprint,
        algorithms: signed.signature.algorithms,
        contentHash: signed.signature.contentHash.toJSON(),
        policyHash: signed.signature.policyHash.toJSON(),
        sealed: envelope.isSealed,
        seal: envelope.toJSON().seal ?? undefined,
      }, true, "V3 embedded signature created successfully.");
    }

    const signed = await MajikSignatureEmbedV3.signFileDetached(source, signingKey, signingOptions);
    let envelope = signed.envelope;
    if (options.seal) {
      envelope = await envelope.withSeal(signingKey, {
        ...(options.timestamp ? { timestamp: options.timestamp } : {}),
        ...(options.hashAlgorithm ? { hashAlgorithm: options.hashAlgorithm } : {}),
      });
    }
    const outputPath = options.output
      ? resolveCliPath(options.output)
      : outputPathForDetachedFile(inputPath);
    await writeBlob(outputPath, envelope.toMJKSIG(), options.overwrite);
    return makeResult("sign", {
      mode: "detached",
      schemaVersion: 3,
      input: inputPath,
      output: outputPath,
      signerId: signingKey.fingerprint,
      algorithms: signed.signature.algorithms,
      contentHash: signed.signature.contentHash.toJSON(),
      policyHash: signed.signature.policyHash.toJSON(),
      sealed: envelope.isSealed,
      seal: envelope.toJSON().seal ?? undefined,
    }, true, "V3 detached signature created successfully.");
  } finally {
    lockKey(signingKey);
  }
}

/** Verify one embedded V3 file or detached V3 envelope with optional caller trust. */
export async function runVerifyV3(options: VerifyCliOptions): Promise<CliResult> {
  const inputPath = resolveCliPath(options.input);
  const kind = await getPathKind(inputPath);
  assertV3FileOperation(kind, options);
  const file = await readBlob(inputPath);
  const mimeType = mimeTypeForPath(inputPath);
  const isDetached = Boolean(options.detachedPath);
  const envelope = isDetached
    ? await MajikSignatureEnvelopeV3.fromMJKSIG(await readBlob(resolveCliPath(options.detachedPath!)))
    : (await MajikSignatureEmbedV3.extractEnvelope(file, { mimeType })).envelope;

  if (!envelope) {
    return makeResult("verify", {
      input: inputPath,
      schemaVersion: 3,
      verdict: "unsigned",
      valid: false,
      signatures: [],
      reason: "No embedded V3 signature envelope was found.",
    }, false, "File is unsigned.");
  }

  const [trustedDescriptors, expectedSealer] = await Promise.all([
    Promise.all((options.trustedSignerPaths ?? []).map(loadTrustedSignerDescriptorV3)),
    options.trustedSealerPath
      ? loadTrustedSignerDescriptorV3(options.trustedSealerPath)
      : Promise.resolve(undefined),
  ]);
  const trustedKey = options.keyPath ? await loadMajikKey(options.keyPath) : undefined;
  try {
    const keyDescriptors: ExpectedSignerV3[] = [];
    if (trustedKey) {
      const matchingSignatures = envelope.signatures.filter(
        (signature) => signature.signerId === trustedKey.fingerprint,
      );
      if (matchingSignatures.length === 0) {
        throw new Error("The supplied trusted Majik Key does not identify a signer in the V3 envelope.");
      }
      for (const signature of matchingSignatures) {
        try {
          keyDescriptors.push(
            MajikSignatureRecordV3.expectedSignerFromKey(trustedKey, signature.algorithms),
          );
        } catch {
          // A key that lacks this signer's exact algorithm set cannot establish
          // trust for that record; its cryptographic validity is still checked.
        }
      }
    }
    const expectedSigners = mergeTrustedSigners([...trustedDescriptors, ...keyDescriptors]);
    if (expectedSealer) {
      // Reject conflicting signer/sealer key descriptors for the same identity.
      mergeTrustedSigners([...expectedSigners, expectedSealer]);
    }
    const verificationOptions = {
      ...(expectedSigners.length > 0 ? { expectedSigners } : {}),
      ...(expectedSealer ? { expectedSealer } : {}),
      ...(options.requireTrusted ? { requireTrustedSigners: true } : {}),
      ...(options.requireTrustedSealer ? { requireTrustedSealer: true } : {}),
      ...(options.requiredSignerIds?.length
        ? { requiredSigners: options.requiredSignerIds as ExpectedSignerV3["signerId"][] }
        : {}),
      ...(options.quorumSize !== undefined
        ? { quorum: { minimumSigners: options.quorumSize } }
        : {}),
    };
    const verification = isDetached
      ? await MajikSignatureEmbedV3.verifyFileDetached(file, envelope, { mimeType, ...verificationOptions })
      : await MajikSignatureEmbedV3.verifyFile(file, { mimeType, ...verificationOptions });

    return makeResult("verify", {
      input: inputPath,
      ...(options.detachedPath ? { detached: resolveCliPath(options.detachedPath) } : {}),
      schemaVersion: 3,
      verdict: verification.valid ? "valid" : "invalid",
      valid: verification.valid,
      cryptographicallyValid: verification.cryptographicallyValid,
      trusted: verification.trusted,
      contentVerified: verification.contentVerified,
      verificationMode: verification.verificationMode,
      algorithms: envelope.alg,
      signatures: verification.results,
      policyIntegrity: verification.policyIntegrity,
      policyEvaluation: verification.policyEvaluation,
      sealIntegrity: verification.sealIntegrity,
      sealed: envelope.isSealed,
      reason: verification.reason,
    }, verification.valid, verification.valid
      ? verification.trusted
        ? "V3 signature verification passed with caller-trusted signer keys."
        : "V3 cryptographic verification passed; one or more signer identities rely on embedded keys."
      : "V3 signature verification failed.");
  } finally {
    if (trustedKey?.isUnlocked) lockKey(trustedKey);
  }
}

/** Apply a signer-authenticated V3 seal to an embedded file or detached envelope. */
export async function runSealV3(options: SealCliOptions): Promise<CliResult> {
  const inputPath = resolveCliPath(options.input);
  const kind = await getPathKind(inputPath);
  if (kind !== "file") throw new Error("V3 sealing requires one file.");
  const key = await loadSigningKey(options.keyPath);
  try {
    const mimeType = mimeTypeForPath(inputPath);
    const isDetached = extname(inputPath).toLowerCase() === ".mjksig";
    let outputBlob: Blob;
    let envelope: MajikSignatureEnvelopeV3;
    if (isDetached) {
      const current = await MajikSignatureEnvelopeV3.fromMJKSIG(await readBlob(inputPath));
      envelope = await current.withSeal(key, {
        ...(options.timestamp ? { timestamp: options.timestamp } : {}),
        ...(options.hashAlgorithm ? { hashAlgorithm: options.hashAlgorithm } : {}),
      });
      outputBlob = envelope.toMJKSIG();
    } else {
      const sealed = await MajikSignatureEmbedV3.sealFile(await readBlob(inputPath), key, {
        mimeType,
        ...(options.timestamp ? { timestamp: options.timestamp } : {}),
        ...(options.hashAlgorithm ? { hashAlgorithm: options.hashAlgorithm } : {}),
      });
      envelope = sealed.envelope;
      outputBlob = sealed.blob;
    }
    const outputPath = options.output ? resolveCliPath(options.output) : inputPath;
    await writeBlob(outputPath, outputBlob, options.overwrite || outputPath === inputPath);
    return makeResult("seal", {
      input: inputPath,
      output: outputPath,
      schemaVersion: 3,
      sealedBy: envelope.toJSON().seal?.sealedBy,
      sealTimestamp: envelope.toJSON().seal?.timestamp,
      seal: envelope.toJSON().seal,
    }, true, isDetached
      ? "Detached V3 envelope authenticated seal applied successfully."
      : "Embedded V3 envelope authenticated seal applied successfully.");
  } finally {
    lockKey(key);
  }
}

/** Return a V3 inspection result, or null when this is not a V3 artifact. */
export async function inspectV3IfPresent(
  _options: InspectCliOptions,
  inputPath: string,
): Promise<CliResult | null> {
  const blob = await readBlob(inputPath);
  const isDetached = extname(inputPath).toLowerCase() === ".mjksig";
  try {
    const envelope = isDetached
      ? await MajikSignatureEnvelopeV3.fromMJKSIG(blob)
      : (await MajikSignatureEmbedV3.extractEnvelope(blob, {
          mimeType: mimeTypeForPath(inputPath),
        })).envelope;
    if (!envelope) return null;
    return makeResult("inspect", {
      input: inputPath,
      schemaVersion: 3,
      signed: envelope.signatures.length > 0,
      envelope: envelope.toJSON(),
      algorithms: envelope.alg,
      sealed: envelope.isSealed,
    }, true, "V3 signature envelope inspected successfully.");
  } catch {
    // Inspection is version-dispatched below; this probe is not verification.
    return null;
  }
}

/** Return a V3 can-sign result, or null when the input is not a V3 artifact. */
export async function canSignV3IfPresent(
  inputPath: string,
  key: Awaited<ReturnType<typeof loadMajikKey>>,
): Promise<CliResult | null> {
  const blob = await readBlob(inputPath);
  let envelope: MajikSignatureEnvelopeV3 | null;
  try {
    envelope = (await MajikSignatureEmbedV3.extractEnvelope(blob, {
      mimeType: mimeTypeForPath(inputPath),
    })).envelope;
  } catch {
    return null;
  }
  if (!envelope) return null;
  if (envelope.isSealed) {
    return makeResult("can-sign", {
      input: inputPath,
      schemaVersion: 3,
      permitted: false,
      reason: "The V3 envelope is sealed.",
    }, false, "The V3 envelope is sealed.");
  }
  try {
    const algorithms = envelope.policy.issuerAlgorithms;
    const expected = MajikSignatureRecordV3.expectedSignerFromKey(key, algorithms);
    envelope.assertCanSign(expected, algorithms);
    return makeResult("can-sign", {
      input: inputPath,
      schemaVersion: 3,
      permitted: true,
    }, true, "This key is permitted to sign the V3 envelope.");
  } catch (error) {
    return makeResult("can-sign", {
      input: inputPath,
      schemaVersion: 3,
      permitted: false,
      reason: errorMessage(error),
    }, false, "This key is not permitted to sign the V3 envelope.");
  }
}

/** Return a V3 inspect result before the legacy V1/V2 inspection fallback. */
export async function inspectV3(
  options: InspectCliOptions,
  inputPath: string,
): Promise<CliResult | null> {
  return inspectV3IfPresent(options, inputPath);
}

/**
 * src/cli/operations.ts
 *
 * High-level filesystem operations for the Majik Signature CLI.
 *
 * This file intentionally does NOT reproduce the desktop application's
 * CliRequest / IPC architecture.
 *
 * CLI
 *   ↓
 * typed options
 *   ↓
 * existing MajikSignature SDK
 *   ↓
 * filesystem
 */

import {
  basename,
  extname,
  isAbsolute,
  join,
  relative,
  resolve,
} from "node:path";

import { zipSync } from "fflate";

import { MajikKey } from "@majikah/majik-key";
import type { KeyId } from "@majikah/majik-key";

import { MajikSignatureRecordV1 as MajikSignature } from "../protocol/v1/signature.js";
import { MajikSignatureV2 } from "../protocol/v2/handler.js";
import type { MajikSignatureRecordV2 as MajikSignatureV2Record } from "../protocol/v2/signature.js";
import { MajikSignatureEmbedV2 } from "../protocol/v2/embed.js";
import { MajikSignatureMapV2 } from "../protocol/v2/mjksmap.js";
import type { MajikTimestampV2 } from "../protocol/v2/types.js";



import { MajikSignatureEnvelopeV2 } from "../protocol/v2/envelope.js";

import type {
  ExpectedSignerV2,
  EnvelopePolicyOptionsV2,
  PolicyIntegrityV2,
  PolicyEvaluationV2,
} from "../protocol/v2/types.js";

import type {
  BatchFileInput,
  ExpectedSigner,
  MajikTimestamp,
  VerificationResult,
} from "../protocol/v1/types.js";

import {
  getPathKind,
  mimeTypeForPath,
  outputPathForDetachedFile,
  outputPathForMap,
  outputPathForMapBundle,
  readBlob,
  readFolderFiles,
  readJsonFile,
  resolveCliPath,
  summarizeFiles,
  writeBlob,
  writeBytes,
} from "./io.js";

import { loadMajikKey, loadSigningKey, lockKey } from "./key.js";
import {
  canSignV3IfPresent,
  inspectV3IfPresent,
  runSealV3,
  runSignV3,
  runVerifyV3,
} from "./v3.js";

import type {
  CanSignCliOptions,
  CliResult,
  FolderFile,
  InspectCliOptions,
  SealCliOptions,
  SignCliOptions,
  VerifyCliOptions,
} from "./types.js";
import { MajikSignatureEnvelope, MajikSignatureMap } from "../protocol/v1/index.js";
import { DEFAULT_SIGNATURE_ALGORITHMS } from "../core/signature/index.js";

function errorMessage(error: unknown): string {
  return error instanceof Error ? error.message : String(error);
}

/**
 * Load a public-key-only ExpectedSignerV2 JSON descriptor.
 * The accepted shape contains only signerId and algorithm-indexed public keys;
 * private-key backups must never be necessary for verification.
 */
async function loadTrustedSignerDescriptorV2(path: string): Promise<ExpectedSignerV2> {
  const value = await readJsonFile<unknown>(resolveCliPath(path));
  if (typeof value !== "object" || value === null || Array.isArray(value)) {
    throw new Error(`Trusted signer descriptor "${path}" must be a JSON object.`);
  }

  const descriptor = value as Record<string, unknown>;
  if (Object.keys(descriptor).some((key) => key !== "signerId" && key !== "keys")) {
    throw new Error(`Trusted signer descriptor "${path}" may contain only signerId and keys.`);
  }
  if (typeof descriptor.signerId !== "string" || descriptor.signerId.trim().length === 0) {
    throw new Error(`Trusted signer descriptor "${path}" has no valid signerId.`);
  }
  if (!Array.isArray(descriptor.keys) || descriptor.keys.length === 0) {
    throw new Error(`Trusted signer descriptor "${path}" must contain at least one public key.`);
  }

  const seen = new Set<string>();
  const keys = descriptor.keys.map((entry, index) => {
    if (typeof entry !== "object" || entry === null || Array.isArray(entry)) {
      throw new Error(`Trusted signer descriptor "${path}" has an invalid keys[${index}] entry.`);
    }
    const key = entry as Record<string, unknown>;
    if (
      Object.keys(key).some((field) => field !== "id" && field !== "publicKey") ||
      typeof key.id !== "string" ||
      key.id.trim().length === 0 ||
      typeof key.publicKey !== "string" ||
      key.publicKey.length === 0
    ) {
      throw new Error(`Trusted signer descriptor "${path}" has an invalid keys[${index}] entry.`);
    }
    if (seen.has(key.id)) {
      throw new Error(`Trusted signer descriptor "${path}" repeats algorithm ${key.id}.`);
    }
    const decoded = Buffer.from(key.publicKey, "base64");
    if (decoded.length === 0 || decoded.toString("base64") !== key.publicKey) {
      throw new Error(`Trusted signer descriptor "${path}" contains non-canonical base64 public-key data.`);
    }
    seen.add(key.id);
    return { id: key.id as ExpectedSignerV2["keys"][number]["id"], publicKey: key.publicKey };
  });

  return {
    signerId: descriptor.signerId as ExpectedSignerV2["signerId"],
    keys,
  };
}

function expectedSignersForEnvelopeV2(
  envelope: MajikSignatureEnvelopeV2,
  trustedKey: MajikKey | undefined,
  publicDescriptors: readonly ExpectedSignerV2[],
): ExpectedSignerV2[] {
  const signers = publicDescriptors.filter((descriptor) =>
    envelope.signatures.some((signature) => signature.signerId === descriptor.signerId),
  );

  if (trustedKey) {
    const trustedRecord = envelope.signatures.find(
      (signature) => signature.signerId === trustedKey.fingerprint,
    );
    if (!trustedRecord) {
      throw new Error("The supplied trusted Majik Key does not identify a signer in the envelope.");
    }
    signers.push(
      MajikSignatureEmbedV2.expectedSignerFromKey(
        trustedKey,
        trustedRecord.keys.map((entry) => entry.id),
      ),
    );
  }

  const bySigner = new Map<string, ExpectedSignerV2>();
  for (const signer of signers) {
    if (bySigner.has(signer.signerId)) {
      throw new Error(`Multiple trusted-key inputs identify signer ${signer.signerId}; provide that signer only once.`);
    }
    bySigner.set(signer.signerId, signer);
  }

  return [...bySigner.values()];
}

function result(
  command: string,
  data: Record<string, unknown>,
  ok = true,
  message = "Operation completed.",
): CliResult {
  return {
    ok,
    command,
    message,
    ...data,
  };
}

function sha256FromSignature(
  signatures: Array<{
    contentHash?: string;
  }>,
): string | undefined {
  return signatures[0]?.contentHash;
}

/**
 * Convert a MajikSignature public-key set into an ExpectedSigner.
 *
 * ExpectedSigner is serialized using base64 public keys.
 */
function expectedSignerFromSignature(signature: {
  extractPublicKeys(): {
    signerId: string;
    edPublicKey: Uint8Array;
    mlDsaPublicKey: Uint8Array;
  };
}): ExpectedSigner {
  const publicKeys = signature.extractPublicKeys();

  return {
    signerId: publicKeys.signerId,
    edPublicKey: Buffer.from(publicKeys.edPublicKey).toString("base64"),
    mlDsaPublicKey: Buffer.from(publicKeys.mlDsaPublicKey).toString("base64"),
  };
}

function dedupeExpectedSigners(signers: ExpectedSigner[]): ExpectedSigner[] {
  const bySigner = new Map<string, ExpectedSigner>();

  for (const signer of signers) {
    bySigner.set(signer.signerId, signer);
  }

  return [...bySigner.values()];
}

/**
 * Load the primary signing key plus any --allow-key files.
 *
 * The current signing key is automatically included in the allowlist.
 */
async function buildExpectedSigners(
  signingKey: MajikKey,
  additionalKeyPaths: string[],
): Promise<ExpectedSigner[]> {
  const signers: ExpectedSigner[] = [
    MajikSignature.expectedSignerFromKey(signingKey),
  ];

  for (const path of additionalKeyPaths) {
    const key = await loadMajikKey(path);

    if (!key.hasSigningKeys) {
      throw new Error(
        `Allowlist key "${path}" does not contain signing public keys.`,
      );
    }

    signers.push(MajikSignature.expectedSignerFromKey(key));
  }

  return dedupeExpectedSigners(signers);
}

function dedupeExpectedSignersV2(
  signers: ExpectedSignerV2[],
): ExpectedSignerV2[] {
  const bySigner = new Map<string, ExpectedSignerV2>();
  for (const signer of signers) bySigner.set(signer.signerId, signer);
  return [...bySigner.values()];
}

/** Build v2 allowlist entries using exactly the selected signature profile. */
async function buildExpectedSignersV2(
  signingKey: MajikKey,
  additionalKeyPaths: string[],
  algorithms: readonly string[],
): Promise<ExpectedSignerV2[]> {
  const signers: ExpectedSignerV2[] = [
    MajikSignatureEmbedV2.expectedSignerFromKey(signingKey, algorithms as KeyId[]),
  ];
  for (const path of additionalKeyPaths) {
    const key = await loadMajikKey(path);
    try {
      signers.push(
        MajikSignatureEmbedV2.expectedSignerFromKey(key, algorithms as KeyId[]),
      );
    } catch (error) {
      throw new Error(
        `Allowlist key "${path}" does not contain every selected signature key: ${errorMessage(error)}`,
      );
    }
  }
  return dedupeExpectedSignersV2(signers);
}

/** Build the issuer policy requested by V2 CLI flags without weakening signer-key binding. */
function buildEnvelopePolicyOptionsV2(
  expectedSigners: ExpectedSignerV2[] | undefined,
  options: SignCliOptions,
): EnvelopePolicyOptionsV2 | undefined {
  const requiredSigners = options.requiredSignerIds ?? [];
  if (new Set(requiredSigners).size !== requiredSigners.length) {
    throw new TypeError("--required-signer must not repeat a signer fingerprint.");
  }
  if (requiredSigners.length > 0 && !expectedSigners?.length) {
    throw new TypeError("--required-signer requires --allow-key to establish a signer allowlist containing the required identities.");
  }
  if (requiredSigners.length > 0) {
    const allowed = new Set(expectedSigners!.map((entry) => entry.signerId));
    const missing = requiredSigners.filter((signerId) => !allowed.has(signerId));
    if (missing.length > 0) {
      throw new TypeError(`Every --required-signer must be present in the --allow-key signer set: ${missing.join(", ")}`);
    }
  }
  const hasOptions =
    Boolean(expectedSigners?.length) ||
    requiredSigners.length > 0 ||
    options.quorumSize !== undefined;
  if (!hasOptions) return undefined;
  return {
    signers: expectedSigners?.length
      ? { mode: "allowlist", allowedSigners: expectedSigners }
      : { mode: "open" },
    algorithms: { mode: "issuer" },
    ...(requiredSigners.length > 0 ? { requiredSigners } : {}),
    ...(options.quorumSize !== undefined
      ? { quorum: { minimumSigners: options.quorumSize } }
      : {}),
  };
}

async function signSingleEmbeddedFileV2(
  inputPath: string,
  options: SignCliOptions,
  signingKey: MajikKey,
  expectedSigners?: ExpectedSignerV2[],
): Promise<CliResult> {
  const source = await readBlob(inputPath);
  const policy = buildEnvelopePolicyOptionsV2(expectedSigners, options);
  const signed = await MajikSignatureEmbedV2.signFile(source, signingKey, {
    contentType: options.contentType,
    timestamp: options.timestamp,
    mimeType: mimeTypeForPath(inputPath),
    algorithms: (options.algorithms ?? DEFAULT_SIGNATURE_ALGORITHMS) as KeyId[],
    ...(options.hashAlgorithm ? { hashAlgorithm: options.hashAlgorithm } : {}),
    ...(policy ? { policy } : {}),
    validUntil: options.validUntil,
  });

  let outputBlob = signed.blob;
  let envelope = signed.envelope;
  let sealInfo:
    | { sealHash: string; sealTimestamp: string; sealedBy: string }
    | undefined;
  if (options.seal) {
    const sealed = await MajikSignatureEmbedV2.sealFile(
      outputBlob,
      signingKey.fingerprint,
      {
        mimeType: signed.mimeType,
        timestamp: options.timestamp,
        hashAlgorithm: options.hashAlgorithm,
      },
    );
    outputBlob = sealed.blob;
    envelope = sealed.envelope;
    sealInfo = {
      sealHash: sealed.envelope.seal!.hash.toHex(),
      sealTimestamp: sealed.envelope.seal!.timestamp,
      sealedBy: sealed.envelope.seal!.sealedBy,
    };
  }

  const outputPath = options.output
    ? resolveCliPath(options.output)
    : inputPath;
  await writeBlob(
    outputPath,
    outputBlob,
    options.overwrite || outputPath === inputPath,
  );

  return result(
    "sign",
    {
      mode: "embedded",
      schemaVersion: 2,
      input: inputPath,
      output: outputPath,
      signerId: signingKey.fingerprint,
      algorithms: signed.signature.algorithms,
      contentHash: signed.signature.contentHash.toJSON(),
      sealed: Boolean(sealInfo),
      seal: sealInfo,
      envelopeAlgorithms: envelope.alg,
    },
    true,
    "V2 embedded signature created successfully.",
  );
}

async function signSingleDetachedFileV2(
  inputPath: string,
  options: SignCliOptions,
  signingKey: MajikKey,
  expectedSigners?: ExpectedSignerV2[],
): Promise<CliResult> {
  const source = await readBlob(inputPath);
  const policy = buildEnvelopePolicyOptionsV2(expectedSigners, options);
  const signed = await MajikSignatureEmbedV2.signFileDetached(source, signingKey, {
    contentType: options.contentType,
    timestamp: options.timestamp,
    mimeType: mimeTypeForPath(inputPath),
    algorithms: (options.algorithms ?? DEFAULT_SIGNATURE_ALGORITHMS) as KeyId[],
    ...(options.hashAlgorithm ? { hashAlgorithm: options.hashAlgorithm } : {}),
    ...(policy ? { policy } : {}),
    validUntil: options.validUntil,
  });

  let envelope = await attachTsaToV2Envelope(signed.signature, signed.envelope, options.tsaTokenPath);
  if (options.seal) {
    envelope = envelope.withSeal(signingKey.fingerprint, options.timestamp, options.hashAlgorithm);
  }

  const outputPath = options.output
    ? resolveCliPath(options.output)
    : outputPathForDetachedFile(inputPath);
  await writeBlob(outputPath, envelope.toMJKSIG(), options.overwrite);

  return result(
    "sign",
    {
      mode: "detached",
      schemaVersion: 2,
      input: inputPath,
      output: outputPath,
      signerId: signingKey.fingerprint,
      algorithms: signed.signature.algorithms,
      contentHash: signed.signature.contentHash.toJSON(),
      sealed: envelope.isSealed,
      seal: envelope.seal
        ? {
            sealHash: envelope.seal.hash.toHex(),
            sealTimestamp: envelope.seal.timestamp,
            sealedBy: envelope.seal.sealedBy,
          }
        : undefined,
    },
    true,
    "V2 detached signature created successfully.",
  );
}

async function loadTsaToken(
  tsaTokenPath?: string,
): Promise<MajikTimestamp | undefined> {
  if (!tsaTokenPath) {
    return undefined;
  }

  const token = await readJsonFile<MajikTimestamp>(
    resolveCliPath(tsaTokenPath),
  );

  if (token === null || typeof token !== "object") {
    throw new Error(`TSA token "${tsaTokenPath}" must contain a JSON object.`);
  }

  return token;
}

function assertFolder(
  kind: "file" | "directory",
  expected: "file" | "directory",
): void {
  if (kind !== expected) {
    throw new Error(
      `This operation requires a ${expected}, but the supplied input is a ${kind}.`,
    );
  }
}

function assertNotInsideInput(
  inputDirectory: string,
  outputDirectory: string,
): void {
  const input = resolve(inputDirectory);
  const output = resolve(outputDirectory);

  const rel = relative(input, output);

  if (
    rel &&
    !rel.startsWith("..") &&
    !rel.startsWith(`..${requireSeparator()}`) &&
    !isAbsoluteLike(rel)
  ) {
    throw new Error(
      `Output directory "${output}" cannot be inside input directory "${input}".`,
    );
  }
}

function requireSeparator(): string {
  return process.platform === "win32" ? "\\" : "/";
}

function isAbsoluteLike(path: string): boolean {
  return isAbsolute(path);
}

async function readSignatureEnvelopeFromFile(
  path: string,
): Promise<MajikSignatureEnvelope> {
  const blob = await readBlob(path);

  return MajikSignatureEnvelope.fromMJKSIG(blob);
}

async function writeMapBundle(
  inputDirectory: string,
  files: FolderFile[],
  mapPath: string,
  mapBlob: Blob,
  outputPath: string,
  overwrite: boolean,
): Promise<void> {
  const entries: Record<string, Uint8Array> = {};

  for (const file of files) {
    entries[file.relativePath] = new Uint8Array(await file.blob.arrayBuffer());
  }

  entries[basename(mapPath)] = new Uint8Array(await mapBlob.arrayBuffer());

  const zip = zipSync(entries, {
    level: 6,
  });

  await writeBytes(outputPath, zip, overwrite);
}

async function signSingleEmbeddedFile(
  inputPath: string,
  options: SignCliOptions,
  signingKey: MajikKey,
  expectedSigners?: ExpectedSigner[],
): Promise<CliResult> {
  const source = await readBlob(inputPath);

  const signed = await MajikSignature.signFile(source, signingKey, {
    contentType: options.contentType,
    timestamp: options.timestamp,
    mimeType: mimeTypeForPath(inputPath),
    expectedSigners,
    validUntil: options.validUntil,
  });

  let outputBlob = signed.blob;
  let isSealed = false;

  let sealInfo:
    | {
        sealHash: string;
        sealTimestamp: string;
        sealedBy: string;
      }
    | undefined;

  if (options.seal) {
    const sealedResult = await MajikSignature.seal(outputBlob, signingKey, {
      mimeType: signed.mimeType,
      timestamp: options.timestamp,
    });

    outputBlob = sealedResult.blob;
    isSealed = true;
    sealInfo = sealedResult.sealInfo;
  }

  const outputPath = options.output
    ? resolveCliPath(options.output)
    : inputPath;

  await writeBlob(
    outputPath,
    outputBlob,
    options.overwrite || outputPath === inputPath,
  );

  const signatures = await MajikSignature.extractFrom(outputBlob, {
    mimeType: signed.mimeType,
  });

  const first = signatures[0];

  return result(
    "sign",
    {
      mode: "embedded",
      input: inputPath,
      output: outputPath,
      signerId: signingKey.fingerprint,
      algorithm: "Ed25519 + ML-DSA-87",
      sha256: first?.contentHash,
      sha3_512: undefined,
      sealed: isSealed,
      seal: sealInfo,
    },
    true,
    "Embedded signature created successfully.",
  );
}

async function signSingleDetachedFile(
  inputPath: string,
  options: SignCliOptions,
  signingKey: MajikKey,
  expectedSigners?: ExpectedSigner[],
  tsa?: MajikTimestamp,
): Promise<CliResult> {
  const source = await readBlob(inputPath);

  const signed = await MajikSignature.signFileDetached(source, signingKey, {
    contentType: options.contentType,
    timestamp: options.timestamp,
    mimeType: mimeTypeForPath(inputPath),
    expectedSigners,
    validUntil: options.validUntil,
    tsa,
  });

  let envelope = signed.envelope;
  let sealInfo:
    | {
        sealHash: string;
        sealTimestamp: string;
        sealedBy: string;
      }
    | undefined;

  if (options.seal) {
    envelope = envelope.withSeal(signingKey.fingerprint, options.timestamp);

    sealInfo = {
      sealHash: envelope.sealHash!,
      sealTimestamp: envelope.sealTimestamp!,
      sealedBy: envelope.sealedBy!,
    };
  }

  const outputPath = options.output
    ? resolveCliPath(options.output)
    : outputPathForDetachedFile(inputPath);

  const envelopeBlob = envelope.toMJKSIG();

  await writeBlob(outputPath, envelopeBlob, options.overwrite);

  const first = envelope.signatures[0];

  return result(
    "sign",
    {
      mode: "detached",
      input: inputPath,
      output: outputPath,
      signerId: signingKey.fingerprint,
      algorithm: "Ed25519 + ML-DSA-87",
      sha256: first?.contentHash,
      sealed: Boolean(sealInfo),
      seal: sealInfo,
      tsa: Boolean(tsa),
    },
    true,
    "Detached signature created successfully.",
  );
}

async function signFolderEmbedded(
  inputDirectory: string,
  options: SignCliOptions,
  signingKey: MajikKey,
  expectedSigners?: ExpectedSigner[],
): Promise<CliResult> {
  const files = await readFolderFiles(inputDirectory);

  if (files.length === 0) {
    return result(
      "sign",
      {
        mode: "embedded",
        input: inputDirectory,
        output: options.output ?? inputDirectory,
        signerId: signingKey.fingerprint,
        files: 0,
      },
      true,
      "No signable files were found in the folder.",
    );
  }

  const outputDirectory = options.output
    ? resolveCliPath(options.output)
    : inputDirectory;

  if (outputDirectory !== inputDirectory) {
    assertNotInsideInput(inputDirectory, outputDirectory);
  }

  const failures: Array<{
    path: string;
    error: string;
  }> = [];

  for (let index = 0; index < files.length; index++) {
    const file = files[index];

    console.error(
      `[${index + 1}/${files.length}] Signing ${file.relativePath}`,
    );

    try {
      const signed = await MajikSignature.signFile(file.blob, signingKey, {
        contentType: options.contentType,
        timestamp: options.timestamp,
        mimeType: file.mimeType,
        expectedSigners,
        validUntil: options.validUntil,
      });

      let outputBlob = signed.blob;

      if (options.seal) {
        outputBlob = (
          await MajikSignature.seal(outputBlob, signingKey, {
            mimeType: file.mimeType,
            timestamp: options.timestamp,
          })
        ).blob;
      }

      const outputPath = join(outputDirectory, ...file.relativePath.split("/"));

      await writeBlob(
        outputPath,
        outputBlob,
        options.overwrite || outputDirectory === inputDirectory,
      );
    } catch (error) {
      const message = errorMessage(error);

      failures.push({
        path: file.relativePath,
        error: message,
      });

      console.error(`    ✘ ${message}`);

      if (!options.continueOnError) {
        throw new Error(
          `Signing stopped at "${file.relativePath}": ${message}`,
        );
      }
    }
  }

  const summary = summarizeFiles(files);

  return result(
    "sign",
    {
      mode: "embedded",
      input: inputDirectory,
      output: outputDirectory,
      signerId: signingKey.fingerprint,
      algorithm: "Ed25519 + ML-DSA-87",
      files: summary.count,
      bytes: summary.bytes,
      failures,
      sealed: options.seal,
    },
    failures.length === 0,
    failures.length === 0
      ? "Folder signing completed successfully."
      : "Folder signing completed with failures.",
  );
}

async function signFolderDetached(
  inputDirectory: string,
  options: SignCliOptions,
  signingKey: MajikKey,
  expectedSigners?: ExpectedSigner[],
  tsa?: MajikTimestamp,
): Promise<CliResult> {
  const files = await readFolderFiles(inputDirectory);

  const outputDirectory = options.output
    ? resolveCliPath(options.output)
    : inputDirectory;

  if (outputDirectory !== inputDirectory) {
    assertNotInsideInput(inputDirectory, outputDirectory);
  }

  const failures: Array<{
    path: string;
    error: string;
  }> = [];

  for (let index = 0; index < files.length; index++) {
    const file = files[index];

    console.error(
      `[${index + 1}/${files.length}] Signing ${file.relativePath}`,
    );

    try {
      const signed = await MajikSignature.signFileDetached(
        file.blob,
        signingKey,
        {
          contentType: options.contentType,
          timestamp: options.timestamp,
          mimeType: file.mimeType,
          expectedSigners,
          validUntil: options.validUntil,
          tsa,
        },
      );

      let envelope = signed.envelope;

      if (options.seal) {
        envelope = envelope.withSeal(signingKey.fingerprint, options.timestamp);
      }

      const outputPath = join(outputDirectory, `${file.relativePath}.mjksig`);

      await writeBlob(outputPath, envelope.toMJKSIG(), options.overwrite);
    } catch (error) {
      const message = errorMessage(error);

      failures.push({
        path: file.relativePath,
        error: message,
      });

      console.error(`    ✘ ${message}`);

      if (!options.continueOnError) {
        throw new Error(
          `Signing stopped at "${file.relativePath}": ${message}`,
        );
      }
    }
  }

  return result(
    "sign",
    {
      mode: "detached",
      input: inputDirectory,
      output: outputDirectory,
      signerId: signingKey.fingerprint,
      algorithm: "Ed25519 + ML-DSA-87",
      files: files.length,
      failures,
      sealed: options.seal,
      tsa: Boolean(tsa),
    },
    failures.length === 0,
    failures.length === 0
      ? "Detached folder signing completed successfully."
      : "Detached folder signing completed with failures.",
  );
}

async function signFolderMap(
  inputDirectory: string,
  options: SignCliOptions,
  signingKey: MajikKey,
  expectedSigners?: ExpectedSigner[],
): Promise<CliResult> {
  if (options.tsaTokenPath) {
    throw new Error(
      "--tsa-token is not supported with --map yet. " +
        "The current batch signing SDK does not accept a per-signature TSA token.",
    );
  }

  const files = await readFolderFiles(inputDirectory);

  const batchInputs: BatchFileInput[] = files.map((file) => ({
    path: file.relativePath,
    blob: file.blob,
  }));

  const batchResult = await MajikSignature.signBatchDetached(
    batchInputs,
    signingKey,
    {
      contentType: options.contentType,
      timestamp: options.timestamp,
      expectedSigners,
      validUntil: options.validUntil,
      mode: "map",
      continueOnError: options.continueOnError,
    },
  );

  if (batchResult.mode !== "map") {
    throw new Error("Unexpected SDK batch result: expected map mode.");
  }

  let map = batchResult.map;

  if (options.seal) {
    for (const entry of map.entries) {
      const envelope = MajikSignatureEnvelope.fromJSON(entry.envelope);

      const sealedEnvelope = envelope.withSeal(
        signingKey.fingerprint,
        options.timestamp,
      );

      map = map.withEntry({
        ...entry,
        envelope: sealedEnvelope.toJSON(),
      });
    }
  }

  const mapBlob = map.toMJKSMAP();

  const mapPath = options.output
    ? resolveCliPath(options.output)
    : outputPathForMap(inputDirectory);

  await writeBlob(mapPath, mapBlob, options.overwrite);

  let bundlePath: string | undefined;

  if (options.bundle) {
    bundlePath = outputPathForMapBundle(inputDirectory, mapPath);

    await writeMapBundle(
      inputDirectory,
      files,
      mapPath,
      mapBlob,
      bundlePath,
      options.overwrite,
    );
  }

  const failures = batchResult.failures;

  return result(
    "sign",
    {
      mode: "map",
      input: inputDirectory,
      map: mapPath,
      bundle: bundlePath,
      signerId: signingKey.fingerprint,
      algorithm: "Ed25519 + ML-DSA-87",
      files: files.length,
      entries: map.entries.length,
      failures,
      sealed: options.seal,
    },
    failures.length === 0,
    failures.length === 0
      ? "MJKSMAP created successfully."
      : "MJKSMAP created with batch failures.",
  );
}

async function cosignFolderMap(
  inputDirectory: string,
  options: SignCliOptions,
  signingKey: MajikKey,
  tsa?: MajikTimestamp,
): Promise<CliResult> {
  if (!options.cosignMapPath) {
    throw new Error("An existing map path is required for cosign mode.");
  }

  const files = await readFolderFiles(inputDirectory);

  const mapPath = resolveCliPath(options.cosignMapPath);

  const mapBlob = await readBlob(mapPath);
  let map = await MajikSignatureMap.fromMJKSMAP(mapBlob);

  const failures: Array<{
    path: string;
    error: string;
  }> = [];

  let updatedEntries = 0;

  for (let index = 0; index < files.length; index++) {
    const file = files[index];

    console.error(
      `[${index + 1}/${files.length}] Cosigning ${file.relativePath}`,
    );

    try {
      const lookup = await map.findEntry(file.relativePath, file.blob);

      if (!lookup.found || !lookup.entry) {
        throw new Error("File is not present in the supplied .mjksmap.");
      }

      if (lookup.hashMatches === false) {
        throw new Error(
          "File content does not match the hash recorded in the .mjksmap.",
        );
      }

      const signed = await MajikSignature.signFileDetached(
        file.blob,
        signingKey,
        {
          contentType: lookup.entry.mimeType ?? file.mimeType,
          timestamp: options.timestamp,
          mimeType: lookup.entry.mimeType ?? file.mimeType,
          existingEnvelope: lookup.entry.envelope,
          validUntil: options.validUntil,
          tsa,
        },
      );

      let envelope = signed.envelope;

      if (options.seal) {
        envelope = envelope.withSeal(signingKey.fingerprint, options.timestamp);
      }

      map = map.withEntry({
        ...lookup.entry,
        envelope: envelope.toJSON(),
      });

      updatedEntries++;
    } catch (error) {
      const message = errorMessage(error);

      failures.push({
        path: file.relativePath,
        error: message,
      });

      console.error(`    ✘ ${message}`);

      if (!options.continueOnError) {
        throw new Error(
          `Cosigning stopped at "${file.relativePath}": ${message}`,
        );
      }
    }
  }

  const outputMapPath = options.output
    ? resolveCliPath(options.output)
    : mapPath;

  const outputMapBlob = map.toMJKSMAP();

  await writeBlob(
    outputMapPath,
    outputMapBlob,
    options.overwrite || outputMapPath === mapPath,
  );

  let bundlePath: string | undefined;

  if (options.bundle) {
    bundlePath = outputPathForMapBundle(inputDirectory, outputMapPath);

    await writeMapBundle(
      inputDirectory,
      files,
      outputMapPath,
      outputMapBlob,
      bundlePath,
      options.overwrite,
    );
  }

  return result(
    "sign",
    {
      mode: "cosign-map",
      input: inputDirectory,
      map: outputMapPath,
      bundle: bundlePath,
      signerId: signingKey.fingerprint,
      algorithm: "Ed25519 + ML-DSA-87",
      files: files.length,
      updatedEntries,
      failures,
      sealed: options.seal,
      tsa: Boolean(tsa),
    },
    failures.length === 0,
    failures.length === 0
      ? "MJKSMAP cosigning completed successfully."
      : "MJKSMAP cosigning completed with failures.",
  );
}

/** Execute the CLI signing workflow for a file or selected batch and return a structured result. */
/** Attach a digest-bound V2 or compatible legacy TSA token to one signature. */
async function attachTsaToV2Envelope(
  signature: MajikSignatureV2Record,
  envelope: MajikSignatureEnvelopeV2,
  tsaTokenPath?: string,
): Promise<MajikSignatureEnvelopeV2> {
  if (!tsaTokenPath) return envelope;
  const token = await readJsonFile<unknown>(resolveCliPath(tsaTokenPath));
  if (!token || typeof token !== "object" || Array.isArray(token)) {
    throw new Error("TSA token must be a JSON object.");
  }
  const timestamp = (token as { version?: unknown }).version === 1
    ? MajikSignatureV2.fromLegacyTSA(token as MajikTimestamp)
    : token as MajikTimestampV2;
  const attested = await signature.withTSA(timestamp);
  return envelope.withSignature(attested);
}

async function signFolderEmbeddedV2(
  inputDirectory: string,
  options: SignCliOptions,
  signingKey: MajikKey,
  expectedSigners?: ExpectedSignerV2[],
): Promise<CliResult> {
  const files = await readFolderFiles(inputDirectory);
  const outputDirectory = options.output ? resolveCliPath(options.output) : inputDirectory;
  if (outputDirectory !== inputDirectory) assertNotInsideInput(inputDirectory, outputDirectory);
  const failures: Array<{ path: string; error: string }> = [];
  const algorithms = options.algorithms ?? DEFAULT_SIGNATURE_ALGORITHMS;
  const policy = buildEnvelopePolicyOptionsV2(expectedSigners, options);

  for (const file of files) {
    try {
      const signed = await MajikSignatureEmbedV2.signFile(file.blob, signingKey, {
        contentType: options.contentType,
        timestamp: options.timestamp,
        mimeType: file.mimeType,
        algorithms: algorithms as KeyId[],
        ...(options.hashAlgorithm ? { hashAlgorithm: options.hashAlgorithm } : {}),
        ...(policy ? { policy } : {}),
        validUntil: options.validUntil,
      });
      let outputBlob = signed.blob;
      let seal: Record<string, unknown> | undefined;
      if (options.seal) {
        const sealed = await MajikSignatureEmbedV2.sealFile(
          outputBlob,
          signingKey.fingerprint,
          {
            mimeType: file.mimeType,
            timestamp: options.timestamp,
            hashAlgorithm: options.hashAlgorithm,
          },
        );
        outputBlob = sealed.blob;
        seal = sealed.envelope.seal
          ? {
              hash: sealed.envelope.seal.hash.toJSON(),
              timestamp: sealed.envelope.seal.timestamp,
              sealedBy: sealed.envelope.seal.sealedBy,
            }
          : undefined;
      }
      const outputPath = join(outputDirectory, ...file.relativePath.split("/"));
      await writeBlob(outputPath, outputBlob, options.overwrite || outputDirectory === inputDirectory);
      if (options.json === false) {
        console.error(`Signed ${file.relativePath} (${signed.signature.algorithms.join(", ")})`);
      }
      void seal;
    } catch (error) {
      const message = errorMessage(error);
      failures.push({ path: file.relativePath, error: message });
      if (!options.continueOnError) {
        throw new Error(`V2 folder signing stopped at "${file.relativePath}": ${message}`);
      }
    }
  }

  const summary = summarizeFiles(files);
  return result(
    "sign",
    {
      mode: "embedded",
      schemaVersion: 2,
      input: inputDirectory,
      output: outputDirectory,
      signerId: signingKey.fingerprint,
      algorithms,
      hashAlgorithm: options.hashAlgorithm ?? "hash:sha-256",
      files: summary.count,
      bytes: summary.bytes,
      failures,
      sealed: options.seal,
    },
    failures.length === 0,
    failures.length === 0
      ? "V2 folder signing completed successfully."
      : "V2 folder signing completed with failures.",
  );
}

async function signFolderDetachedV2(
  inputDirectory: string,
  options: SignCliOptions,
  signingKey: MajikKey,
  expectedSigners?: ExpectedSignerV2[],
): Promise<CliResult> {
  const files = await readFolderFiles(inputDirectory);
  const outputDirectory = options.output ? resolveCliPath(options.output) : inputDirectory;
  if (outputDirectory !== inputDirectory) assertNotInsideInput(inputDirectory, outputDirectory);
  const failures: Array<{ path: string; error: string }> = [];
  const algorithms = options.algorithms ?? DEFAULT_SIGNATURE_ALGORITHMS;
  const policy = buildEnvelopePolicyOptionsV2(expectedSigners, options);

  for (const file of files) {
    try {
      const signed = await MajikSignatureEmbedV2.signFileDetached(file.blob, signingKey, {
        contentType: options.contentType,
        timestamp: options.timestamp,
        mimeType: file.mimeType,
        algorithms: algorithms as KeyId[],
        ...(options.hashAlgorithm ? { hashAlgorithm: options.hashAlgorithm } : {}),
        ...(policy ? { policy } : {}),
        validUntil: options.validUntil,
      });
      let envelope = signed.envelope;
      if (options.seal) {
        envelope = envelope.withSeal(signingKey.fingerprint, options.timestamp, options.hashAlgorithm);
      }
      const outputPath = join(outputDirectory, `${file.relativePath}.mjksig`);
      await writeBlob(outputPath, envelope.toMJKSIG(), options.overwrite);
    } catch (error) {
      const message = errorMessage(error);
      failures.push({ path: file.relativePath, error: message });
      if (!options.continueOnError) {
        throw new Error(`V2 detached folder signing stopped at "${file.relativePath}": ${message}`);
      }
    }
  }

  return result(
    "sign",
    {
      mode: "detached",
      schemaVersion: 2,
      input: inputDirectory,
      output: outputDirectory,
      signerId: signingKey.fingerprint,
      algorithms,
      hashAlgorithm: options.hashAlgorithm ?? "hash:sha-256",
      files: files.length,
      failures,
      sealed: options.seal,
    },
    failures.length === 0,
    failures.length === 0
      ? "V2 detached folder signing completed successfully."
      : "V2 detached folder signing completed with failures.",
  );
}

async function signFolderMapV2(
  inputDirectory: string,
  options: SignCliOptions,
  signingKey: MajikKey,
  expectedSigners?: ExpectedSignerV2[],
): Promise<CliResult> {
  const files = await readFolderFiles(inputDirectory);
  let map = MajikSignatureMapV2.empty(options.timestamp ?? new Date().toISOString());
  const failures: Array<{ path: string; error: string }> = [];
  const algorithms = options.algorithms ?? DEFAULT_SIGNATURE_ALGORITHMS;
  const policy = buildEnvelopePolicyOptionsV2(expectedSigners, options);

  for (const file of files) {
    try {
      const signed = await MajikSignatureEmbedV2.signFileDetached(file.blob, signingKey, {
        contentType: options.contentType,
        timestamp: options.timestamp,
        mimeType: file.mimeType,
        algorithms: algorithms as KeyId[],
        ...(options.hashAlgorithm ? { hashAlgorithm: options.hashAlgorithm } : {}),
        ...(policy ? { policy } : {}),
        validUntil: options.validUntil,
      });
      const envelope = options.seal
        ? signed.envelope.withSeal(signingKey.fingerprint, options.timestamp, options.hashAlgorithm)
        : signed.envelope;
      map = map.withEntry({
        path: file.relativePath,
        contentHash: signed.signature.contentHash.toJSON(),
        size: file.size,
        mimeType: file.mimeType,
        envelope: envelope.toJSON(),
      });
    } catch (error) {
      const message = errorMessage(error);
      failures.push({ path: file.relativePath, error: message });
      if (!options.continueOnError) {
        throw new Error(`V2 MJKSMAP creation stopped at "${file.relativePath}": ${message}`);
      }
    }
  }

  const mapBlob = map.toMJKSMAP();
  const mapPath = options.output
    ? resolveCliPath(options.output)
    : outputPathForMap(inputDirectory);
  await writeBlob(mapPath, mapBlob, options.overwrite);
  let bundlePath: string | undefined;
  if (options.bundle) {
    bundlePath = outputPathForMapBundle(inputDirectory, mapPath);
    await writeMapBundle(inputDirectory, files, mapPath, mapBlob, bundlePath, options.overwrite);
  }
  return result(
    "sign",
    {
      mode: "map",
      schemaVersion: 2,
      input: inputDirectory,
      map: mapPath,
      bundle: bundlePath,
      signerId: signingKey.fingerprint,
      algorithms,
      hashAlgorithm: options.hashAlgorithm ?? "hash:sha-256",
      files: files.length,
      entries: map.entries.length,
      failures,
      sealed: options.seal,
    },
    failures.length === 0,
    failures.length === 0
      ? "V2 MJKSMAP created successfully."
      : "V2 MJKSMAP created with failures.",
  );
}

async function cosignFolderMapV2(
  inputDirectory: string,
  options: SignCliOptions,
  signingKey: MajikKey,
): Promise<CliResult> {
  if (!options.cosignMapPath) {
    throw new Error("An existing map path is required for cosign mode.");
  }
  const files = await readFolderFiles(inputDirectory);
  const mapPath = resolveCliPath(options.cosignMapPath);
  let map = await MajikSignatureMapV2.fromMJKSMAP(await readBlob(mapPath));
  const failures: Array<{ path: string; error: string }> = [];
  let updatedEntries = 0;

  for (const file of files) {
    try {
      const bytes = new Uint8Array(await file.blob.arrayBuffer());
      const lookup = map.resolve(file.relativePath, bytes);
      if (!lookup.found || !lookup.entry) {
        throw new Error("File is not present in the supplied .mjksmap.");
      }
      if (lookup.hashMatches === false) {
        throw new Error("File content does not match the hash recorded in the .mjksmap.");
      }
      const signed = await MajikSignatureEmbedV2.signFileDetached(file.blob, signingKey, {
        contentType: lookup.entry.mimeType ?? file.mimeType,
        timestamp: options.timestamp,
        mimeType: lookup.entry.mimeType ?? file.mimeType,
        existingEnvelope: lookup.entry.envelope,
        algorithms: (options.algorithms ?? DEFAULT_SIGNATURE_ALGORITHMS) as KeyId[],
        ...(options.hashAlgorithm ? { hashAlgorithm: options.hashAlgorithm } : {}),
        validUntil: options.validUntil,
      });
      const envelope = options.seal
        ? signed.envelope.withSeal(signingKey.fingerprint, options.timestamp, options.hashAlgorithm)
        : signed.envelope;
      map = map.withEntry({ ...lookup.entry, envelope: envelope.toJSON() });
      updatedEntries++;
    } catch (error) {
      const message = errorMessage(error);
      failures.push({ path: file.relativePath, error: message });
      if (!options.continueOnError) {
        throw new Error(`V2 MJKSMAP cosigning stopped at "${file.relativePath}": ${message}`);
      }
    }
  }

  const outputMapPath = options.output ? resolveCliPath(options.output) : mapPath;
  const outputMapBlob = map.toMJKSMAP();
  await writeBlob(outputMapPath, outputMapBlob, options.overwrite || outputMapPath === mapPath);
  let bundlePath: string | undefined;
  if (options.bundle) {
    bundlePath = outputPathForMapBundle(inputDirectory, outputMapPath);
    await writeMapBundle(inputDirectory, files, outputMapPath, outputMapBlob, bundlePath, options.overwrite);
  }
  return result(
    "sign",
    {
      mode: "cosign-map",
      schemaVersion: 2,
      input: inputDirectory,
      map: outputMapPath,
      bundle: bundlePath,
      signerId: signingKey.fingerprint,
      files: files.length,
      updatedEntries,
      failures,
      sealed: options.seal,
    },
    failures.length === 0,
    failures.length === 0
      ? "V2 MJKSMAP cosigning completed successfully."
      : "V2 MJKSMAP cosigning completed with failures.",
  );
}


export async function runSign(options: SignCliOptions): Promise<CliResult> {
  if (options.schemaVersion === 3) return runSignV3(options);
  if (options.schemaVersion === 1 && (options.requiredSignerIds?.length || options.quorumSize !== undefined)) {
    throw new Error("--required-signer and --quorum require V2 signing.");
  }
  const inputPath = resolveCliPath(options.input);
  const kind = await getPathKind(inputPath);

  if (options.mode === "map" || options.mode === "cosign-map") {
    assertFolder(kind, "directory");
  }

  const signingKey = await loadSigningKey(options.keyPath);

  try {
    if (options.schemaVersion !== 1) {
      if (options.bundle && options.mode !== "map" && options.mode !== "cosign-map") {
        throw new Error("--bundle only applies to --map or --cosign-map.");
      }
      if (options.tsaTokenPath && (kind !== "file" || options.mode !== "detached")) {
        throw new Error("V2 --tsa-token is supported only for one detached file; a pre-issued digest token cannot be reused across a folder or map.");
      }
      const algorithms = options.algorithms ?? DEFAULT_SIGNATURE_ALGORITHMS;
      const expectedSignersV2 = options.allowKeyPaths.length > 0 || (options.requiredSignerIds?.length ?? 0) > 0
        ? await buildExpectedSignersV2(signingKey, options.allowKeyPaths, algorithms)
        : undefined;
      if (options.mode === "cosign-map" && (options.requiredSignerIds?.length || options.quorumSize !== undefined)) {
        throw new Error("--required-signer and --quorum cannot change an existing co-sign map policy.");
      }
      buildEnvelopePolicyOptionsV2(expectedSignersV2, options);
      if (options.mode === "cosign-map") return await cosignFolderMapV2(inputPath, options, signingKey);
      if (options.mode === "map") return await signFolderMapV2(inputPath, options, signingKey, expectedSignersV2);
      if (kind === "file" && options.mode === "embedded") {
        if (options.tsaTokenPath) throw new Error("--tsa-token requires detached signing.");
        return await signSingleEmbeddedFileV2(inputPath, options, signingKey, expectedSignersV2);
      }
      if (kind === "file" && options.mode === "detached") {
        return await signSingleDetachedFileV2(inputPath, options, signingKey, expectedSignersV2);
      }
      if (kind === "directory" && options.mode === "embedded") return await signFolderEmbeddedV2(inputPath, options, signingKey, expectedSignersV2);
      if (kind === "directory" && options.mode === "detached") return await signFolderDetachedV2(inputPath, options, signingKey, expectedSignersV2);
      throw new Error("Unsupported V2 signing mode.");
    }

    let expectedSigners: ExpectedSigner[] | undefined;

    if (options.allowKeyPaths.length > 0 && options.mode !== "cosign-map") {
      expectedSigners = await buildExpectedSigners(
        signingKey,
        options.allowKeyPaths,
      );
    }

    const tsa = await loadTsaToken(options.tsaTokenPath);

    if (tsa && options.mode !== "detached" && options.mode !== "cosign-map") {
      throw new Error("--tsa-token requires --detached or --cosign-map.");
    }

    if (kind === "file" && options.mode === "embedded") {
      if (options.bundle) {
        throw new Error("--bundle only applies to --map or --cosign-map.");
      }

      return await signSingleEmbeddedFile(
        inputPath,
        options,
        signingKey,
        expectedSigners,
      );
    }

    if (kind === "file" && options.mode === "detached") {
      if (options.bundle) {
        throw new Error("--bundle only applies to --map or --cosign-map.");
      }

      return await signSingleDetachedFile(
        inputPath,
        options,
        signingKey,
        expectedSigners,
        tsa,
      );
    }

    if (kind === "directory" && options.mode === "embedded") {
      if (options.output) {
        assertNotInsideInput(inputPath, resolveCliPath(options.output));
      }

      if (options.bundle) {
        throw new Error("--bundle only applies to --map or --cosign-map.");
      }

      return await signFolderEmbedded(
        inputPath,
        options,
        signingKey,
        expectedSigners,
      );
    }

    if (kind === "directory" && options.mode === "detached") {
      if (options.output) {
        assertNotInsideInput(inputPath, resolveCliPath(options.output));
      }

      if (options.bundle) {
        throw new Error("--bundle only applies to --map or --cosign-map.");
      }

      return await signFolderDetached(
        inputPath,
        options,
        signingKey,
        expectedSigners,
        tsa,
      );
    }

    if (options.mode === "map") {
      return await signFolderMap(
        inputPath,
        options,
        signingKey,
        expectedSigners,
      );
    }

    if (options.mode === "cosign-map") {
      return await cosignFolderMap(inputPath, options, signingKey, tsa);
    }

    throw new Error("Unsupported signing mode.");
  } finally {
    lockKey(signingKey);
  }
}

async function verifyOneEmbeddedFile(
  inputPath: string,
  options: VerifyCliOptions,
  trustedKey?: MajikKey,
): Promise<CliResult> {
  const blob = await readBlob(inputPath);

  const signatures = await MajikSignature.extractFrom(blob);

  if (signatures.length === 0) {
    return result(
      "verify",
      {
        input: inputPath,
        verdict: "unsigned",
        signatures: [],
        reason: "No embedded Majik Signature envelope was found.",
      },
      false,
      "File is unsigned.",
    );
  }

  let verificationResults: VerificationResult[] = [];

  if (trustedKey) {
    verificationResults = await MajikSignature.verifyFile(blob, trustedKey, {
      mimeType: mimeTypeForPath(inputPath),
    });
  } else {
    for (const signature of signatures) {
      const publicKeys = signature.extractPublicKeys();

      const current = await MajikSignature.verifyFile(blob, publicKeys, {
        expectedSignerId: signature.signerId,
        mimeType: mimeTypeForPath(inputPath),
      });

      verificationResults.push(...current);
    }
  }

  const allValid =
    verificationResults.length > 0 &&
    verificationResults.every((verification) => verification.valid === true);

  let orderResult: unknown;

  if (options.order.length > 0) {
    const signatureById = new Map(
      signatures.map((signature) => [signature.signerId, signature]),
    );

    const expectedOrder: ExpectedSigner[] = [];

    for (const signerId of options.order) {
      const signature = signatureById.get(signerId);

      if (!signature) {
        return result(
          "verify",
          {
            input: inputPath,
            verdict: "invalid-order",
            signatures: verificationResults,
            reason: `Signer "${signerId}" does not exist in the envelope.`,
          },
          false,
          "Signing order is invalid.",
        );
      }

      expectedOrder.push(expectedSignerFromSignature(signature));
    }

    orderResult = await MajikSignature.verifyFileOrder(blob, expectedOrder, {
      mimeType: mimeTypeForPath(inputPath),
      strict: options.strict,
    });
  }

  const orderValid =
    !orderResult ||
    (typeof orderResult === "object" &&
      orderResult !== null &&
      "valid" in orderResult &&
      (orderResult as { valid: boolean }).valid);

  const valid = allValid && orderValid;

  return result(
    "verify",
    {
      input: inputPath,
      verdict: valid ? "valid" : "invalid",
      signatures: verificationResults,
      order: orderResult,
      reason: valid
        ? undefined
        : verificationResults.find((item) => !item.valid)?.reason,
    },
    valid,
    valid ? "Signature verification passed." : "Signature verification failed.",
  );
}

async function verifyOneDetachedFile(
  inputPath: string,
  detachedPath: string,
  options: VerifyCliOptions,
  trustedKey?: MajikKey,
): Promise<CliResult> {
  const inputBlob = await readBlob(inputPath);

  const envelopeBlob = await readBlob(detachedPath);

  const envelope = await MajikSignatureEnvelope.fromMJKSIG(envelopeBlob);

  if (envelope.signatures.length === 0) {
    return result(
      "verify",
      {
        input: inputPath,
        detached: detachedPath,
        verdict: "unsigned",
        signatures: [],
      },
      false,
      "Detached envelope contains no signatures.",
    );
  }

  let verificationResults: VerificationResult[] = [];

  if (trustedKey) {
    verificationResults = await MajikSignature.verifyFileDetached(
      inputBlob,
      envelope,
      trustedKey,
      {
        mimeType: mimeTypeForPath(inputPath),
      },
    );
  } else {
    for (const signature of envelope.signatures) {
      const publicKeys = {
        signerId: signature.signerId,
        edPublicKey: Buffer.from(signature.signerEdPublicKey, "base64"),
        mlDsaPublicKey: Buffer.from(signature.signerMlDsaPublicKey, "base64"),
      };

      const current = await MajikSignature.verifyFileDetached(
        inputBlob,
        envelope,
        publicKeys,
        {
          expectedSignerId: signature.signerId,
          mimeType: mimeTypeForPath(inputPath),
        },
      );

      verificationResults.push(...current);
    }
  }

  const allValid =
    verificationResults.length > 0 &&
    verificationResults.every((verification) => verification.valid === true);

  let orderResult: unknown;

  if (options.order.length > 0) {
    const expectedOrder: ExpectedSigner[] = [];

    for (const signerId of options.order) {
      const signature = envelope.signatures.find(
        (entry) => entry.signerId === signerId,
      );

      if (!signature) {
        return result(
          "verify",
          {
            input: inputPath,
            detached: detachedPath,
            verdict: "invalid-order",
            signatures: verificationResults,
            reason: `Signer "${signerId}" does not exist in the detached envelope.`,
          },
          false,
          "Signing order is invalid.",
        );
      }

      expectedOrder.push(
        expectedSignerFromSignature(
          MajikSignature.fromJSON(JSON.stringify(signature)),
        ),
      );
    }

    orderResult = await MajikSignature.verifyFileDetachedOrder(
      inputBlob,
      envelope,
      expectedOrder,
      {
        mimeType: mimeTypeForPath(inputPath),
        strict: options.strict,
      },
    );
  }

  const orderValid =
    !orderResult ||
    (typeof orderResult === "object" &&
      orderResult !== null &&
      "valid" in orderResult &&
      (orderResult as { valid: boolean }).valid);

  const valid = allValid && orderValid;

  return result(
    "verify",
    {
      input: inputPath,
      detached: detachedPath,
      verdict: valid ? "valid" : "invalid",
      signatures: verificationResults,
      order: orderResult,
      sealed: envelope.sealHash !== undefined,
      seal:
        envelope.sealHash !== undefined
          ? {
              sealHash: envelope.sealHash,
              sealTimestamp: envelope.sealTimestamp,
              sealedBy: envelope.sealedBy,
            }
          : undefined,
      reason: valid
        ? undefined
        : verificationResults.find((item) => !item.valid)?.reason,
    },
    valid,
    valid
      ? "Detached signature verification passed."
      : "Detached signature verification failed.",
  );
}

async function verifyMapFolder(
  inputDirectory: string,
  mapPath: string,
  options: VerifyCliOptions,
  trustedKey?: MajikKey,
): Promise<CliResult> {
  const files = await readFolderFiles(inputDirectory);

  const mapBlob = await readBlob(mapPath);

  const map = await MajikSignatureMap.fromMJKSMAP(mapBlob);

  const fileResults: unknown[] = [];
  const accountedFor = new Set<string>();

  for (const file of files) {
    const direct = await map.findEntry(file.relativePath, file.blob);

    let entry = direct.found && direct.entry ? direct.entry : undefined;

    let relocatedFrom: string | undefined;

    if (!entry) {
      const matches = await map.findEntriesByHash(file.blob);

      if (matches.length === 1) {
        entry = matches[0];
        relocatedFrom = entry.path;
      }
    }

    if (!entry) {
      fileResults.push({
        path: file.relativePath,
        status: "not_in_map",
        reason: "The file is not represented by the supplied .mjksmap.",
      });
      continue;
    }

    accountedFor.add(entry.path);

    if (direct.found && direct.hashMatches === false) {
      fileResults.push({
        path: file.relativePath,
        status: "tampered",
        reason:
          "The file content does not match the content hash recorded in the map.",
      });
      continue;
    }

    const envelope = MajikSignatureEnvelope.fromJSON(entry.envelope);

    const signatures = envelope.signatures;

    let verificationResults: VerificationResult[] = [];

    if (trustedKey) {
      verificationResults = await MajikSignature.verifyFileDetached(
        file.blob,
        envelope,
        trustedKey,
        {
          mimeType: entry.mimeType ?? file.mimeType,
        },
      );
    } else {
      for (const signature of signatures) {
        const publicKeys = {
          signerId: signature.signerId,
          edPublicKey: Buffer.from(signature.signerEdPublicKey, "base64"),
          mlDsaPublicKey: Buffer.from(signature.signerMlDsaPublicKey, "base64"),
        };

        const current = await MajikSignature.verifyFileDetached(
          file.blob,
          envelope,
          publicKeys,
          {
            expectedSignerId: signature.signerId,
            mimeType: entry.mimeType ?? file.mimeType,
          },
        );

        verificationResults.push(...current);
      }
    }

    const cryptoValid =
      verificationResults.length > 0 &&
      verificationResults.every((verification) => verification.valid);

    let orderResult: unknown | undefined;

    if (options.order.length > 0) {
      const expectedOrder: ExpectedSigner[] = [];

      for (const signerId of options.order) {
        const signature = signatures.find((item) => item.signerId === signerId);

        if (!signature) {
          orderResult = {
            valid: false,
            reason: `Signer "${signerId}" does not exist in the envelope.`,
          };

          break;
        }

        expectedOrder.push(
          expectedSignerFromSignature(
            MajikSignature.fromJSON(JSON.stringify(signature)),
          ),
        );
      }

      if (
        !orderResult ||
        (typeof orderResult === "object" &&
          orderResult !== null &&
          !("valid" in orderResult))
      ) {
        orderResult = await MajikSignature.verifyFileDetachedOrder(
          file.blob,
          envelope,
          expectedOrder,
          {
            mimeType: entry.mimeType ?? file.mimeType,
            strict: options.strict,
          },
        );
      }
    }

    const orderValid =
      !orderResult ||
      (typeof orderResult === "object" &&
        orderResult !== null &&
        "valid" in orderResult &&
        (
          orderResult as {
            valid: boolean;
          }
        ).valid);

    fileResults.push({
      path: file.relativePath,
      status: cryptoValid && orderValid ? "verified" : "invalid",
      relocatedFrom,
      signatures: verificationResults,
      order: orderResult,
      reason:
        cryptoValid && orderValid
          ? undefined
          : (verificationResults.find((item) => !item.valid)?.reason ??
            "Signature or signing-order verification failed."),
    });
  }

  const missing = map.entries
    .map((entry) => entry.path)
    .filter((path) => !accountedFor.has(path));

  if (missing.length > 0) {
    for (const path of missing) {
      fileResults.push({
        path,
        status: "not_in_map",
        reason:
          "The map contains this path, but the file was not supplied for verification.",
      });
    }
  }

  const invalidCount = fileResults.filter((item) => {
    if (typeof item !== "object" || item === null) {
      return true;
    }

    const status = (
      item as {
        status?: string;
      }
    ).status;

    return status !== "verified";
  }).length;

  const allValid = fileResults.length === 0 || invalidCount === 0;

  return result(
    "verify",
    {
      input: inputDirectory,
      map: mapPath,
      verdict: allValid ? "valid" : "invalid",
      files: fileResults,
      missing,
    },
    allValid,
    allValid ? "MJKSMAP verification passed." : "MJKSMAP verification failed.",
  );
}

/** Execute CLI verification and return per-file signer results and an aggregate summary. */
async function verifyV2MapFolder(
  inputDirectory: string,
  mapPath: string,
  options: VerifyCliOptions,
  trustedKey: MajikKey | undefined,
  publicDescriptors: readonly ExpectedSignerV2[],
): Promise<CliResult> {
  const files = await readFolderFiles(inputDirectory);
  const map = await MajikSignatureMapV2.fromMJKSMAP(await readBlob(mapPath));
  const accountedFor = new Set<string>();
  const fileResults: Array<{
    path: string;
    status: "verified" | "invalid" | "tampered" | "not_in_map";
    reason?: string;
    signatures?: unknown[];
    order?: unknown;
    cryptographicallyValid?: boolean;
    trusted?: boolean;
    policyIntegrity?: PolicyIntegrityV2;
    policyEvaluation?: PolicyEvaluationV2;
  }> = [];

  for (const file of files) {
    accountedFor.add(file.relativePath);
    const entry = map.getByPath(file.relativePath);
    if (!entry) {
      fileResults.push({ path: file.relativePath, status: "not_in_map", cryptographicallyValid: false, trusted: false, reason: "The file is not present in the supplied .mjksmap." });
      continue;
    }
    const bytes = new Uint8Array(await file.blob.arrayBuffer());
    const resolved = map.resolve(file.relativePath, bytes);
    if (!resolved.hashMatches) {
      fileResults.push({ path: file.relativePath, status: "tampered", cryptographicallyValid: false, trusted: false, reason: "The file bytes do not match the algorithm-tagged digest in the manifest." });
      continue;
    }
    const envelope = MajikSignatureEnvelopeV2.fromJSON(entry.envelope);
    let expectedSigners: ExpectedSignerV2[];
    try {
      expectedSigners = expectedSignersForEnvelopeV2(envelope, trustedKey, publicDescriptors);
    } catch (error) {
      fileResults.push({
        path: file.relativePath,
        status: "invalid",
        reason: errorMessage(error),
        signatures: [],
        cryptographicallyValid: false,
        trusted: false,
      });
      continue;
    }
    const verification = await MajikSignatureEmbedV2.verifyFileDetached(file.blob, envelope, {
      mimeType: entry.mimeType ?? file.mimeType,
      ...(expectedSigners.length > 0 ? { expectedSigners } : {}),
      allowEmbeddedSigners: !options.requireTrusted,
      requireTrustedSigners: Boolean(options.requireTrusted),
      ...(options.requiredSignerIds?.length ? { requiredSigners: options.requiredSignerIds } : {}),
      ...(options.quorumSize !== undefined
        ? { quorum: { minimumSigners: options.quorumSize } }
        : {}),
    });
    let order: { valid: boolean; expected: string[]; actual: string[] } | undefined;
    if (options.order.length > 0) {
      const chronological = [...envelope.signatures]
        .sort((a, b) => Date.parse(a.timestamp) - Date.parse(b.timestamp) ||
          (a.signerId < b.signerId ? -1 : a.signerId > b.signerId ? 1 : 0))
        .map((signature) => signature.signerId);
      const actual = options.strict ? chronological : chronological.filter((id) => options.order.includes(id));
      const expected = options.strict ? options.order : options.order.filter((id) => chronological.includes(id));
      order = { valid: expected.length === actual.length && expected.every((id, index) => id === actual[index]), expected, actual };
    }
    const valid = verification.valid && (order?.valid ?? true);
    fileResults.push({
      path: file.relativePath,
      status: valid ? "verified" : "invalid",
      signatures: verification.results,
      order,
      cryptographicallyValid: verification.cryptographicallyValid,
      trusted: verification.trusted,
      policyIntegrity: verification.policyIntegrity,
      policyEvaluation: verification.policyEvaluation,
      reason: valid ? undefined : verification.reason ?? (order && !order.valid ? "Signing order does not match." : "V2 signature verification failed."),
    });
  }

  const missing = map.entries.map((entry) => entry.path).filter((path) => !accountedFor.has(path));
  for (const path of missing) {
    fileResults.push({ path, status: "not_in_map", cryptographicallyValid: false, trusted: false, reason: "The map contains this path, but the file was not supplied for verification." });
  }
  const allValid = fileResults.every((file) => file.status === "verified");
  const allCryptographicallyValid =
    fileResults.length > 0 &&
    fileResults.every((file) => file.cryptographicallyValid === true);
  const allIdentityTrusted =
    fileResults.length > 0 &&
    fileResults.every((file) => file.trusted === true);
  return result("verify", {
    input: inputDirectory, map: mapPath, schemaVersion: 2,
    verdict: allValid ? "valid" : "invalid",
    valid: allValid,
    cryptographicallyValid: allCryptographicallyValid,
    trusted: allIdentityTrusted,
    files: fileResults, missing, entries: map.size,
  }, allValid, allValid
    ? allIdentityTrusted
      ? "V2 MJKSMAP verification passed with trusted signer keys."
      : "V2 MJKSMAP cryptographic verification passed; one or more signer identities rely on embedded keys."
    : "V2 MJKSMAP verification failed.");
}

async function verifyV2File(
  inputPath: string,
  options: VerifyCliOptions,
  trustedKey: MajikKey | undefined,
  publicDescriptors: readonly ExpectedSignerV2[],
): Promise<CliResult> {
  if (options.mapPath) {
    return verifyV2MapFolder(inputPath, resolveCliPath(options.mapPath), options, trustedKey, publicDescriptors);
  }

  const file = await readBlob(inputPath);
  const expectedEnvelope = options.detachedPath
    ? await MajikSignatureEnvelopeV2.fromMJKSIG(
        await readBlob(resolveCliPath(options.detachedPath)),
      )
    : (await MajikSignatureEmbedV2.extractEnvelope(file, {
        mimeType: mimeTypeForPath(inputPath),
      })).envelope;

  if (!expectedEnvelope) {
    return result(
      "verify",
      {
        input: inputPath,
        detached: options.detachedPath,
        schemaVersion: 2,
        verdict: "unsigned",
        signatures: [],
        reason: "No embedded v2 or migrated signature envelope was found.",
      },
      false,
      "File is unsigned.",
    );
  }

  let expectedSigners: ExpectedSignerV2[];
  try {
    expectedSigners = expectedSignersForEnvelopeV2(expectedEnvelope, trustedKey, publicDescriptors);
  } catch (error) {
    return result(
      "verify",
      {
        input: inputPath,
        detached: options.detachedPath,
        schemaVersion: 2,
        verdict: "invalid",
        signatures: [],
        reason: errorMessage(error),
      },
      false,
      "Trusted signer could not be resolved.",
    );
  }

  const verificationOptions = {
    mimeType: mimeTypeForPath(inputPath),
    ...(expectedSigners.length > 0 ? { expectedSigners } : {}),
    allowEmbeddedSigners: !options.requireTrusted,
    requireTrustedSigners: Boolean(options.requireTrusted),
    ...(options.requiredSignerIds?.length ? { requiredSigners: options.requiredSignerIds } : {}),
    ...(options.quorumSize !== undefined
      ? { quorum: { minimumSigners: options.quorumSize } }
      : {}),
  };
  const verification = options.detachedPath
    ? await MajikSignatureEmbedV2.verifyFileDetached(file, expectedEnvelope, verificationOptions)
    : await MajikSignatureEmbedV2.verifyFile(file, verificationOptions);

  let orderResult: { valid: boolean; expected: string[]; actual: string[] } | undefined;
  if (options.order.length > 0) {
    const chronological = [...(verification.envelope?.signatures ?? [])]
      .sort((a, b) => Date.parse(a.timestamp) - Date.parse(b.timestamp) ||
        (a.signerId < b.signerId ? -1 : a.signerId > b.signerId ? 1 : 0))
      .map((entry) => entry.signerId);
    const actual = options.strict
      ? chronological
      : chronological.filter((signer) => options.order.includes(signer));
    const expected = options.strict
      ? options.order
      : options.order.filter((signer) => chronological.includes(signer));
    orderResult = { valid: expected.length === actual.length && expected.every((id, i) => id === actual[i]), expected, actual };
  }
  const accepted = verification.valid && (orderResult?.valid ?? true);
  return result(
    "verify",
    {
      input: inputPath,
      detached: options.detachedPath,
      schemaVersion: 2,
      verdict: accepted ? "valid" : "invalid",
      valid: verification.valid,
      cryptographicallyValid: verification.cryptographicallyValid,
      trusted: verification.trusted,
      algorithms: verification.envelope?.alg ?? [],
      signatures: verification.results,
      order: orderResult,
      policyIntegrity: verification.policyIntegrity,
      policyEvaluation: verification.policyEvaluation,
      versionChainIntegrity: verification.versionChainIntegrity,
      sealIntegrity: verification.sealIntegrity,
      sealed: verification.envelope?.isSealed ?? false,
      reason: verification.reason ?? (
        options.requireTrusted && !verification.trusted
          ? "Every signature must be verified against a caller-supplied trusted public key."
          : undefined
      ),
    },
    accepted,
    accepted
      ? verification.trusted
        ? "V2 signature verification passed with trusted signer keys."
        : "V2 cryptographic verification passed; one or more signer identities rely on embedded keys."
      : orderResult && !orderResult.valid
        ? "V2 signature cryptography passed, but signing order did not match."
        : "V2 signature verification failed.",
  );
}

export async function runVerify(options: VerifyCliOptions): Promise<CliResult> {
  if (options.schemaVersion === 3) return runVerifyV3(options);
  const inputPath = resolveCliPath(options.input);

  if (options.schemaVersion === 2) {
    const kind = await getPathKind(inputPath);
    assertFolder(kind, options.mapPath ? "directory" : "file");
    const trustedKey = options.keyPath
      ? await loadMajikKey(options.keyPath)
      : undefined;
    const publicDescriptors = await Promise.all(
      (options.trustedSignerPaths ?? []).map(loadTrustedSignerDescriptorV2),
    );
    try {
      return await verifyV2File(inputPath, options, trustedKey, publicDescriptors);
    } finally {
      if (trustedKey?.isUnlocked) lockKey(trustedKey);
    }
  }

  if (
    options.requireTrusted ||
    options.trustedSignerPaths?.length ||
    options.requiredSignerIds?.length ||
    options.quorumSize !== undefined
  ) {
    throw new Error("--require-trusted, --trusted-signer, --required-signer, and --quorum are available only for V2 verification.");
  }

  const kind = await getPathKind(inputPath);

  let trustedKey: MajikKey | undefined;

  if (options.keyPath) {
    trustedKey = await loadMajikKey(options.keyPath);
  }

  try {
    if (options.mapPath) {
      assertFolder(kind, "directory");

      if (options.detachedPath) {
        throw new Error("--map and --detached cannot be combined.");
      }

      return await verifyMapFolder(
        inputPath,
        resolveCliPath(options.mapPath),
        options,
        trustedKey,
      );
    }

    if (options.detachedPath) {
      assertFolder(kind, "file");

      return await verifyOneDetachedFile(
        inputPath,
        resolveCliPath(options.detachedPath),
        options,
        trustedKey,
      );
    }

    if (kind !== "file") {
      throw new Error(
        "Embedded verification currently requires a single file. " +
          "Use --map for folder verification.",
      );
    }

    return await verifyOneEmbeddedFile(inputPath, options, trustedKey);
  } finally {
    /**
     * Verification never requires private key material, so there is normally
     * nothing to wipe here. Keeping this branch makes the ownership explicit
     * if that changes later.
     */
    if (trustedKey?.isUnlocked) {
      lockKey(trustedKey);
    }
  }
}

/** Seal the embedded envelope in the requested file and return the updated output metadata. */
async function runSealV1(
  options: SealCliOptions,
  key: MajikKey,
  inputPath: string,
): Promise<CliResult> {
  const isDetached = extname(inputPath).toLowerCase() === ".mjksig";

  if (isDetached) {
    let envelope = await readSignatureEnvelopeFromFile(inputPath);
    envelope = envelope.withSeal(key.fingerprint, options.timestamp);

    const outputPath = options.output ? resolveCliPath(options.output) : inputPath;
    await writeBlob(
      outputPath,
      envelope.toMJKSIG(),
      options.overwrite || outputPath === inputPath,
    );

    return result(
      "seal",
      {
        input: inputPath,
        output: outputPath,
        schemaVersion: 1,
        sealedBy: envelope.sealedBy,
        sealTimestamp: envelope.sealTimestamp,
        sealHash: envelope.sealHash,
      },
      true,
      "Detached v1 envelope sealed successfully.",
    );
  }

  const source = await readBlob(inputPath);
  const sealed = await MajikSignature.seal(source, key, {
    mimeType: mimeTypeForPath(inputPath),
    timestamp: options.timestamp,
  });

  const outputPath = options.output ? resolveCliPath(options.output) : inputPath;
  await writeBlob(
    outputPath,
    sealed.blob,
    options.overwrite || outputPath === inputPath,
  );

  return result(
    "seal",
    {
      input: inputPath,
      output: outputPath,
      schemaVersion: 1,
      sealedBy: sealed.sealInfo.sealedBy,
      sealTimestamp: sealed.sealInfo.sealTimestamp,
      sealHash: sealed.sealInfo.sealHash,
    },
    true,
    "Embedded v1 envelope sealed successfully.",
  );
}

export async function runSeal(options: SealCliOptions): Promise<CliResult> {
  const inputPath = resolveCliPath(options.input);
  const kind = await getPathKind(inputPath);
  assertFolder(kind, "file");
  if (options.schemaVersion === 3) return runSealV3(options);
  const key = await loadSigningKey(options.keyPath);
  try {
    if (options.schemaVersion === 1) {
      return await runSealV1(options, key, inputPath);
    }
    const isDetached = extname(inputPath).toLowerCase() === ".mjksig";
    let envelope: MajikSignatureEnvelopeV2;
    let outputBlob: Blob;
    if (isDetached) {
      envelope = await MajikSignatureEnvelopeV2.fromMJKSIG(await readBlob(inputPath));
      envelope = envelope.withSeal(key.fingerprint, options.timestamp, options.hashAlgorithm);
      outputBlob = envelope.toMJKSIG();
    } else {
      const sealed = await MajikSignatureEmbedV2.sealFile(await readBlob(inputPath), key.fingerprint, {
        mimeType: mimeTypeForPath(inputPath),
        timestamp: options.timestamp,
        hashAlgorithm: options.hashAlgorithm,
      });
      envelope = sealed.envelope;
      outputBlob = sealed.blob;
    }
    const outputPath = options.output ? resolveCliPath(options.output) : inputPath;
    await writeBlob(outputPath, outputBlob, options.overwrite || outputPath === inputPath);
    return result("seal", {
      input: inputPath,
      output: outputPath,
      schemaVersion: 2,
      sealedBy: envelope.seal?.sealedBy,
      sealTimestamp: envelope.seal?.timestamp,
      sealHash: envelope.seal?.hash.toJSON(),
    }, true, isDetached ? "Detached v2 envelope sealed successfully." : "Embedded v2 envelope sealed successfully.");
  } finally {
    lockKey(key);
  }
}

/** Evaluate a key against the embedded envelope's signing policy without creating a signature. */
/** Evaluate a key against the embedded envelope's signing policy without creating a signature. */
export async function runCanSign(
  options: CanSignCliOptions,
): Promise<CliResult> {
  const inputPath = resolveCliPath(options.input);
  assertFolder(await getPathKind(inputPath), "file");
  const key = await loadSigningKey(options.keyPath);
  try {
    const v3Result = await canSignV3IfPresent(inputPath, key);
    if (v3Result) return v3Result;
    const blob = await readBlob(inputPath);
    const extracted = await MajikSignatureEmbedV2.extractEnvelope(blob, {
      mimeType: mimeTypeForPath(inputPath),
    });
    const envelope = extracted.envelope;
    // An unsigned file has no restrictive signer policy: a valid signing key
    // is permitted to create the first signature.
    if (!envelope) {
      MajikSignatureEmbedV2.expectedSignerFromKey(key);
      return result(
        "can-sign",
        { input: inputPath, permitted: true, reason: undefined },
        true,
        "The unsigned file can be signed by this key.",
      );
    }
    if (envelope.isSealed) {
      return result(
        "can-sign",
        { input: inputPath, permitted: false, reason: "The envelope is sealed." },
        false,
        "The envelope is sealed.",
      );
    }
    const allowlist = envelope.allowlist;
    if (allowlist) {
      const expected = allowlist.find((entry) => entry.signerId === key.fingerprint);
      if (!expected) {
        return result(
          "can-sign",
          { input: inputPath, permitted: false, reason: "The key is not present in the signer allowlist." },
          false,
          "This key is not allowed to sign.",
        );
      }
      const actual = MajikSignatureEmbedV2.expectedSignerFromKey(
        key,
        expected.keys.map((entry) => entry.id),
      );
      const expectedKeys = new Map(expected.keys.map((entry) => [entry.id, entry.publicKey]));
      const permitted = actual.keys.length === expected.keys.length &&
        actual.keys.every((entry) => expectedKeys.get(entry.id) === entry.publicKey);
      return result(
        "can-sign",
        {
          input: inputPath,
          permitted,
          reason: permitted ? undefined : "The key's public key set does not match the allowlist.",
        },
        permitted,
        permitted ? "The file can be signed by this key." : "The file cannot be signed by this key.",
      );
    }
    MajikSignatureEmbedV2.expectedSignerFromKey(key);
    return result(
      "can-sign",
      { input: inputPath, permitted: true, reason: undefined },
      true,
      "The file can be signed by this key.",
    );
  } finally {
    lockKey(key);
  }
}

/** Extract and summarize envelope metadata without treating presence as cryptographic verification. */
export async function runInspect(
  options: InspectCliOptions,
): Promise<CliResult> {
  const inputPath = resolveCliPath(options.input);
  assertFolder(await getPathKind(inputPath), "file");
  const blob = await readBlob(inputPath);
  const v3Result = await inspectV3IfPresent(options, inputPath);
  if (v3Result) return v3Result;
  const isDetached = extname(inputPath).toLowerCase() === ".mjksig";
  const envelope = isDetached
    ? await MajikSignatureEnvelopeV2.fromMJKSIG(blob)
    : (await MajikSignatureEmbedV2.extractEnvelope(blob, { mimeType: mimeTypeForPath(inputPath) })).envelope;
  return result("inspect", {
    input: inputPath,
    schemaVersion: envelope?.version ?? null,
    signed: Boolean(envelope && envelope.signatures.length > 0),
    envelope: envelope?.toJSON() ?? null,
    algorithms: envelope?.alg ?? [],
    sealed: envelope?.isSealed ?? false,
  }, true, envelope ? "Signature envelope inspected successfully." : "The file does not contain a Majik Signature envelope.");
}


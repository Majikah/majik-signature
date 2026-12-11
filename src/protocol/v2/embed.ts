/**
 * majik-embed-v2.ts
 *
 * V2-first file orchestration using the established FormatHandler adapters
 * and the algorithm-agile MajikSignatureRecordV2 / envelope runtime.
 */

import type { MajikKey } from "@majikah/majik-key";
import type { MajikKeyFingerprint } from "@majikah/majik-key";
import type {
  FileLike,
  MajikSignerPublicKeys,
  RevisionCheckStatus,
  RevisionSetVerification,
} from "../v1/types.js";
import type { SignatureOrderResultV2, VerifySignatureOrderV2Options } from "./order.js";
import { verifySignatureOrderV2 } from "./order.js";
import type {
  ExpectedSignerV2,
  FileVersionV2Input,
  MultiSigEnvelopeV2JSON,
  EnvelopePolicyOptionsV2,
  PolicyIntegrityV2,
} from "./types.js";
import {
  DEFAULT_SIGNATURE_ALGORITHMS,
  resolveSignatureAlgorithms,
} from "../../core/signature/index.js";
import {
  HASH_ALGORITHM_ID,
  MajikHash,
  type HashAlgorithmId,
} from "../../core/hash/index.js";
import {
  MajikSignatureRecordV2,
  type SignOptionsV2,
  type VerificationResultV2,
  type VerifyOptionsV2,
} from "./signature.js";
import {
  MajikSignatureEnvelopeV2,
  type SealVerificationV2,
} from "./envelope.js";
import type { FormatHandler } from "../../core/embed/types.js";
import { FormatHandlerRegistry } from "../../core/embed/registry.js";
import {
  PdfHandler,
  PngHandler,
  JpegHandler,
  WavHandler,
  Mp3Handler,
  Mp4Handler,
  FlacHandler,
  MkvHandler,
  OfficeHandler,
  TextHandler,
  MsixHandler,
} from "../../core/embed/handlers/index.js";
import { FallbackHandler } from "../../core/embed/fallback.js";
import {
  bytesToBlob,
  detectMimeType,
  normalizeToBytes,
} from "../../core/embed/utils.js";
import { serializeEmbeddedEnvelopeV2, parseEmbeddedEnvelopeV2 } from "../../core/embed/embedded-envelope-codec-v2.js";
import { MajikSignatureValidationError } from "../../core/errors.js";
import { bytesToBase64 } from "../../core/hash/index.js";

const REGISTRY = new FormatHandlerRegistry()
  .register(new PdfHandler())
  .register(new PngHandler())
  .register(new JpegHandler())
  .register(new WavHandler())
  .register(new Mp3Handler())
  .register(new Mp4Handler())
  .register(new FlacHandler())
  .register(new MkvHandler())
  .register(new OfficeHandler())
  .register(new TextHandler())
  .register(new MsixHandler());

/** Options for creating or extending a V2 embedded or detached file signature. */
export interface SignFileV2Options extends SignOptionsV2 {
  /** Existing detached or embedded v2 envelope to extend. */
  existingEnvelope?: EnvelopeInputV2;
  /** Exact revision entry supplied by a workflow service; validated against file bytes. */
  fileVersion?: FileVersionV2Input;
  mimeType?: string;
  forceFallback?: boolean;
  /** One versioned issuer policy containing signer admission and algorithm rules. */
  policy?: EnvelopePolicyOptionsV2;
  /** @deprecated Maps to policy.signers when establishing a new envelope. */
  expectedSigners?: readonly ExpectedSignerV2[];
  message?: string;
}

/** Options that define signer trust and format handling during V2 file verification. */
export interface VerifyFileV2Options extends VerifyOptionsV2 {
  /** Verify non-listed signers with embedded keys while keeping their trust source explicit. */
  allowEmbeddedSigners?: boolean;
  mimeType?: string;
  expectedSigners?: readonly ExpectedSignerV2[];
  forceFallback?: boolean;
}

/** Per-signature V2 file result, including where the verification key came from. */
export interface FileSignatureVerificationV2 extends VerificationResultV2 {
  keySource: "caller" | "embedded";
  handler: string;
}

/** Aggregate outcome for verifying all signatures and envelope integrity in a file. */
export interface FileVerificationV2 {
  valid: boolean;
  results: FileSignatureVerificationV2[];
  envelope?: MajikSignatureEnvelopeV2;
  handler?: string;
  mimeType?: string;
  policyIntegrity: PolicyIntegrityV2;
  versionChainIntegrity: { valid: boolean; reason?: string };
  sealIntegrity: SealVerificationV2;
  reason?: string;
}

/** V2 signing-order options, including caller-trusted TSA public keys. */
export interface VerifyFileOrderV2Options extends VerifyFileV2Options {
  strict?: boolean;
  trustedTsaSigners?: readonly ExpectedSignerV2[];
}

/** Resolver for algorithm-agile V2 signer identities. */
export type ResolveExpectedSignerV2 = (
  signerId: string,
) => ExpectedSignerV2 | MajikSignerPublicKeys | Promise<ExpectedSignerV2 | MajikSignerPublicKeys>;

/** Archive-assisted per-revision result with algorithm and trust-source metadata. */
export interface RevisionCheckResultV2 {
  version: number;
  status: RevisionCheckStatus;
  signerId?: MajikKeyFingerprint;
  reason?: string;
  contentHash?: ReturnType<MajikHash["toJSON"]>;
  keySource?: "caller" | "embedded";
}

/** V2 archive-assisted result. All revision bytes are verified, not just the final file. */
export interface RevisionSetVerificationV2 extends RevisionSetVerification {
  version: 2;
  results: RevisionCheckResultV2[];
  policyIntegrity: PolicyIntegrityV2;
  versionChainIntegrity: { valid: boolean; reason?: string };
  sealIntegrity: SealVerificationV2;
}

/** Options for verifying archived V2 file revisions. */
export interface VerifyFileRevisionsV2Options extends VerifyFileV2Options {
  /** Resolve a V2 key descriptor or a legacy Ed25519/ML-DSA key pair. */
  resolveExpectedSigner?: ResolveExpectedSignerV2;
  /** @deprecated Use resolveExpectedSigner. Retained for client migration compatibility. */
  resolvePublicKeys?: ResolveExpectedSignerV2;
}

/** Filesystem/browser result returned after signing and embedding a V2 envelope. */
export interface SignFileV2Result {
  blob: Blob;
  envelope: MajikSignatureEnvelopeV2;
  signature: MajikSignatureRecordV2;
  handler: string;
  mimeType: string;
}

/** Result returned when signing a file but keeping the V2 envelope detached. */
export interface SignFileDetachedV2Result {
  /** Clean/unsigned file bytes; the envelope is kept detached. */
  blob: Blob;
  envelope: MajikSignatureEnvelopeV2;
  signature: MajikSignatureRecordV2;
  mjksig: Blob;
  handler: string;
  mimeType: string;
}

/** Accepted in-memory, JSON-model, and binary inputs for a V2 envelope. */
export type EnvelopeInputV2 =
  | MajikSignatureEnvelopeV2
  | MultiSigEnvelopeV2JSON
  | Blob
  | Uint8Array
  | ArrayBuffer;


const MAX_REVISION_FILES_V2 = 10_000;

function expectedSignerFromSignature(
  signature: MajikSignatureRecordV2,
): ExpectedSignerV2 {
  return {
    signerId: signature.signerId,
    keys: signature.keys.map((entry) => ({ ...entry })),
  };
}

function expectedSignerFromLegacyKeys(
  signature: MajikSignatureRecordV2,
  publicKeys: MajikSignerPublicKeys,
): ExpectedSignerV2 | null {
  if (publicKeys.signerId !== signature.signerId) return null;
  const keys = signature.keys.map((entry) => {
    if (entry.id === "classic:ed25519") {
      return { id: entry.id, publicKey: bytesToBase64(publicKeys.edPublicKey) };
    }
    if (entry.id === "pq:ml-dsa-87") {
      return { id: entry.id, publicKey: bytesToBase64(publicKeys.mlDsaPublicKey) };
    }
    return null;
  });
  if (keys.some((entry) => entry === null)) return null;
  return {
    signerId: publicKeys.signerId,
    keys: keys as ExpectedSignerV2["keys"][number][],
  };
}

async function normalizeRevisionBytes(
  input: FileLike,
  options: { mimeType?: string; forceFallback?: boolean },
  rejectEmbeddedEnvelope: boolean,
  isFinal: boolean,
): Promise<Uint8Array | null> {
  try {
    const prepared = await prepare(input, options);
    const raw = await prepared.handler.extract(prepared.bytes);
    if (raw) {
      if (rejectEmbeddedEnvelope) {
        if (isFinal) {
          throw new MajikSignatureValidationError(
            "Detached revision verification requires clean file bytes without an embedded signature envelope",
            "file",
          );
        }
        return null;
      }
      // Validate embedded historical envelope structure before stripping it.
      parseEmbeddedEnvelopeV2(raw);
    }
    return await prepared.handler.strip(prepared.bytes);
  } catch (error) {
    if (isFinal) throw error;
    return null;
  }
}

function revisionDigestKey(algorithm: string, hash: string): string {
  return `${algorithm}:${hash}`;
}

async function verifyRevisionSetV2(
  envelope: MajikSignatureEnvelopeV2,
  finalFile: FileLike,
  revisions: readonly FileLike[],
  options: VerifyFileRevisionsV2Options,
  detached: boolean,
): Promise<RevisionSetVerificationV2> {
  if (!Array.isArray(revisions)) {
    throw new TypeError("revisions must be an array of historical file inputs");
  }
  const chain = envelope.fileVersions;
  if (chain.length === 0) {
    throw new MajikSignatureValidationError(
      "The V2 envelope has no fileVersions history to verify",
      "fileVersions",
    );
  }
  if (
    chain.length > MAX_REVISION_FILES_V2 ||
    revisions.length > MAX_REVISION_FILES_V2 - 1 ||
    revisions.length > chain.length - 1
  ) {
    throw new MajikSignatureValidationError(
      `Revision input exceeds the ${MAX_REVISION_FILES_V2}-file safety limit or contains more files than the recorded chain`,
      "revisions",
    );
  }

  const versionChainIntegrity = envelope.verifyVersionChainIntegrity();
  const policyIntegrity = envelope.verifyPolicyIntegrity();
  const sealIntegrity = envelope.isSealed
    ? envelope.verifySeal()
    : { valid: true };
  const chainJSON = envelope.toJSON().fileVersions ?? [];

  // Index expected revision hashes once. Each supplied file is then normalized,
  // hashed, verified, and released before moving to the next file so a large
  // archive does not retain every historical byte buffer simultaneously.
  const targetIndices = new Map<string, number[]>();
  const algorithms = new Set<HashAlgorithmId>();
  for (let index = 0; index < chain.length; index++) {
    const hash = chain[index].contentHash.toJSON();
    const key = revisionDigestKey(hash.alg, hash.hash);
    const matches = targetIndices.get(key) ?? [];
    matches.push(index);
    targetIndices.set(key, matches);
    algorithms.add(hash.alg);
  }

  const resultsByVersion: Array<RevisionCheckResultV2 | undefined> =
    new Array(chain.length);
  const expectedById = new Map(
    (options.expectedSigners ?? []).map((signer) => [signer.signerId, signer]),
  );
  const resolver = options.resolveExpectedSigner ?? options.resolvePublicKeys;
  const verifyOptions: VerifyOptionsV2 = {
    ...(options.now ? { now: options.now } : {}),
    ...(options.requiredAlgorithms
      ? { requiredAlgorithms: options.requiredAlgorithms }
      : {}),
  };

  const inputs = [...revisions, finalFile];
  for (let fileIndex = 0; fileIndex < inputs.length; fileIndex++) {
    const bytes = await normalizeRevisionBytes(
      inputs[fileIndex],
      options,
      detached,
      fileIndex === inputs.length - 1,
    );
    if (!bytes) continue;

    const matchingVersions = new Set<number>();
    for (const algorithm of algorithms) {
      const digest = MajikHash.digest(bytes, algorithm).toJSON();
      const matches = targetIndices.get(revisionDigestKey(digest.alg, digest.hash));
      if (matches) for (const versionIndex of matches) matchingVersions.add(versionIndex);
    }

    for (const index of matchingVersions) {
      if (resultsByVersion[index]) continue;
      const entry = chain[index];
      const contentHash = entry.contentHash.toJSON();
      if (!versionChainIntegrity.valid) {
        resultsByVersion[index] = {
          version: entry.version,
          status: "chain_broken",
          reason: versionChainIntegrity.reason ?? "V2 revision chain integrity failed",
          contentHash,
        };
        continue;
      }

      const signature = envelope.signatures.find(
        (candidate) =>
          candidate.timestamp === entry.timestamp &&
          (!entry.createdBy || candidate.signerId === entry.createdBy) &&
          candidate.contentHash.equals(entry.contentHash),
      );
      if (!signature) {
        resultsByVersion[index] = {
          version: entry.version,
          status: "unmatched",
          reason: `No signature matches fileVersions[${index}].`,
          contentHash,
        };
        continue;
      }

      if (signature.payloadVersion === 2 && !signature.versionChainHash) {
        resultsByVersion[index] = {
          version: entry.version,
          status: "chain_broken",
          signerId: signature.signerId,
          reason: "V2 revision signature is missing its signed versionChainHash",
          contentHash,
        };
        continue;
      }
      if (signature.versionChainHash) {
        const expectedChainHash = MajikSignatureEnvelopeV2.hashFileVersionChain(
          chainJSON.slice(0, index + 1),
          signature.versionChainHash.alg,
        );
        if (!expectedChainHash.equals(signature.versionChainHash)) {
          resultsByVersion[index] = {
            version: entry.version,
            status: "chain_broken",
            signerId: signature.signerId,
            reason: "versionChainHash does not match this revision's chain state",
            contentHash,
          };
          continue;
        }
      }

      let expectedSigner = expectedById.get(signature.signerId);
      if (!expectedSigner && resolver) {
        try {
          const resolved = await resolver(signature.signerId);
          if ("keys" in resolved) {
            expectedSigner = resolved as ExpectedSignerV2;
          } else {
            const legacySigner = expectedSignerFromLegacyKeys(signature, resolved);
            if (!legacySigner) {
              resultsByVersion[index] = {
                version: entry.version,
                status: "signature_invalid",
                signerId: signature.signerId,
                reason:
                  resolved.signerId !== signature.signerId
                    ? "Resolved public keys identify a different signer"
                    : "Legacy key resolver cannot represent one or more V2 signature algorithms; return ExpectedSignerV2 instead",
                contentHash,
              };
              continue;
            }
            expectedSigner = legacySigner;
          }
        } catch (error) {
          resultsByVersion[index] = {
            version: entry.version,
            status: "signature_invalid",
            signerId: signature.signerId,
            reason: error instanceof Error ? error.message : "Trusted key resolution failed",
            contentHash,
          };
          continue;
        }
      }

      const keySource: "caller" | "embedded" = expectedSigner ? "caller" : "embedded";
      if (
        !expectedSigner &&
        options.expectedSigners !== undefined &&
        !options.allowEmbeddedSigners
      ) {
        resultsByVersion[index] = {
          version: entry.version,
          status: "signature_invalid",
          signerId: signature.signerId,
          reason: `No trusted public-key set was supplied for signer ${signature.signerId}`,
          contentHash,
        };
        continue;
      }

      const signer = expectedSigner ?? expectedSignerFromSignature(signature);
      if (signer.signerId !== signature.signerId) {
        resultsByVersion[index] = {
          version: entry.version,
          status: "signature_invalid",
          signerId: signature.signerId,
          reason: "Resolved public keys identify a different signer",
          contentHash,
        };
        continue;
      }

      const verification = await MajikSignatureRecordV2.verify(
        bytes,
        signature,
        signer,
        verifyOptions,
      );
      resultsByVersion[index] = {
        version: entry.version,
        status: verification.valid ? "verified" : "signature_invalid",
        signerId: signature.signerId,
        ...(verification.reason ? { reason: verification.reason } : {}),
        contentHash,
        keySource,
      };
    }
  }

  const results = chain.map(
    (entry, index) =>
      resultsByVersion[index] ?? {
        version: entry.version,
        status: "unmatched" as const,
        reason: `No supplied file matches fileVersions[${index}].`,
        contentHash: entry.contentHash.toJSON(),
      },
  );

  return {
    version: 2,
    allValid:
      results.length === chain.length &&
      results.every((result) => result.status === "verified") &&
      versionChainIntegrity.valid &&
      policyIntegrity.valid &&
      sealIntegrity.valid,
    isCompleteSet: results.every((result) => result.status !== "unmatched"),
    results,
    policyIntegrity,
    versionChainIntegrity,
    sealIntegrity,
  };
}

/** Return the requested signature profile or the package's default V2 algorithm set. */
function selectedIds(algorithms?: readonly string[]): readonly string[] {
  return algorithms ?? DEFAULT_SIGNATURE_ALGORITHMS;
}

/** Lightweight discriminator for V2 envelope JSON; full validation is performed by fromJSON(). */
function isV2EnvelopeJSON(value: unknown): value is MultiSigEnvelopeV2JSON {
  return (
    typeof value === "object" &&
    value !== null &&
    !Array.isArray(value) &&
    (value as Record<string, unknown>).version === 2 &&
    Array.isArray((value as Record<string, unknown>).signatures)
  );
}

/** Resolve an envelope model, JSON object, or MJKSIG container to a validated V2 runtime instance. */
async function resolveEnvelope(
  input: EnvelopeInputV2,
): Promise<MajikSignatureEnvelopeV2> {
  if (input instanceof MajikSignatureEnvelopeV2) return input;
  if (input instanceof Blob || input instanceof Uint8Array || input instanceof ArrayBuffer) {
    return MajikSignatureEnvelopeV2.fromMJKSIG(input);
  }
  if (isV2EnvelopeJSON(input)) return MajikSignatureEnvelopeV2.fromJSON(input);
  throw new MajikSignatureValidationError(
    "Expected a v2 envelope instance, v2 envelope JSON, or MJKSIG container",
    "envelope",
  );
}

/** Normalize file input, determine its MIME type, and select the configured format handler. */
async function prepare(
  file: FileLike,
  options: { mimeType?: string; forceFallback?: boolean } = {},
): Promise<{ bytes: Uint8Array; mimeType: string; handler: FormatHandler }> {
  const bytes = await normalizeToBytes(file);
  const declaredType = file instanceof Blob ? file.type : undefined;
  const mimeType = options.mimeType ?? detectMimeType(bytes, declaredType);
  const handler = options.forceFallback
    ? new FallbackHandler()
    : REGISTRY.resolve(bytes, mimeType);
  return { bytes, mimeType, handler };
}

/** Extract an embedded envelope; return an empty V2 envelope when no payload is present. */
async function readEnvelope(
  handler: FormatHandler,
  bytes: Uint8Array,
): Promise<MajikSignatureEnvelopeV2> {
  const payload = await handler.extract(bytes);
  return payload
    ? parseEmbeddedEnvelopeV2(payload)
    : MajikSignatureEnvelopeV2.empty();
}

/** Validate or derive the next V2 file revision against the prior chain and actual content digest. */
function buildVersionEntry(
  contentHash: MajikHash,
  timestamp: string,
  key: MajikKey,
  previous: MajikSignatureEnvelopeV2["fileVersions"][number] | undefined,
  message: string | undefined,
  supplied?: FileVersionV2Input,
): FileVersionV2Input {
  const expectedVersion = (previous?.version ?? 0) + 1;
  const expectedPreviousHash = previous
    ? MajikSignatureEnvelopeV2.hashFileVersionEntry({
        hashVersion: previous.hashVersion,
        version: previous.version,
        timestamp: previous.timestamp,
        contentHash: previous.contentHash.toJSON(),
        ...(previous.previousVersionHash
          ? { previousVersionHash: previous.previousVersionHash.toJSON() }
          : {}),
        ...(previous.createdBy !== undefined
          ? { createdBy: previous.createdBy }
          : {}),
        ...(previous.message !== undefined ? { message: previous.message } : {}),
      }, contentHash.alg)
    : undefined;

  if (supplied) {
    const suppliedContentHash = MajikHash.fromJSON(supplied.contentHash);
    const suppliedPreviousHash = supplied.previousVersionHash
      ? MajikHash.fromJSON(supplied.previousVersionHash)
      : undefined;
    if (
      supplied.version !== expectedVersion ||
      supplied.createdBy !== key.fingerprint ||
      supplied.timestamp !== timestamp ||
      !suppliedContentHash.equals(contentHash) ||
      (expectedPreviousHash
        ? !suppliedPreviousHash?.equals(expectedPreviousHash)
        : suppliedPreviousHash !== undefined)
    ) {
      throw new MajikSignatureValidationError(
        "The supplied FileVersion must be the next revision, created by the signing key, and match the actual content and previous revision hash",
        "fileVersion",
      );
    }
    return {
      ...supplied,
      contentHash: contentHash.toJSON(),
      ...(expectedPreviousHash
        ? { previousVersionHash: expectedPreviousHash.toJSON() }
        : {}),
    };
  }

  return {
    version: expectedVersion,
    timestamp,
    contentHash: contentHash.toJSON(),
    ...(expectedPreviousHash
      ? { previousVersionHash: expectedPreviousHash.toJSON() }
      : {}),
    createdBy: key.fingerprint,
    ...(message !== undefined ? { message } : {}),
  };
}

/** Index caller-provided expected signers by fingerprint and reject duplicate identities. */
function expectedSignerMap(
  signers: readonly ExpectedSignerV2[] | undefined,
): ReadonlyMap<string, ExpectedSignerV2> | undefined {
  if (signers === undefined) return undefined;
  const map = new Map<string, ExpectedSignerV2>();
  for (const signer of signers) {
    if (map.has(signer.signerId)) {
      throw new MajikSignatureValidationError(
        `Duplicate expected signer ${signer.signerId}`,
        "expectedSigners",
      );
    }
    map.set(signer.signerId, signer);
  }
  return map;
}

/**
 * V2-native file signing and verification.
 *
 * This orchestrator reuses existing binary format handlers but never converts
 * new signature records back to the fixed-field v1 schema.
 */
export class MajikSignatureEmbedV2 {
  /** Static-only utility class; use its operations or the explicit v1/v2 handlers. */
  private constructor() {}

  /** Build a V2 allowlist identity from registered signature IDs on a MajikKey. */
  static expectedSignerFromKey(
    key: MajikKey,
    algorithms: readonly string[] = DEFAULT_SIGNATURE_ALGORITHMS,
  ): ExpectedSignerV2 {
    const handlers = resolveSignatureAlgorithms(algorithms);
    return {
      signerId: key.fingerprint,
      keys: handlers.map((handler) => ({
        id: handler.keyId,
        publicKey: bytesToBase64(key.getPublicKey(handler.keyId)),
      })),
    };
  }

  /** Sign a file, embedding a v2 envelope into the detected file format. */
  static async signFile(
    file: FileLike,
    key: MajikKey,
    options: SignFileV2Options = {},
  ): Promise<SignFileV2Result> {
    const prepared = await prepare(file, options);
    const { bytes, mimeType, handler } = prepared;
    const envelope = options.existingEnvelope
      ? await resolveEnvelope(options.existingEnvelope)
      : await readEnvelope(handler, bytes);
    if (envelope.isSealed) {
      throw new MajikSignatureValidationError(
        "Cannot sign a sealed v2 envelope",
        "envelope",
      );
    }

    const originalBytes = await handler.strip(bytes);
    const algorithms = selectedIds(options.algorithms);
    const handlers = resolveSignatureAlgorithms(algorithms);
    const algorithmIds = handlers.map((entry) => entry.keyId);
    const hashAlgorithm = options.hashAlgorithm ?? HASH_ALGORITHM_ID.SHA_256;

    if (options.policy && options.expectedSigners?.length) {
      throw new TypeError("Use policy.signers instead of combining policy and expectedSigners");
    }
    let nextEnvelope = envelope;
    if (envelope.signatures.length === 0 && !envelope.policy) {
      const policyOptions: EnvelopePolicyOptionsV2 = options.policy ?? {
        signers: options.expectedSigners?.length
          ? { mode: "allowlist", allowedSigners: options.expectedSigners }
          : { mode: "open" },
        algorithms: { mode: "issuer" },
      };
      nextEnvelope = envelope.withPolicy(policyOptions, key.fingerprint);
    } else if (options.policy || options.expectedSigners?.length) {
      throw new TypeError("Only the first signer may establish an envelope policy");
    }

    const signerKeys = MajikSignatureEmbedV2.expectedSignerFromKey(key, algorithmIds).keys;
    nextEnvelope.assertPolicyAllows(key.fingerprint, signerKeys, algorithmIds);
    const policyHash =
      nextEnvelope.policy?.version === 1 && nextEnvelope.signatures.length === 0
        ? nextEnvelope.createPolicyHash(algorithmIds, hashAlgorithm)
        : undefined;

    const contentHash = MajikHash.digest(originalBytes, hashAlgorithm);
    const timestamp = options.fileVersion?.timestamp ?? options.timestamp ?? new Date().toISOString();

    let allowlistHash: MajikHash | undefined;
    const legacyPolicy = nextEnvelope.policy;
    if (legacyPolicy?.version === 0 &&
        legacyPolicy.issuerSignerId === key.fingerprint &&
        legacyPolicy.signers.mode === "allowlist") {
      allowlistHash = envelope.signatures.length === 0
        ? MajikSignatureEnvelopeV2.hashAllowlist(legacyPolicy.signers.allowedSigners, hashAlgorithm)
        : nextEnvelope.computedAllowlistHash;
    }

    const previous = nextEnvelope.fileVersions[nextEnvelope.fileVersions.length - 1];
    const versionEntry = buildVersionEntry(
      contentHash,
      timestamp,
      key,
      previous,
      options.message,
      options.fileVersion,
    );

    const chain = [
      ...nextEnvelope.fileVersions.map((entry) => ({
        hashVersion: entry.hashVersion,
        version: entry.version,
        timestamp: entry.timestamp,
        contentHash: entry.contentHash.toJSON(),
        ...(entry.previousVersionHash
          ? { previousVersionHash: entry.previousVersionHash.toJSON() }
          : {}),
        ...(entry.createdBy !== undefined ? { createdBy: entry.createdBy } : {}),
        ...(entry.message !== undefined ? { message: entry.message } : {}),
      })),
      { hashVersion: 2 as const, ...versionEntry },
    ];
    const versionChainHash = MajikSignatureEnvelopeV2.hashFileVersionChain(chain, hashAlgorithm);

    const signature = await MajikSignatureRecordV2.sign(originalBytes, key, {
      algorithms: algorithmIds,
      hashAlgorithm,
      ...(policyHash ? { policyHash } : {}),
      contentType: options.contentType ?? mimeType,
      timestamp,
      ...(options.validUntil !== undefined ? { validUntil: options.validUntil } : {}),
      ...(allowlistHash ? { allowlistHash } : {}),
      versionChainHash,
      ...(options.sessionContextHash
        ? { sessionContextHash: options.sessionContextHash }
        : {}),
    });

    nextEnvelope = nextEnvelope
      .withFileVersion(versionEntry)
      .withSignature(signature);

    const embedded = serializeEmbeddedEnvelopeV2(nextEnvelope);
    const signedBytes = await handler.embed(originalBytes, embedded);

    return {
      blob: bytesToBlob(signedBytes, mimeType),
      envelope: nextEnvelope,
      signature,
      handler: handler.name,
      mimeType,
    };
  }

  /** Sign a file without embedding; returns a detached .mjksig sidecar. */
  static async signFileDetached(
    file: FileLike,
    key: MajikKey,
    options: SignFileV2Options = {},
  ): Promise<SignFileDetachedV2Result> {
    const prepared = await prepare(file, options);
    const { bytes, mimeType, handler } = prepared;
    const envelope = options.existingEnvelope
      ? await resolveEnvelope(options.existingEnvelope)
      : await readEnvelope(handler, bytes);
    if (envelope.isSealed) {
      throw new MajikSignatureValidationError(
        "Cannot sign a sealed v2 envelope",
        "envelope",
      );
    }

    const originalBytes = await handler.strip(bytes);
    const algorithms = selectedIds(options.algorithms);
    const handlers = resolveSignatureAlgorithms(algorithms);
    const algorithmIds = handlers.map((entry) => entry.keyId);
    const hashAlgorithm = options.hashAlgorithm ?? HASH_ALGORITHM_ID.SHA_256;

    if (options.policy && options.expectedSigners?.length) {
      throw new TypeError("Use policy.signers instead of combining policy and expectedSigners");
    }
    let nextEnvelope = envelope;
    if (envelope.signatures.length === 0 && !envelope.policy) {
      const policyOptions: EnvelopePolicyOptionsV2 = options.policy ?? {
        signers: options.expectedSigners?.length
          ? { mode: "allowlist", allowedSigners: options.expectedSigners }
          : { mode: "open" },
        algorithms: { mode: "issuer" },
      };
      nextEnvelope = envelope.withPolicy(policyOptions, key.fingerprint);
    } else if (options.policy || options.expectedSigners?.length) {
      throw new TypeError("Only the first signer may establish an envelope policy");
    }

    const signerKeys = MajikSignatureEmbedV2.expectedSignerFromKey(key, algorithmIds).keys;
    nextEnvelope.assertPolicyAllows(key.fingerprint, signerKeys, algorithmIds);
    const policyHash =
      nextEnvelope.policy?.version === 1 && nextEnvelope.signatures.length === 0
        ? nextEnvelope.createPolicyHash(algorithmIds, hashAlgorithm)
        : undefined;

    const contentHash = MajikHash.digest(originalBytes, hashAlgorithm);
    const timestamp = options.fileVersion?.timestamp ?? options.timestamp ?? new Date().toISOString();

    let allowlistHash: MajikHash | undefined;
    const legacyPolicy = nextEnvelope.policy;
    if (legacyPolicy?.version === 0 &&
        legacyPolicy.issuerSignerId === key.fingerprint &&
        legacyPolicy.signers.mode === "allowlist") {
      allowlistHash = envelope.signatures.length === 0
        ? MajikSignatureEnvelopeV2.hashAllowlist(legacyPolicy.signers.allowedSigners, hashAlgorithm)
        : nextEnvelope.computedAllowlistHash;
    }

    const previous = nextEnvelope.fileVersions[nextEnvelope.fileVersions.length - 1];
    const versionEntry = buildVersionEntry(
      contentHash,
      timestamp,
      key,
      previous,
      options.message,
      options.fileVersion,
    );

    const chain = [
      ...nextEnvelope.fileVersions.map((entry) => ({
        hashVersion: entry.hashVersion,
        version: entry.version,
        timestamp: entry.timestamp,
        contentHash: entry.contentHash.toJSON(),
        ...(entry.previousVersionHash
          ? { previousVersionHash: entry.previousVersionHash.toJSON() }
          : {}),
        ...(entry.createdBy !== undefined ? { createdBy: entry.createdBy } : {}),
        ...(entry.message !== undefined ? { message: entry.message } : {}),
      })),
      { hashVersion: 2 as const, ...versionEntry },
    ];
    const versionChainHash = MajikSignatureEnvelopeV2.hashFileVersionChain(chain, hashAlgorithm);

    const signature = await MajikSignatureRecordV2.sign(originalBytes, key, {
      algorithms: algorithmIds,
      hashAlgorithm,
      ...(policyHash ? { policyHash } : {}),
      contentType: options.contentType ?? mimeType,
      timestamp,
      ...(options.validUntil !== undefined ? { validUntil: options.validUntil } : {}),
      ...(allowlistHash ? { allowlistHash } : {}),
      versionChainHash,
      ...(options.sessionContextHash
        ? { sessionContextHash: options.sessionContextHash }
        : {}),
    });

    nextEnvelope = nextEnvelope
      .withFileVersion(versionEntry)
      .withSignature(signature);

    return {
      blob: bytesToBlob(originalBytes, mimeType),
      envelope: nextEnvelope,
      signature,
      mjksig: nextEnvelope.toMJKSIG(),
      handler: handler.name,
      mimeType,
    };
  }

  /**
   * Verify V2 signing order for an embedded file.
   * Historical signers are verified against their signed revision commitments;
   * the latest revision is checked against the actual supplied file bytes.
   */
  static async verifyFileOrder(
    file: FileLike,
    expectedOrder: readonly ExpectedSignerV2[],
    options: VerifyFileOrderV2Options = {},
  ): Promise<SignatureOrderResultV2> {
    const prepared = await prepare(file, options);
    const envelope = await readEnvelope(prepared.handler, prepared.bytes);
    const originalBytes = await prepared.handler.strip(prepared.bytes);
    return verifySignatureOrderV2(
      envelope,
      originalBytes,
      expectedOrder,
      options as VerifySignatureOrderV2Options,
    );
  }

  /** Verify V2 signing order against a clean file and a detached envelope. */
  static async verifyDetachedOrder(
    file: FileLike,
    input: EnvelopeInputV2,
    expectedOrder: readonly ExpectedSignerV2[],
    options: VerifyFileOrderV2Options = {},
  ): Promise<SignatureOrderResultV2> {
    const prepared = await prepare(file, options);
    if (await prepared.handler.extract(prepared.bytes)) {
      throw new MajikSignatureValidationError(
        "Detached order verification requires clean file bytes without an embedded signature envelope",
        "file",
      );
    }
    const envelope = await resolveEnvelope(input);
    const originalBytes = await prepared.handler.strip(prepared.bytes);
    return verifySignatureOrderV2(
      envelope,
      originalBytes,
      expectedOrder,
      options as VerifySignatureOrderV2Options,
    );
  }

  /** Verify every embedded V2 revision against retained historical file bytes. */
  static async verifyFileRevisions(
    finalFile: FileLike,
    revisions: readonly FileLike[],
    options: VerifyFileRevisionsV2Options = {},
  ): Promise<RevisionSetVerificationV2> {
    const prepared = await prepare(finalFile, options);
    const raw = await prepared.handler.extract(prepared.bytes);
    if (!raw) {
      throw new MajikSignatureValidationError(
        "Cannot verify V2 revisions without an embedded signature envelope",
        "file",
      );
    }
    const envelope = parseEmbeddedEnvelopeV2(raw);
    return verifyRevisionSetV2(envelope, finalFile, revisions, options, false);
  }

  /** Verify retained V2 revision bytes against a detached envelope and sidecar. */
  static async verifyDetachedRevisions(
    finalFile: FileLike,
    revisions: readonly FileLike[],
    input: EnvelopeInputV2,
    options: VerifyFileRevisionsV2Options = {},
  ): Promise<RevisionSetVerificationV2> {
    const envelope = await resolveEnvelope(input);
    return verifyRevisionSetV2(envelope, finalFile, revisions, options, true);
  }

  /** Verify every signer in an embedded file; caller keys are preferred when provided. */
  static async verifyFile(
    file: FileLike,
    options: VerifyFileV2Options = {},
  ): Promise<FileVerificationV2> {
    const prepared = await prepare(file, options);
    const envelope = await readEnvelope(prepared.handler, prepared.bytes);
    const originalBytes = await prepared.handler.strip(prepared.bytes);
    return MajikSignatureEmbedV2.verifyDetachedBytes(
      originalBytes,
      envelope,
      prepared.handler.name,
      prepared.mimeType,
      options,
    );
  }

  /** Verify a detached file against a v2 envelope instance, JSON, or MJKSIG sidecar. */
  static async verifyFileDetached(
    file: FileLike,
    input: EnvelopeInputV2,
    options: VerifyFileV2Options = {},
  ): Promise<FileVerificationV2> {
    const prepared = await prepare(file, options);
    const envelope = await resolveEnvelope(input);
    const originalBytes = await prepared.handler.strip(prepared.bytes);
    return MajikSignatureEmbedV2.verifyDetachedBytes(
      originalBytes,
      envelope,
      prepared.handler.name,
      prepared.mimeType,
      options,
    );
  }

  /** Verify detached file bytes against every envelope signature and applicable policy/integrity checks. */
  private static async verifyDetachedBytes(
    originalBytes: Uint8Array,
    envelope: MajikSignatureEnvelopeV2,
    handler: string,
    mimeType: string,
    options: VerifyFileV2Options,
  ): Promise<FileVerificationV2> {
    const expected = expectedSignerMap(options.expectedSigners);
    const results: FileSignatureVerificationV2[] = [];

    if (envelope.signatures.length === 0) {
      results.push({
        valid: false,
        timestamp: new Date().toISOString(),
        reason: "Envelope contains no signatures",
        keySource: "embedded",
        handler,
      });
    } else {
      for (const signature of envelope.signatures) {
        const trusted = expected?.get(signature.signerId);
        const signer: ExpectedSignerV2 = trusted ?? {
          signerId: signature.signerId,
          keys: signature.keys.map((key) => ({ ...key })),
        };
        const result = await MajikSignatureRecordV2.verify(
          originalBytes,
          signature,
          signer,
          options,
        );
        results.push({
          ...result,
          keySource: trusted ? "caller" : "embedded",
          handler,
          ...(!trusted && options.expectedSigners && !options.allowEmbeddedSigners
            ? {
                valid: false,
                reason: `No trusted public-key set was supplied for signer ${signature.signerId}`,
              }
            : {}),
        });
      }
    }

    const policyIntegrity = envelope.verifyPolicyIntegrity();
    const versionChainIntegrity = envelope.verifyVersionChainIntegrity();
    const sealIntegrity: SealVerificationV2 = envelope.isSealed
      ? envelope.verifySeal()
      : { valid: true };
    const signaturesValid = results.every((result) => result.valid);
    const valid =
      signaturesValid &&
      policyIntegrity.valid &&
      versionChainIntegrity.valid &&
      sealIntegrity.valid;

    return {
      valid,
      results,
      envelope,
      handler,
      mimeType,
      policyIntegrity,
      versionChainIntegrity,
      sealIntegrity,
      ...(!valid
        ? {
            reason:
              results.find((result) => !result.valid)?.reason ??
              policyIntegrity.reason ??
              versionChainIntegrity.reason ??
              sealIntegrity.reason ??
              "V2 file verification failed",
          }
        : {}),
    };
  }

  /**
   * Return the canonical unsigned bytes used by detached signing and batch-map
   * verification. The selected format handler removes only the embedded V2
   * envelope while preserving the original content bytes.
   */
  static async getUnsignedFileBytes(
    file: FileLike,
    options: { mimeType?: string; forceFallback?: boolean } = {},
  ): Promise<{ bytes: Uint8Array; mimeType: string; handler: string }> {
    const prepared = await prepare(file, options);
    const bytes = await prepared.handler.strip(prepared.bytes);
    return {
      bytes,
      mimeType: prepared.mimeType,
      handler: prepared.handler.name,
    };
  }

  /** Extract the v2 runtime envelope from a signed file. */
  static async extractEnvelope(
    file: FileLike,
    options: { mimeType?: string; forceFallback?: boolean } = {},
  ): Promise<{
    envelope: MajikSignatureEnvelopeV2 | null;
    handler: string;
    mimeType: string;
  }> {
    const prepared = await prepare(file, options);
    const raw = await prepared.handler.extract(prepared.bytes);
    return {
      envelope: raw ? parseEmbeddedEnvelopeV2(raw) : null,
      handler: prepared.handler.name,
      mimeType: prepared.mimeType,
    };
  }

  /** Replace a file's embedded v2 envelope with a sealed envelope. */
  static async sealFile(
    file: FileLike,
    sealedBy: string,
    options: { timestamp?: string; mimeType?: string; forceFallback?: boolean; hashAlgorithm?: HashAlgorithmId } = {},
  ): Promise<{
    blob: Blob;
    envelope: MajikSignatureEnvelopeV2;
    handler: string;
    mimeType: string;
  }> {
    const prepared = await prepare(file, options);
    const raw = await prepared.handler.extract(prepared.bytes);
    if (!raw) {
      throw new MajikSignatureValidationError(
        "Cannot seal a file without an embedded signature envelope",
        "file",
      );
    }
    const envelope = parseEmbeddedEnvelopeV2(raw);
    const sealed = envelope.withSeal(sealedBy, options.timestamp, options.hashAlgorithm);
    const original = await prepared.handler.strip(prepared.bytes);
    const embedded = await prepared.handler.embed(
      original,
      serializeEmbeddedEnvelopeV2(sealed),
    );
    return {
      blob: bytesToBlob(embedded, prepared.mimeType),
      envelope: sealed,
      handler: prepared.handler.name,
      mimeType: prepared.mimeType,
    };
  }
}

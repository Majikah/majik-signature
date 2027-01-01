/**
 * V2-native detached batch signing and MJKSMAP verification.
 *
 * The V2 batch API intentionally mirrors the stable V1 workflow shape while
 * retaining algorithm-tagged hashes, V2 envelopes, issuer policies, and the
 * schema-v2 MJKSMAP root commitment.
 */

import type { MajikKey } from "@majikah/majik-key";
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
  DEFAULT_HASH_CHUNK_SIZE,
  validateHashChunkSize,
} from "../../core/hash/streaming/config.js";
import type {
  StreamingByteSource,
  StreamingHashOptions,
} from "../../core/hash/streaming/types.js";
import {
  MAX_MJKSMAP_ENTRIES,
  MAX_MJKSMAP_PATH_CHARS,
} from "../../core/constants.js";
import { MajikSignatureRecordV2 } from "./signature.js";
import { MajikSignatureEnvelopeV2, type SealVerificationV2 } from "./envelope.js";
import { MajikSignatureMapV2 } from "./mjksmap.js";
import type { MjksMapEntryV2 } from "./mjksmap.js";
import {
  MajikSignatureEmbedV2,
  type FileVerificationV2,
  type SignFileV2Options,
  type VerifyFileV2Options,
} from "./embed.js";
import type {
  ExpectedSignerV2,
  FileVersionV2,
  FileVersionV2Input,
} from "./types.js";
import type { VerificationResultV2 } from "./signature.js";

/** One Blob supplied to detached V2 batch signing. */
export interface BatchFileInputV2 {
  /** Unique, normalized path relative to the batch root. */
  path: string;
  /** File contents. Any pre-existing embedded envelope is stripped before signing. */
  blob: Blob;
}

/** Shared controls for detached V2 batch signing. */
export interface BatchSignOptionsV2
  extends Omit<SignFileV2Options, "existingEnvelope" | "fileVersion"> {
  /** Output one MJKSMAP manifest or one MJKSIG sidecar per file. Defaults to map. */
  mode?: "map" | "separate";
  /** Continue after an individual file fails and return its error in failures. */
  continueOnError?: boolean;
}

/** One exact byte source supplied to streaming V2 batch signing. */
export interface StreamingBatchFileInputV2 {
  /** Unique, normalized path relative to the batch root. */
  path: string;
  /** Exact canonical unsigned bytes to sign. This one-shot source is consumed once. */
  source: StreamingByteSource;
  /** Optional exact source length used to detect truncation and overrun. */
  totalBytes?: number;
  /** Optional MIME type recorded in the manifest. */
  mimeType?: string;
}

/** Per-file progress event for V2 streaming batch workflows. */
export interface BatchStreamingProgressV2 {
  index: number;
  totalFiles: number;
  path: string;
  bytesProcessed: number;
  totalBytes?: number;
}

/** Streaming controls shared by every file in one batch operation. */
export interface BatchStreamingOptionsV2 extends BatchSignOptionsV2 {
  streaming?: Omit<StreamingHashOptions, "algorithm" | "onProgress" | "totalBytes">;
  onProgress?: (progress: BatchStreamingProgressV2) => void;
}

/** One captured file-signing failure when continueOnError is enabled. */
export interface BatchSignFailureV2 {
  path: string;
  error: string;
}

/** Result of V2 batch signing. Narrow on mode before reading output fields. */
export type BatchSignResultV2 =
  | {
      mode: "map";
      map: MajikSignatureMapV2;
      mapBlob: Blob;
      failures: BatchSignFailureV2[];
    }
  | {
      mode: "separate";
      signatures: { path: string; blob: Blob }[];
      failures: BatchSignFailureV2[];
    };

/** One Blob supplied to buffered V2 MJKSMAP verification. */
export interface BatchVerifyInputV2 {
  path: string;
  blob: Blob;
}

/** One exact byte source supplied to streaming V2 MJKSMAP verification. */
export interface StreamingBatchVerifyInputV2 {
  path: string;
  source: StreamingByteSource;
  totalBytes?: number;
}

/** Controls for buffered V2 batch verification. */
export interface BatchVerifyOptionsV2 extends VerifyFileV2Options {
  /** Throw when a supplied file matches neither its manifest path nor any entry's content hash; same-content relocation counts as present. */
  requireAllPresent?: boolean;
  /** Restrict verification to one signer record in each matched envelope. */
  expectedSignerId?: string;
}

/** Controls for streaming V2 batch verification. */
export interface BatchStreamingVerifyOptionsV2 extends BatchVerifyOptionsV2 {
  streaming?: Omit<StreamingHashOptions, "algorithm" | "onProgress" | "totalBytes">;
  onProgress?: (progress: BatchStreamingProgressV2) => void;
}

/** Classification of one file's relationship to a V2 manifest and its signatures. */
export type FileVerifyStatusV2 =
  | "verified"
  | "invalid"
  | "tampered"
  | "not_in_map";

/** Detailed per-file V2 batch verification outcome. */
export interface FileVerifyResultV2 {
  path: string;
  status: FileVerifyStatusV2;
  verification?: FileVerificationV2;
  reason?: string;
  relocatedFrom?: string;
}

/** Aggregate V2 batch verification counts. */
export interface BatchVerifySummaryV2 {
  total: number;
  verified: number;
  invalid: number;
  tampered: number;
  notInMap: number;
  allValid: boolean;
}

interface PreparedBatchContent {
  bytes: Uint8Array;
  mimeType: string;
  handler: string;
}

function normalizeBatchPath(path: unknown): string {
  if (
    typeof path !== "string" ||
    path.trim().length === 0 ||
    path.length > MAX_MJKSMAP_PATH_CHARS ||
    /[\u0000-\u001f\u007f\u202a-\u202e\u2066-\u2069]/u.test(path)
  ) {
    throw new TypeError("Every batch file must have a safe, non-empty relative path");
  }
  const normalized = path
    .replace(/\\/g, "/")
    .trim()
    .replace(/^[a-zA-Z]:/, "")
    .replace(/^\/+/, "");
  if (
    !normalized ||
    normalized.split("/").some(
      (segment) => segment.length === 0 || segment === "." || segment === "..",
    )
  ) {
    throw new TypeError(`Batch path is not a safe normalized relative path: ${path}`);
  }
  return normalized;
}

function assertBatchPaths(files: readonly { path: string }[]): void {
  if (!Array.isArray(files) || files.length === 0) {
    throw new TypeError("Batch must contain at least one file");
  }
  if (files.length > MAX_MJKSMAP_ENTRIES) {
    throw new TypeError(`Batch exceeds the maximum of ${MAX_MJKSMAP_ENTRIES} files`);
  }
  const seen = new Set<string>();
  for (const file of files) {
    const normalized = normalizeBatchPath(file?.path);
    if (seen.has(normalized)) {
      throw new TypeError(`Duplicate normalized path in batch: "${normalized}"`);
    }
    seen.add(normalized);
  }
}

function toFileVersionJSON(
  entry: MajikSignatureEnvelopeV2["fileVersions"][number],
): FileVersionV2 {
  return {
    hashVersion: entry.hashVersion,
    version: entry.version,
    timestamp: entry.timestamp,
    contentHash: entry.contentHash.toJSON(),
    ...(entry.previousVersionHash
      ? { previousVersionHash: entry.previousVersionHash.toJSON() }
      : {}),
    ...(entry.createdBy !== undefined ? { createdBy: entry.createdBy } : {}),
    ...(entry.message !== undefined ? { message: entry.message } : {}),
  };
}

function buildVersionEntry(
  contentHash: MajikHash,
  timestamp: string,
  key: MajikKey,
  previous: MajikSignatureEnvelopeV2["fileVersions"][number] | undefined,
  message?: string,
): FileVersionV2Input {
  const expectedVersion = (previous?.version ?? 0) + 1;
  const expectedPreviousHash = previous
    ? MajikSignatureEnvelopeV2.hashFileVersionEntry(
        toFileVersionJSON(previous),
        contentHash.alg,
      )
    : undefined;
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

/**
 * Build the V2 envelope for an already-computed content digest.
 *
 * This is the shared digest-to-envelope path used by streaming batch signing:
 * the source is hashed once, then the same digest is committed by the revision
 * chain and by the selected registered signature handlers.
 */
async function signDigestIntoEnvelope(
  contentHash: MajikHash,
  key: MajikKey,
  options: BatchSignOptionsV2,
  contentType?: string,
): Promise<{
  envelope: MajikSignatureEnvelopeV2;
  signature: MajikSignatureRecordV2;
}> {
  const hashAlgorithm = options.hashAlgorithm ?? HASH_ALGORITHM_ID.SHA_256;
  if (contentHash.alg !== hashAlgorithm) {
    throw new TypeError("The computed content digest does not match hashAlgorithm");
  }
  if (options.policy && options.expectedSigners?.length) {
    throw new TypeError("Use policy.signers instead of combining policy and expectedSigners");
  }

  const handlers = resolveSignatureAlgorithms(
    options.algorithms ?? DEFAULT_SIGNATURE_ALGORITHMS,
  );
  const algorithmIds = handlers.map((handler) => handler.keyId);
  const emptyEnvelope = MajikSignatureEnvelopeV2.empty();
  const policy = options.policy ?? {
    signers: options.expectedSigners?.length
      ? { mode: "allowlist" as const, allowedSigners: options.expectedSigners }
      : { mode: "open" as const },
    algorithms: { mode: "issuer" as const },
  };
  const envelope = emptyEnvelope.withPolicy(policy, key.fingerprint);
  const signer = MajikSignatureEmbedV2.expectedSignerFromKey(key, algorithmIds);
  envelope.assertPolicyAllows(key.fingerprint, signer.keys, algorithmIds);
  const policyHash =
    envelope.policy?.version === 1
      ? envelope.createPolicyHash(algorithmIds, hashAlgorithm)
      : undefined;

  const timestamp = options.timestamp ?? new Date().toISOString();
  const versionEntry = buildVersionEntry(
    contentHash,
    timestamp,
    key,
    undefined,
    options.message,
  );
  const chain: FileVersionV2[] = [
    { hashVersion: 2, ...versionEntry },
  ];
  const versionChainHash = MajikSignatureEnvelopeV2.hashFileVersionChain(
    chain,
    hashAlgorithm,
  );
  const signature = await MajikSignatureRecordV2.signHash(
    contentHash,
    key,
    {
      algorithms: algorithmIds,
      hashAlgorithm,
      contentType: options.contentType ?? contentType,
      timestamp,
      ...(options.validUntil !== undefined
        ? { validUntil: options.validUntil }
        : {}),
      ...(policyHash ? { policyHash } : {}),
      versionChainHash,
      ...(options.sessionContextHash
        ? { sessionContextHash: options.sessionContextHash }
        : {}),
    },
  );
  const nextEnvelope = envelope
    .withFileVersion(versionEntry)
    .withSignature(signature);
  return { envelope: nextEnvelope, signature };
}

function allManifestHashAlgorithms(
  map: MajikSignatureMapV2,
): HashAlgorithmId[] {
  const algorithms = new Set<HashAlgorithmId>();
  for (const entry of map.entries) {
    algorithms.add(entry.contentHash.alg);
    for (const signature of entry.envelope.signatures) {
      algorithms.add(signature.contentHash.alg);
      if (signature.versionChainHash) algorithms.add(signature.versionChainHash.alg);
      if (signature.policyHash) algorithms.add(signature.policyHash.alg);
      if (signature.allowlistHash) algorithms.add(signature.allowlistHash.alg);
    }
    if (entry.envelope.seal) algorithms.add(entry.envelope.seal.hash.alg);
    for (const version of entry.envelope.fileVersions ?? []) {
      algorithms.add(version.contentHash.alg);
      if (version.previousVersionHash) algorithms.add(version.previousVersionHash.alg);
    }
  }
  return [...algorithms];
}

function digestBytes(
  bytes: Uint8Array,
  algorithms: readonly HashAlgorithmId[],
): Map<HashAlgorithmId, MajikHash> {
  return new Map(
    algorithms.map((algorithm) => [algorithm, MajikHash.digest(bytes, algorithm)]),
  );
}

async function* readSourceChunks(
  source: StreamingByteSource,
  chunkSize: number,
): AsyncGenerator<Uint8Array> {
  const yieldBuffer = async function* (bytes: Uint8Array) {
    for (let offset = 0; offset < bytes.byteLength; offset += chunkSize) {
      yield bytes.subarray(offset, Math.min(offset + chunkSize, bytes.byteLength));
    }
  };

  if (source instanceof Uint8Array) {
    yield* yieldBuffer(source);
    return;
  }
  if (source instanceof ArrayBuffer) {
    yield* yieldBuffer(new Uint8Array(source));
    return;
  }
  if (typeof Blob !== "undefined" && source instanceof Blob) {
    yield* readSourceChunks(source.stream(), chunkSize);
    return;
  }
  if (
    typeof source === "object" &&
    source !== null &&
    typeof (source as ReadableStream<Uint8Array>).getReader === "function"
  ) {
    const reader = (source as ReadableStream<Uint8Array>).getReader();
    try {
      while (true) {
        const next = await reader.read();
        if (next.done) break;
        if (!(next.value instanceof Uint8Array)) {
          throw new TypeError("Streaming source yielded a non-Uint8Array chunk");
        }
        yield* yieldBuffer(next.value);
      }
    } catch (error) {
      try {
        await reader.cancel(error);
      } catch {
        // Preserve the original source/cancellation error.
      }
      throw error;
    } finally {
      reader.releaseLock();
    }
    return;
  }
  if (
    typeof source === "object" &&
    source !== null &&
    Symbol.asyncIterator in source
  ) {
    for await (const chunk of source as AsyncIterable<Uint8Array>) {
      if (!(chunk instanceof Uint8Array)) {
        throw new TypeError("Streaming source yielded a non-Uint8Array chunk");
      }
      yield* yieldBuffer(chunk);
    }
    return;
  }
  throw new TypeError("Unsupported streaming byte source");
}

/**
 * Hash a one-shot stream with several registered algorithms in one pass.
 * MJKSMAP may contain records that selected different hash algorithms, so
 * verification must not consume a stream repeatedly or silently skip a digest.
 */
async function hashSourceAlgorithms(
  source: StreamingByteSource,
  algorithms: readonly HashAlgorithmId[],
  options: Omit<StreamingHashOptions, "algorithm" | "onProgress" | "totalBytes"> & {
    totalBytes?: number;
    onProgress?: StreamingHashOptions["onProgress"];
  } = {},
): Promise<{ hashes: Map<HashAlgorithmId, MajikHash>; bytesProcessed: number }> {
  const distinct = [...new Set(algorithms)];
  if (distinct.length === 0) {
    throw new TypeError("At least one registered hash algorithm is required");
  }
  if (options.signal?.aborted) {
    throw new Error("Batch hashing was aborted");
  }
  const chunkSize = options.chunkSize ?? DEFAULT_HASH_CHUNK_SIZE;
  validateHashChunkSize(chunkSize);
  const maxBytes = options.maxBytes;
  const totalBytes = options.totalBytes;
  if (
    maxBytes !== undefined &&
    (!Number.isSafeInteger(maxBytes) || maxBytes < 0)
  ) {
    throw new RangeError("maxBytes must be a non-negative safe integer");
  }
  if (
    totalBytes !== undefined &&
    (!Number.isSafeInteger(totalBytes) || totalBytes < 0)
  ) {
    throw new RangeError("totalBytes must be a non-negative safe integer");
  }
  const knownSize =
    source instanceof Uint8Array
      ? source.byteLength
      : source instanceof ArrayBuffer
        ? source.byteLength
        : typeof Blob !== "undefined" && source instanceof Blob
          ? source.size
          : undefined;
  if (knownSize !== undefined && totalBytes !== undefined && knownSize !== totalBytes) {
    throw new TypeError(
      `Source length mismatch: expected ${totalBytes} bytes, source reports ${knownSize}`,
    );
  }
  const expectedSize = totalBytes ?? knownSize;
  if (expectedSize !== undefined && maxBytes !== undefined && expectedSize > maxBytes) {
    throw new TypeError(`Input exceeds the configured maximum of ${maxBytes} bytes`);
  }

  const writers = new Map(
    distinct.map((algorithm) => [algorithm, MajikHash.createWriter(algorithm)]),
  );
  let bytesProcessed = 0;
  for await (const chunk of readSourceChunks(source, chunkSize)) {
    if (options.signal?.aborted) throw new Error("Batch hashing was aborted");
    if (chunk.byteLength === 0) continue;
    const next = bytesProcessed + chunk.byteLength;
    if (!Number.isSafeInteger(next)) {
      throw new RangeError("Input byte count exceeds the safe integer range");
    }
    if (maxBytes !== undefined && next > maxBytes) {
      throw new RangeError(`Input exceeds the configured maximum of ${maxBytes} bytes`);
    }
    if (expectedSize !== undefined && next > expectedSize) {
      throw new RangeError(
        `Stream length mismatch: expected ${expectedSize} bytes, received at least ${next}`,
      );
    }
    for (const writer of writers.values()) writer.update(chunk);
    bytesProcessed = next;
    options.onProgress?.({
      bytesProcessed,
      ...(expectedSize !== undefined ? { totalBytes: expectedSize } : {}),
    });
  }
  if (options.signal?.aborted) throw new Error("Batch hashing was aborted");
  if (expectedSize !== undefined && bytesProcessed !== expectedSize) {
    throw new RangeError(
      `Stream length mismatch: expected ${expectedSize} bytes, read ${bytesProcessed}`,
    );
  }
  return {
    hashes: new Map(
      [...writers].map(([algorithm, writer]) => [algorithm, writer.digest()]),
    ),
    bytesProcessed,
  };
}

function findManifestEntry(
  map: MajikSignatureMapV2,
  path: string,
  hashes: ReadonlyMap<HashAlgorithmId, MajikHash>,
): { entry?: MjksMapEntryV2; relocatedFrom?: string; tampered: boolean } {
  const direct = map.getByPath(path);
  if (direct) {
    const expected = MajikHash.fromJSON(direct.contentHash);
    const actual = hashes.get(expected.alg);
    return {
      entry: direct,
      tampered: !actual?.equals(expected),
    };
  }
  for (const algorithm of hashes.keys()) {
    const digest = hashes.get(algorithm)!;
    const matches = map.findByHash(digest);
    if (matches.length > 0) {
      return { entry: matches[0], relocatedFrom: matches[0].path, tampered: false };
    }
  }
  return { tampered: false };
}

function invalidRecordResult(
  record: MajikSignatureRecordV2,
  reason: string,
): VerificationResultV2 {
  return {
    valid: false,
    signerId: record.signerId,
    contentHash: record.contentHash.toJSON(),
    algorithms: record.signatures.map((entry) => entry.alg),
    timestamp: record.timestamp,
    ...(record.contentType !== undefined ? { contentType: record.contentType } : {}),
    reason,
  };
}

function findEnvelopeVersionIndex(
  envelope: MajikSignatureEnvelopeV2,
  record: MajikSignatureRecordV2,
): number {
  const versions = envelope.fileVersions;
  const candidates = versions
    .map((version, index) => ({ version, index }))
    .filter(({ version }) => version.contentHash.equals(record.contentHash));
  if (candidates.length === 0) return -1;

  if (record.versionChainHash) {
    return candidates.find(({ index }) => {
      const prefix = versions.slice(0, index + 1).map((version) => ({
        hashVersion: version.hashVersion,
        version: version.version,
        timestamp: version.timestamp,
        contentHash: version.contentHash.toJSON(),
        ...(version.previousVersionHash
          ? { previousVersionHash: version.previousVersionHash.toJSON() }
          : {}),
        ...(version.createdBy !== undefined
          ? { createdBy: version.createdBy }
          : {}),
        ...(version.message !== undefined ? { message: version.message } : {}),
      }));
      return MajikSignatureEnvelopeV2.hashFileVersionChain(
        prefix,
        record.versionChainHash!.alg,
      ).equals(record.versionChainHash!);
    })?.index ?? -1;
  }

  if (record.payloadVersion === 2) return -1;
  const exactTimestamp = candidates.find(
    ({ version }) =>
      version.timestamp === record.timestamp &&
      (version.createdBy === undefined || version.createdBy === record.signerId),
  );
  return exactTimestamp?.index ?? candidates[0].index;
}

async function verifyEnvelope(
  envelope: MajikSignatureEnvelopeV2,
  hashes: ReadonlyMap<HashAlgorithmId, MajikHash>,
  options: BatchVerifyOptionsV2,
): Promise<FileVerificationV2> {
  const now = options.now ?? new Date();
  if (!Number.isFinite(now.getTime())) {
    throw new TypeError("Verification time must be a valid Date");
  }
  const trustedSigners = new Map(
    (options.expectedSigners ?? []).map((signer) => [signer.signerId, signer]),
  );
  if (trustedSigners.size !== (options.expectedSigners ?? []).length) {
    throw new TypeError("expectedSigners must not contain duplicate signer IDs");
  }

  const versions = envelope.fileVersions;
  const latestVersion = versions.at(-1);
  const revisionAware = versions.length > 0;
  let fileContentValid = true;
  let latestRevisionSignatureFound = !revisionAware;

  if (revisionAware && latestVersion) {
    const latestHash = hashes.get(latestVersion.contentHash.alg);
    fileContentValid = !!latestHash?.equals(latestVersion.contentHash);
    latestRevisionSignatureFound = envelope.signatures.some(
      (record) => findEnvelopeVersionIndex(envelope, record) === versions.length - 1,
    );
    if (!latestRevisionSignatureFound) fileContentValid = false;
  }

  const hasPolicyRequirements =
    envelope.policy?.version === 2 ||
    options.requiredSigners !== undefined ||
    options.quorum !== undefined;
  const candidates = options.expectedSignerId && !hasPolicyRequirements
    ? envelope.signatures.filter((record) => record.signerId === options.expectedSignerId)
    : [...envelope.signatures];
  const records = candidates.length > 0
    ? candidates
    : options.expectedSignerId
      ? []
      : [...envelope.signatures];
  const results: FileVerificationV2["results"] = [];

  if (records.length === 0) {
    results.push({
      valid: false,
      timestamp: now.toISOString(),
      reason: options.expectedSignerId
        ? `No signature from expected signer ${options.expectedSignerId} is present in this envelope`
        : "Envelope contains no signatures",
      keySource: "embedded",
      handler: "mjksmap",
      trusted: false,
      cryptographicallyValid: false,
    });
  } else {
    for (const record of records) {
      const versionIndex = revisionAware
        ? findEnvelopeVersionIndex(envelope, record)
        : -1;
      if (revisionAware && versionIndex < 0) {
        results.push({
          ...invalidRecordResult(
            record,
            "No fileVersions entry matches this signer's signed content/chain commitment",
          ),
          keySource: "embedded",
          handler: "mjksmap",
          trusted: false,
          cryptographicallyValid: false,
        });
        continue;
      }

      // For ordinary envelopes, every signer signed the supplied bytes.
      // For revision-aware envelopes, only the latest signer must match the
      // supplied file; historical signers are commitment-only.
      const contentMatches = !revisionAware || versionIndex < versions.length - 1
        ? true
        : !!hashes.get(record.contentHash.alg)?.equals(record.contentHash);
      if (!contentMatches) {
        results.push({
          ...invalidRecordResult(
            record,
            "Content hash does not match the bytes supplied for this batch entry",
          ),
          keySource: "embedded",
          handler: "mjksmap",
          trusted: false,
          cryptographicallyValid: false,
          ...(versionIndex >= 0 ? { revisionVersion: versions[versionIndex].version } : {}),
        });
        fileContentValid = false;
        continue;
      }

      if (!revisionAware) {
        const actual = hashes.get(record.contentHash.alg);
        if (!actual?.equals(record.contentHash)) {
          results.push({
            ...invalidRecordResult(
              record,
              "Content hash does not match the bytes supplied for this batch entry",
            ),
            keySource: "embedded",
            handler: "mjksmap",
            trusted: false,
            cryptographicallyValid: false,
          });
          fileContentValid = false;
          continue;
        }
      }

      const callerSigner = trustedSigners.get(record.signerId);
      const signer: ExpectedSignerV2 = callerSigner ?? {
        signerId: record.signerId,
        keys: record.keys.map((key) => ({ ...key })),
      };
      const verification = await MajikSignatureRecordV2.verifyCommitment(
        record,
        signer,
        {
          now,
          ...(options.requiredAlgorithms
            ? { requiredAlgorithms: options.requiredAlgorithms }
            : {}),
        },
      );
      const trustedPolicyFailure =
        !callerSigner &&
        (options.requireTrustedSigners === true ||
          ((options.expectedSigners !== undefined || options.expectedSignerId !== undefined) &&
            !options.allowEmbeddedSigners));
      const trustReason = trustedPolicyFailure
        ? `No trusted public-key set was supplied for signer ${record.signerId}`
        : undefined;
      results.push({
        ...verification,
        cryptographicallyValid: verification.valid,
        trusted: Boolean(callerSigner),
        ...(trustedPolicyFailure
          ? { valid: false, reason: trustReason, trustReason }
          : {}),
        keySource: callerSigner ? "caller" : "embedded",
        handler: "mjksmap",
        ...(revisionAware && versionIndex < versions.length - 1
          ? { commitmentOnly: true as const, revisionVersion: versions[versionIndex].version }
          : {}),
        ...(revisionAware && versionIndex === versions.length - 1
          ? { revisionVersion: versions[versionIndex].version }
          : {}),
      });
    }
  }

  const policyIntegrity = envelope.verifyPolicyIntegrity();
  const verifiedSignerIds = results
    .filter((result) => result.cryptographicallyValid && result.signerId)
    .map((result) => result.signerId!);
  const trustedSignerIds = results
    .filter((result) => result.cryptographicallyValid && result.trusted && result.signerId)
    .map((result) => result.signerId!);
  const policyEvaluation = envelope.evaluatePolicyRequirements(
    verifiedSignerIds,
    trustedSignerIds,
    {
      ...(options.requiredSigners !== undefined
        ? { requiredSigners: options.requiredSigners }
        : {}),
      ...(options.quorum !== undefined ? { quorum: options.quorum } : {}),
    },
  );
  const baseVersionChainIntegrity = envelope.verifyVersionChainIntegrity();
  const signatureRevisionIntegrity = envelope.verifySignatureRevisionIntegrity();
  const versionChainIntegrity = {
    valid: baseVersionChainIntegrity.valid && signatureRevisionIntegrity.valid,
    ...(!baseVersionChainIntegrity.valid
      ? { reason: baseVersionChainIntegrity.reason }
      : !signatureRevisionIntegrity.valid
        ? { reason: signatureRevisionIntegrity.reason }
        : {}),
  };
  const sealIntegrity: SealVerificationV2 = envelope.isSealed
    ? envelope.verifySeal()
    : { valid: true, authenticated: false };
  const signaturesValid = results.length > 0 && results.every((result) => result.valid);
  const trusted = results.length > 0 && results.every((result) => result.trusted);
  const cryptographicallyValid =
    results.every((result) => result.cryptographicallyValid) &&
    policyIntegrity.valid &&
    versionChainIntegrity.valid &&
    sealIntegrity.valid &&
    fileContentValid &&
    latestRevisionSignatureFound;
  const valid =
    signaturesValid &&
    policyIntegrity.valid &&
    policyEvaluation.satisfied &&
    versionChainIntegrity.valid &&
    sealIntegrity.valid &&
    fileContentValid &&
    latestRevisionSignatureFound;
  return {
    valid,
    cryptographicallyValid,
    trusted,
    results,
    envelope,
    handler: "mjksmap",
    policyIntegrity,
    policyEvaluation,
    versionChainIntegrity,
    sealIntegrity,
    revisionAware,
    fileContentValid,
    ...(!valid
      ? {
          reason:
            results.find((result) => !result.valid)?.reason ??
            (!fileContentValid
              ? "Batch file bytes do not match the latest recorded revision"
              : !latestRevisionSignatureFound
                ? "No signature matches the latest recorded revision"
                : undefined) ??
            policyIntegrity.reason ??
            policyEvaluation.reason ??
            versionChainIntegrity.reason ??
            sealIntegrity.reason ??
            "V2 batch verification failed",
        }
      : {}),
  };
}

function buildHashesForEntry(
  bytes: Uint8Array,
  entry: MjksMapEntryV2,
): Map<HashAlgorithmId, MajikHash> {
  const algorithms = new Set<HashAlgorithmId>([entry.contentHash.alg]);
  for (const record of entry.envelope.signatures) {
    algorithms.add(record.contentHash.alg);
  }
  return digestBytes(bytes, [...algorithms]);
}

/** V2-native detached batch operations that parallel the legacy V1 workflow names. */
export class MajikSignatureBatchV2 {
  private constructor() {}

  /** Sign a batch as one V2 MJKSMAP or as individual MJKSIG sidecars. */
  static async signBatchDetached(
    files: BatchFileInputV2[],
    key: MajikKey,
    options: BatchSignOptionsV2 = {},
  ): Promise<BatchSignResultV2> {
    assertBatchPaths(files);
    const mode = options.mode ?? "map";
    const continueOnError = options.continueOnError ?? false;
    const failures: BatchSignFailureV2[] = [];
    const signatures: { path: string; blob: Blob }[] = [];
    let map = mode === "map" ? MajikSignatureMapV2.empty() : undefined;

    for (const file of files) {
      try {
        if (!(file.blob instanceof Blob)) {
          throw new TypeError("Batch file blob must be a Blob");
        }
        const mimeType = options.mimeType ?? (file.blob.type || undefined);
        const signed = await MajikSignatureEmbedV2.signFileDetached(
          file.blob,
          key,
          {
            ...options,
            ...(mimeType ? { mimeType } : {}),
            mode: undefined,
            continueOnError: undefined,
          } as SignFileV2Options,
        );
        if (mode === "map") {
          map = map!.withEntry({
            path: normalizeBatchPath(file.path),
            contentHash: signed.signature.contentHash.toJSON(),
            size: signed.blob.size,
            mimeType: signed.mimeType || undefined,
            envelope: signed.envelope.toJSON(),
          });
        } else {
          signatures.push({ path: normalizeBatchPath(file.path), blob: signed.mjksig });
        }
      } catch (error) {
        const message = error instanceof Error ? error.message : String(error);
        if (!continueOnError) {
          throw new Error(`Batch signing failed on "${file.path}": ${message}`, {
            cause: error,
          });
        }
        failures.push({ path: file.path, error: message });
      }
    }

    return mode === "map"
      ? { mode: "map", map: map!, mapBlob: map!.toMJKSMAP(), failures }
      : { mode: "separate", signatures, failures };
  }

  /**
   * Sign exact one-shot byte sources using bounded-memory hashing.
   * Inputs must contain canonical unsigned bytes; this method does not parse or
   * strip an embedded signature. Each source is consumed once.
   */
  static async signBatchDetachedStream(
    files: StreamingBatchFileInputV2[],
    key: MajikKey,
    options: BatchStreamingOptionsV2 = {},
  ): Promise<BatchSignResultV2> {
    assertBatchPaths(files);
    const mode = options.mode ?? "map";
    const continueOnError = options.continueOnError ?? false;
    const failures: BatchSignFailureV2[] = [];
    const signatures: { path: string; blob: Blob }[] = [];
    let map = mode === "map" ? MajikSignatureMapV2.empty() : undefined;
    const hashAlgorithm = options.hashAlgorithm ?? HASH_ALGORITHM_ID.SHA_256;

    for (let index = 0; index < files.length; index++) {
      const file = files[index]!;
      let bytesProcessed = 0;
      try {
        const hashed = await hashSourceAlgorithms(
          file.source,
          [hashAlgorithm],
          {
            ...options.streaming,
            totalBytes: file.totalBytes,
            onProgress: (progress) => {
              bytesProcessed = progress.bytesProcessed;
              options.onProgress?.({
                index,
                totalFiles: files.length,
                path: file.path,
                bytesProcessed: progress.bytesProcessed,
                ...(progress.totalBytes !== undefined
                  ? { totalBytes: progress.totalBytes }
                  : {}),
              });
            },
          },
        );
        const contentHash = hashed.hashes.get(hashAlgorithm);
        if (!contentHash) throw new Error("Streaming hash pipeline returned no digest");
        const { envelope, signature } = await signDigestIntoEnvelope(
          contentHash,
          key,
          options,
          options.contentType ?? file.mimeType,
        );
        if (mode === "map") {
          map = map!.withEntry({
            path: normalizeBatchPath(file.path),
            contentHash: signature.contentHash.toJSON(),
            size: bytesProcessed,
            mimeType: file.mimeType || undefined,
            envelope: envelope.toJSON(),
          });
        } else {
          signatures.push({ path: normalizeBatchPath(file.path), blob: envelope.toMJKSIG() });
        }
      } catch (error) {
        const message = error instanceof Error ? error.message : String(error);
        if (!continueOnError || options.streaming?.signal?.aborted) {
          throw new Error(
            `Batch streaming signing failed on "${file.path}": ${message}`,
            { cause: error },
          );
        }
        failures.push({ path: file.path, error: message });
      }
    }

    return mode === "map"
      ? { mode: "map", map: map!, mapBlob: map!.toMJKSMAP(), failures }
      : { mode: "separate", signatures, failures };
  }

  /** Verify buffered extracted files against a schema-v2 MJKSMAP. */
  static async verifyFilesFromMjksMap(
    map: MajikSignatureMapV2,
    files: BatchVerifyInputV2[],
    options: BatchVerifyOptionsV2 = {},
  ): Promise<FileVerifyResultV2[]> {
    assertBatchPaths(files);
    const algorithms = allManifestHashAlgorithms(map);
    const results: FileVerifyResultV2[] = [];

    for (const file of files) {
      let selectedResult: FileVerifyResultV2 | undefined;
      let firstInvalidResult: FileVerifyResultV2 | undefined;
      let sawTamperedPath = false;

      for await (const candidate of MajikSignatureEmbedV2.getUnsignedFileByteCandidates(file.blob, {
        mimeType: options.mimeType,
        forceFallback: options.forceFallback,
      })) {
        const hashes = digestBytes(candidate.bytes, algorithms);
        const resolved = findManifestEntry(map, file.path, hashes);
        if (!resolved.entry) continue;
        if (resolved.tampered) {
          sawTamperedPath = true;
          continue;
        }

        const envelope = MajikSignatureEnvelopeV2.fromJSON(resolved.entry.envelope);
        const verification = await verifyEnvelope(envelope, hashes, options);
        const candidateResult: FileVerifyResultV2 = {
          path: file.path,
          status: verification.valid ? "verified" : "invalid",
          verification,
          ...(!verification.valid && verification.reason
            ? { reason: verification.reason }
            : {}),
          ...(resolved.relocatedFrom ? { relocatedFrom: resolved.relocatedFrom } : {}),
        };

        // A candidate is accepted only after the entire signature, policy,
        // version-chain, and seal verification succeeds. When content matches
        // but a separate trust/integrity check fails, retrying another byte
        // representation cannot repair that failure.
        if (verification.valid || verification.fileContentValid) {
          selectedResult = candidateResult;
          break;
        }
        firstInvalidResult ??= candidateResult;
      }

      if (selectedResult ?? firstInvalidResult) {
        results.push(selectedResult ?? firstInvalidResult!);
        continue;
      }
      if (sawTamperedPath) {
        results.push({
          path: file.path,
          status: "tampered",
          reason: "File content no longer matches the digest recorded at this manifest path",
        });
        continue;
      }
      if (options.requireAllPresent) {
        throw new Error(`File "${file.path}" was not found in the V2 signature map`);
      }
      results.push({
        path: file.path,
        status: "not_in_map",
        reason: `No signature entry found for "${file.path}" (checked by path and content hash)`,
      });
    }
    return results;
  }

  /** Verify exact one-shot byte sources against a schema-v2 MJKSMAP in one pass per file. */
  static async verifyFilesFromMjksMapStream(
    map: MajikSignatureMapV2,
    files: StreamingBatchVerifyInputV2[],
    options: BatchStreamingVerifyOptionsV2 = {},
  ): Promise<FileVerifyResultV2[]> {
    assertBatchPaths(files);
    const algorithms = allManifestHashAlgorithms(map);
    const results: FileVerifyResultV2[] = [];

    for (let index = 0; index < files.length; index++) {
      const file = files[index]!;
      if (algorithms.length === 0) {
        if (options.requireAllPresent) {
          throw new Error(`File "${file.path}" was not found in the V2 signature map`);
        }
        results.push({
          path: file.path,
          status: "not_in_map",
          reason: `No signature entry found for "${file.path}" because the manifest is empty`,
        });
        continue;
      }
      const hashed = await hashSourceAlgorithms(file.source, algorithms, {
        ...options.streaming,
        totalBytes: file.totalBytes,
        onProgress: (progress) => {
          options.onProgress?.({
            index,
            totalFiles: files.length,
            path: file.path,
            bytesProcessed: progress.bytesProcessed,
            ...(progress.totalBytes !== undefined
              ? { totalBytes: progress.totalBytes }
              : {}),
          });
        },
      });
      const resolved = findManifestEntry(map, file.path, hashed.hashes);
      if (resolved.tampered) {
        results.push({
          path: file.path,
          status: "tampered",
          reason: "Streamed content no longer matches the digest recorded at this manifest path",
        });
        continue;
      }
      if (!resolved.entry) {
        if (options.requireAllPresent) {
          throw new Error(`File "${file.path}" was not found in the V2 signature map`);
        }
        results.push({
          path: file.path,
          status: "not_in_map",
          reason: `No signature entry found for "${file.path}" (checked by path and content hash)`,
        });
        continue;
      }
      const envelope = MajikSignatureEnvelopeV2.fromJSON(resolved.entry.envelope);
      const verification = await verifyEnvelope(envelope, hashed.hashes, options);
      results.push({
        path: file.path,
        status: verification.valid ? "verified" : "invalid",
        verification,
        ...(!verification.valid && verification.reason
          ? { reason: verification.reason }
          : {}),
        ...(resolved.relocatedFrom ? { relocatedFrom: resolved.relocatedFrom } : {}),
      });
    }
    return results;
  }

  /** Verify a MJKSMAP batch using only the selected signer's public keys. */
  static async verifyFilesFromMjksMapWithKey(
    map: MajikSignatureMapV2,
    files: BatchVerifyInputV2[],
    key: MajikKey,
    options: Omit<BatchVerifyOptionsV2, "expectedSigners" | "expectedSignerId"> & {
      algorithms?: readonly string[];
    } = {},
  ): Promise<FileVerifyResultV2[]> {
    const { algorithms, ...verifyOptions } = options;
    const expectedSigner = MajikSignatureEmbedV2.expectedSignerFromKey(
      key,
      algorithms ?? DEFAULT_SIGNATURE_ALGORITHMS,
    );
    return MajikSignatureBatchV2.verifyFilesFromMjksMap(map, files, {
      ...verifyOptions,
      expectedSignerId: key.fingerprint,
      expectedSigners: [expectedSigner],
      allowEmbeddedSigners: false,
    });
  }

  /** Aggregate per-file batch outcomes into one pass/fail summary. */
  static summarizeBatchVerification(
    results: readonly FileVerifyResultV2[],
  ): BatchVerifySummaryV2 {
    const summary: BatchVerifySummaryV2 = {
      total: results.length,
      verified: 0,
      invalid: 0,
      tampered: 0,
      notInMap: 0,
      allValid: false,
    };
    for (const result of results) {
      if (result.status === "verified") summary.verified++;
      else if (result.status === "invalid") summary.invalid++;
      else if (result.status === "tampered") summary.tampered++;
      else summary.notInMap++;
    }
    summary.allValid = summary.total > 0 && summary.verified === summary.total;
    return summary;
  }
}


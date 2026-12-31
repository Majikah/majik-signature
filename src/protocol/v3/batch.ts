/**
 * V3 batch signing and verification over authenticated MJKSMAP manifests.
 *
 * Each file is signed with its own V3 envelope. The manifest root envelope
 * separately authenticates the path-to-digest mapping for the whole batch.
 * Streaming variants consume each source once and retain only digest state.
 */
import type { MajikKey } from "@majikah/majik-key";
import {
  HASH_ALGORITHM_ID,
  MajikHash,
  type HashAlgorithmId,
} from "../../core/hash/index.js";
import { hashSource } from "../../core/hash/streaming/sha256-stream.js";
import type {
  StreamingByteSource,
  StreamingHashOptions,
} from "../../core/hash/streaming/types.js";
import { MAX_MJKSMAP_ENTRIES, MAX_MJKSMAP_PATH_CHARS } from "../../core/constants.js";
import {
  DEFAULT_HASH_CHUNK_SIZE,
  validateHashChunkSize,
} from "../../core/hash/streaming/config.js";
import type { TrustProvider, TrustProviderRequest, TrustedSignerResolution } from "../../core/trust/types.js";
import type { FileLike } from "../v1/types.js";
import { MajikSignatureRecordV3 } from "./signature.js";
import { MajikSignatureV3 } from "./handler.js";
import { MajikSignatureEmbedV3, type SignFileV3Options, type SignFileDetachedV3Result } from "./embed.js";
import { MajikSignatureEnvelopeV3 } from "./envelope.js";
import { MajikSignatureMapV3, type CreateMjksMapV3Options } from "./mjksmap.js";
import type {
  EnvelopeVerificationV3,
  VerifyEnvelopeOptionsV3,
} from "./types.js";

/** One buffered file supplied to V3 batch signing. */
export interface BatchFileInputV3 {
  path: string;
  file: FileLike;
  mimeType?: string;
  forceFallback?: boolean;
}

/** Shared controls for buffered V3 batch signing. */
export interface SignBatchMapV3Options {
  fileOptions?: SignFileV3Options;
  manifestOptions?: CreateMjksMapV3Options;
}

/** One signed buffered file and its detached V3 envelope. */
export interface BatchSignedFileV3 {
  path: string;
  size: number;
  signed: SignFileDetachedV3Result;
}

/** Result of V3 batch signing, including the authenticated manifest. */
export interface SignBatchMapV3Result {
  manifest: MajikSignatureMapV3;
  files: readonly BatchSignedFileV3[];
}

/** One exact one-shot byte source supplied to V3 streaming batch signing. */
export interface StreamingBatchFileInputV3 {
  path: string;
  source: StreamingByteSource;
  totalBytes?: number;
  mimeType?: string;
}

/** Progress event for one V3 streaming batch file. */
export interface BatchStreamingProgressV3 {
  index: number;
  totalFiles: number;
  path: string;
  bytesProcessed: number;
  totalBytes?: number;
}

/** Controls for V3 streaming signing and verification. */
export interface BatchStreamingOptionsV3 {
  fileOptions?: SignFileV3Options;
  manifestOptions?: CreateMjksMapV3Options;
  streaming?: Omit<StreamingHashOptions, "algorithm" | "totalBytes" | "onProgress">;
  onProgress?: (progress: BatchStreamingProgressV3) => void;
}

/** Signed stream output: the input is not materialized or returned. */
export interface BatchSignedStreamFileV3 {
  path: string;
  size: number;
  mimeType?: string;
  envelope: MajikSignatureEnvelopeV3;
  signature: MajikSignatureRecordV3;
  mjksig: Blob;
}

/** Result of streaming V3 batch signing. */
export interface SignBatchMapStreamV3Result {
  manifest: MajikSignatureMapV3;
  files: readonly BatchSignedStreamFileV3[];
}

/** One buffered file supplied to V3 MJKSMAP verification. */
export interface BatchVerifyFileInputV3 {
  path: string;
  file: FileLike;
  mimeType?: string;
  forceFallback?: boolean;
}

/** One exact one-shot stream supplied to V3 MJKSMAP verification. */
export interface StreamingBatchVerifyInputV3 {
  path: string;
  source: StreamingByteSource;
  totalBytes?: number;
}

/** Controls for V3 MJKSMAP verification. */
export interface BatchVerifyOptionsV3 extends Omit<VerifyEnvelopeOptionsV3, "content"> {
  /** Require every manifest entry to be supplied exactly once. Defaults to true. */
  requireAllPresent?: boolean;
  /** Require this signer identity to be present in the authenticated root and each matched file envelope. */
  expectedSignerId?: string;
}

/** Controls for V3 streaming MJKSMAP verification. */
export interface BatchStreamingVerifyOptionsV3 extends BatchVerifyOptionsV3 {
  streaming?: Omit<StreamingHashOptions, "algorithm" | "totalBytes" | "onProgress">;
  onProgress?: (progress: BatchStreamingProgressV3) => void;
}

/** Classification of one input's relationship to the authenticated V3 manifest. */
export interface BatchFileVerificationV3 {
  path: string;
  valid: boolean;
  status: "path_match" | "path_tampered" | "relocated" | "not_found";
  originalPath?: string;
  reason?: string;
  entryVerification?: EnvelopeVerificationV3;
}

/** Aggregate V3 batch verification outcome. */
export interface BatchMapVerificationV3 {
  valid: boolean;
  manifestVerification: EnvelopeVerificationV3;
  files: readonly BatchFileVerificationV3[];
  verifiedCount: number;
  failedCount: number;
  missing: readonly string[];
  reason?: string;
}

/** Summary shape equivalent to the legacy V2 batch summary, with V3 statuses. */
export interface BatchVerifySummaryV3 {
  total: number;
  verified: number;
  invalid: number;
  tampered: number;
  notFound: number;
  relocated: number;
  allValid: boolean;
}

function normalizeBatchPath(path: unknown): string {
  if (
    typeof path !== "string" ||
    path.trim().length === 0 ||
    path.length > MAX_MJKSMAP_PATH_CHARS ||
    /[\u0000-\u001f\u007f\u202a-\u202e\u2066-\u2069]/u.test(path)
  ) {
    throw new TypeError("Every V3 batch file must have a safe, non-empty relative path");
  }
  const normalized = path.replace(/\\/g, "/").trim().replace(/^[a-zA-Z]:/, "").replace(/^\/+/, "");
  if (!normalized || normalized.split("/").some((segment) => !segment || segment === "." || segment === "..")) {
    throw new TypeError("V3 batch paths must be normalized relative paths without dot segments");
  }
  return normalized;
}

function assertUniquePaths(files: readonly { path: string }[]): void {
  if (!Array.isArray(files) || files.length === 0 || files.length > MAX_MJKSMAP_ENTRIES) {
    throw new TypeError("V3 batch must contain between 1 and the configured maximum number of files");
  }
  const seen = new Set<string>();
  for (const file of files) {
    const path = normalizeBatchPath(file?.path);
    if (seen.has(path)) throw new TypeError("V3 batch contains duplicate normalized path: " + path);
    seen.add(path);
  }
}

function trustProviderForKey(key: MajikKey, fallback?: TrustProvider): TrustProvider {
  return {
    resolveSigner: async (request: TrustProviderRequest): Promise<TrustedSignerResolution | null | undefined> => {
      const existing = await fallback?.resolveSigner(request);
      if (existing) return existing;
      if (request.signerId !== key.fingerprint) return undefined;
      const expected = MajikSignatureRecordV3.expectedSignerFromKey(key, request.algorithms);
      return {
        signerId: key.fingerprint,
        identityStatus: "trusted",
        authorizedPurposes: [request.purpose],
        keys: expected.keys.map((entry) => ({ ...entry, status: "active" as const })),
        sourceId: "caller-supplied-majik-key",
      };
    },
  };
}

async function* readChunks(
  source: StreamingByteSource,
  chunkSize: number,
  signal?: AbortSignal,
): AsyncGenerator<Uint8Array> {
  const yieldBuffer = async function* (bytes: Uint8Array): AsyncGenerator<Uint8Array> {
    for (let offset = 0; offset < bytes.byteLength; offset += chunkSize) {
      if (signal?.aborted) throw new Error("V3 batch hashing was aborted");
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
    yield* readChunks(source.stream(), chunkSize, signal);
    return;
  }
  if (typeof source === "object" && source !== null &&
      typeof (source as ReadableStream<Uint8Array>).getReader === "function") {
    const reader = (source as ReadableStream<Uint8Array>).getReader();
    try {
      while (true) {
        if (signal?.aborted) throw new Error("V3 batch hashing was aborted");
        const next = await reader.read();
        if (next.done) break;
        if (!(next.value instanceof Uint8Array)) throw new TypeError("V3 stream yielded a non-Uint8Array chunk");
        yield* yieldBuffer(next.value);
      }
    } catch (error) {
      try { await reader.cancel(error); } catch { /* Preserve the original error. */ }
      throw error;
    } finally {
      reader.releaseLock();
    }
    return;
  }
  if (typeof source === "object" && source !== null && Symbol.asyncIterator in source) {
    for await (const chunk of source as AsyncIterable<Uint8Array>) {
      if (!(chunk instanceof Uint8Array)) throw new TypeError("V3 async iterable yielded a non-Uint8Array chunk");
      yield* yieldBuffer(chunk);
    }
    return;
  }
  throw new TypeError("Unsupported V3 streaming byte source");
}

async function hashSourceAlgorithms(
  source: StreamingByteSource,
  algorithms: readonly HashAlgorithmId[],
  options: {
    totalBytes?: number;
    maxBytes?: number;
    chunkSize?: number;
    signal?: AbortSignal;
    onProgress?: StreamingHashOptions["onProgress"];
  } = {},
): Promise<{ hashes: Map<HashAlgorithmId, MajikHash>; bytesProcessed: number }> {
  const distinct = [...new Set(algorithms)];
  if (distinct.length === 0) throw new TypeError("At least one V3 MJKSMAP hash algorithm is required");
  const chunkSize = options.chunkSize ?? DEFAULT_HASH_CHUNK_SIZE;
  /** Performs the validate hash chunk size operation for this V3 implementation. */
  validateHashChunkSize(chunkSize);
  for (const [field, value] of [["totalBytes", options.totalBytes], ["maxBytes", options.maxBytes]] as const) {
    if (value !== undefined && (!Number.isSafeInteger(value) || value < 0)) {
      throw new RangeError(field + " must be a non-negative safe integer");
    }
  }
  const knownSize = source instanceof Uint8Array ? source.byteLength
    : source instanceof ArrayBuffer ? source.byteLength
      : typeof Blob !== "undefined" && source instanceof Blob ? source.size : undefined;
  if (knownSize !== undefined && options.totalBytes !== undefined && knownSize !== options.totalBytes) {
    throw new TypeError("V3 stream length does not match totalBytes");
  }
  const expectedSize = options.totalBytes ?? knownSize;
  if (expectedSize !== undefined && options.maxBytes !== undefined && expectedSize > options.maxBytes) {
    throw new RangeError("V3 stream exceeds maxBytes");
  }
  const writers = new Map(distinct.map((algorithm) => [algorithm, MajikHash.createWriter(algorithm)]));
  let bytesProcessed = 0;
  if (options.signal?.aborted) throw new Error("V3 batch hashing was aborted");
  for await (const chunk of readChunks(source, chunkSize, options.signal)) {
    if (chunk.byteLength === 0) continue;
    const next = bytesProcessed + chunk.byteLength;
    if (!Number.isSafeInteger(next)) throw new RangeError("V3 stream byte count exceeds safe integer range");
    if (options.maxBytes !== undefined && next > options.maxBytes) throw new RangeError("V3 stream exceeds maxBytes");
    if (expectedSize !== undefined && next > expectedSize) throw new TypeError("V3 stream contains more bytes than totalBytes");
    for (const writer of writers.values()) writer.update(chunk);
    bytesProcessed = next;
    options.onProgress?.({ bytesProcessed, ...(expectedSize !== undefined ? { totalBytes: expectedSize } : {}) });
  }
  if (expectedSize !== undefined && bytesProcessed !== expectedSize) {
    throw new TypeError("V3 stream ended before totalBytes were read");
  }
  return {
    hashes: new Map([...writers].map(([algorithm, writer]) => [algorithm, writer.digest()])),
    bytesProcessed,
  };
}

function manifestHashAlgorithms(manifest: MajikSignatureMapV3): HashAlgorithmId[] {
  return [...new Set(manifest.entries.map((entry) => MajikHash.fromJSON(entry.contentHash).alg))];
}

function resolveFromHashes(
  manifest: MajikSignatureMapV3,
  path: string,
  hashes: ReadonlyMap<HashAlgorithmId, MajikHash>,
): { status: "path_match" | "path_tampered" | "relocated" | "not_found"; entry?: ReturnType<MajikSignatureMapV3["getByPath"]>; originalPath?: string } {
  const normalized = normalizeBatchPath(path);
  const direct = manifest.getByPath(normalized);
  if (direct) {
    const digest = hashes.get(MajikHash.fromJSON(direct.contentHash).alg);
    return digest?.equals(MajikHash.fromJSON(direct.contentHash))
      ? { status: "path_match", entry: direct }
      : { status: "path_tampered", entry: direct };
  }
  for (const entry of manifest.entries) {
    const expected = MajikHash.fromJSON(entry.contentHash);
    const actual = hashes.get(expected.alg);
    if (actual?.equals(expected)) return { status: "relocated", entry, originalPath: entry.path };
  }
  return { status: "not_found" };
}

/** Public V3 implementation responsible for majik signature batch v3 operations. */
export class MajikSignatureBatchV3 {
  /** Sign every file with a V3 envelope and authenticate the path/digest manifest. */
  static async signMap(
    files: readonly BatchFileInputV3[],
    signer: MajikKey,
    options: SignBatchMapV3Options = {},
  ): Promise<SignBatchMapV3Result> {
    assertUniquePaths(files);
    const signed: BatchSignedFileV3[] = [];
    const entries = [];
    for (const input of files) {
      if (!input || !input.file) throw new TypeError("V3 batch file input must contain a file");
      const prepared = await MajikSignatureEmbedV3.prepareDetachedContent(input.file, {
        mimeType: options.fileOptions?.mimeType ?? input.mimeType,
        forceFallback: options.fileOptions?.forceFallback ?? input.forceFallback,
      });
      const result = await MajikSignatureEmbedV3.signFileDetached(
        prepared.content,
        signer,
        { ...options.fileOptions, mimeType: prepared.mimeType },
      );
      signed.push({ path: normalizeBatchPath(input.path), size: prepared.content.byteLength, signed: result });
      entries.push({
        path: normalizeBatchPath(input.path),
        contentHash: result.signature.contentHash.toJSON(),
        size: prepared.content.byteLength,
        mimeType: result.mimeType,
        envelope: result.envelope.toJSON(),
      });
    }
    const manifest = await MajikSignatureMapV3.create(entries, signer, options.manifestOptions);
    return { manifest, files: Object.freeze(signed) };
  }

  /**
   * Sign exact one-shot sources using one bounded-memory hash pass per file.
   * The source must already represent the exact canonical bytes to sign.
   */
  static async signMapStream(
    files: readonly StreamingBatchFileInputV3[],
    signer: MajikKey,
    options: BatchStreamingOptionsV3 = {},
  ): Promise<SignBatchMapStreamV3Result> {
    assertUniquePaths(files);
    const fileOptions = options.fileOptions ?? {};
    if (fileOptions.existingEnvelope) {
      throw new TypeError("V3 streaming batch signing cannot extend an existing envelope; provide canonical unsigned sources");
    }
    const signed: BatchSignedStreamFileV3[] = [];
    const entries = [];
    const protocol = new MajikSignatureV3();
    const hashAlgorithm = fileOptions.hashAlgorithm ?? HASH_ALGORITHM_ID.SHA_256;
    for (let index = 0; index < files.length; index++) {
      const input = files[index]!;
      const result = await hashSource(input.source, {
        ...options.streaming,
        algorithm: hashAlgorithm,
        ...(input.totalBytes !== undefined ? { totalBytes: input.totalBytes } : {}),
        onProgress: (progress) => options.onProgress?.({
          index,
          totalFiles: files.length,
          path: normalizeBatchPath(input.path),
          bytesProcessed: progress.bytesProcessed,
          ...(progress.totalBytes !== undefined ? { totalBytes: progress.totalBytes } : {}),
        }),
      });
      if (!result.hash) throw new Error("V3 streaming hash did not return a validated MajikHash");
      const policy = fileOptions.policy ?? {
        signers: { mode: "open" as const },
        algorithms: { mode: "issuer" as const },
      };
      const envelope = await protocol.createEnvelopeFromHash(result.hash, signer, {
        ...policy,
        ...(fileOptions.issuerAlgorithms !== undefined || fileOptions.algorithms !== undefined
          ? { issuerAlgorithms: fileOptions.issuerAlgorithms ?? fileOptions.algorithms }
          : {}),
        hashAlgorithm,
        ...(fileOptions.timestamp !== undefined ? { timestamp: fileOptions.timestamp } : {}),
        ...(fileOptions.contentType !== undefined || input.mimeType !== undefined
          ? { contentType: fileOptions.contentType ?? input.mimeType }
          : {}),
        ...(fileOptions.validUntil !== undefined ? { validUntil: fileOptions.validUntil } : {}),
        ...(fileOptions.sessionContextHash !== undefined ? { sessionContextHash: fileOptions.sessionContextHash } : {}),
        ...(fileOptions.algorithmPolicyProvider
          ? { algorithmPolicyProvider: fileOptions.algorithmPolicyProvider }
          : {}),
      });
      const signature = envelope.signatures[0];
      if (!signature) throw new Error("V3 streaming batch did not create its issuer signature");
      const mjksig = envelope.toMJKSIG();
      signed.push({
        path: normalizeBatchPath(input.path),
        size: result.bytesProcessed,
        ...(input.mimeType !== undefined ? { mimeType: input.mimeType } : {}),
        envelope,
        signature,
        mjksig,
      });
      entries.push({
        path: normalizeBatchPath(input.path),
        contentHash: result.hash.toJSON(),
        size: result.bytesProcessed,
        ...(input.mimeType !== undefined ? { mimeType: input.mimeType } : {}),
        envelope: envelope.toJSON(),
      });
    }
    const manifest = await MajikSignatureMapV3.create(entries, signer, options.manifestOptions);
    return { manifest, files: Object.freeze(signed) };
  }

  /** Authenticate the manifest and verify every supplied file against its path and V3 envelope. */
  static async verifyMap(
    manifest: MajikSignatureMapV3,
    files: readonly BatchVerifyFileInputV3[],
    options: BatchVerifyOptionsV3 = {},
  ): Promise<BatchMapVerificationV3> {
    assertUniquePaths(files);
    const rootVerification = await manifest.verifyRoot(options);
    const expectedRootSignerPresent = options.expectedSignerId === undefined ||
      manifest.rootEnvelope.signatures.some((entry) => entry.signerId === options.expectedSignerId);
    const manifestVerification: EnvelopeVerificationV3 = expectedRootSignerPresent
      ? rootVerification
      : {
          ...rootVerification,
          valid: false,
          reason: "The expected V3 signer is not present in the authenticated manifest root envelope",
        };
    const results: BatchFileVerificationV3[] = [];
    const usedEntries = new Set<string>();
    for (const input of files) {
      const path = normalizeBatchPath(input.path);
      const prepared = await MajikSignatureEmbedV3.prepareDetachedContent(input.file, {
        mimeType: input.mimeType,
        forceFallback: input.forceFallback,
      });
      const bytes = prepared.content;
      const resolved = await manifest.resolveEntry(path, bytes);
      // A supplied file at a committed path counts as present even when its
      // content is tampered. Do not also classify that entry as missing.
      if (resolved.entry && resolved.status === "path_tampered") {
        usedEntries.add(resolved.entry.path);
      }
      if (!resolved.entry || (resolved.status !== "path_match" && resolved.status !== "relocated")) {
        results.push({
          path,
          valid: false,
          status: resolved.status,
          ...(resolved.entry ? { originalPath: resolved.entry.path } : {}),
          reason: resolved.status === "path_tampered"
            ? "V3 batch content does not match the digest committed at this path"
            : "V3 batch content was not found in the authenticated manifest",
        });
        continue;
      }
      if (usedEntries.has(resolved.entry.path)) {
        results.push({
          path,
          valid: false,
          status: "not_found",
          originalPath: resolved.entry.path,
          reason: "The same authenticated V3 manifest entry was supplied more than once",
        });
        continue;
      }
      usedEntries.add(resolved.entry.path);
      const envelope = MajikSignatureEnvelopeV3.fromJSON(resolved.entry.envelope);
      const expectedFileSignerPresent = options.expectedSignerId === undefined ||
        envelope.signatures.some((entry) => entry.signerId === options.expectedSignerId);
      const entryVerification = await envelope.verify({ ...options, content: bytes });
      const valid = manifestVerification.valid && entryVerification.valid && expectedFileSignerPresent;
      results.push({
        path,
        valid,
        status: resolved.status,
        ...(resolved.originalPath ? { originalPath: resolved.originalPath } : {}),
        entryVerification,
        ...(!valid ? {
          reason: !manifestVerification.valid
            ? manifestVerification.reason ?? "V3 manifest root authentication failed"
            : !expectedFileSignerPresent
              ? "The expected V3 signer is not present in this file envelope"
              : entryVerification.reason ?? "V3 batch file signature verification failed",
        } : {}),
      });
    }
    const missing = manifest.entries.map((entry) => entry.path).filter((path) => !usedEntries.has(path));
    if (options.requireAllPresent !== false) {
      for (const path of missing) {
        results.push({
          path,
          valid: false,
          status: "not_found",
          reason: "The authenticated V3 manifest entry was not supplied for verification",
        });
      }
    }
    const verifiedCount = results.filter((entry) => entry.valid).length;
    const failedCount = results.length - verifiedCount;
    const valid = manifestVerification.valid && failedCount === 0 &&
      (options.requireAllPresent === false || missing.length === 0);
    return {
      valid,
      manifestVerification,
      files: Object.freeze(results),
      verifiedCount,
      failedCount,
      missing: Object.freeze(missing),
      ...(!manifestVerification.valid
        ? { reason: manifestVerification.reason ?? "V3 batch manifest root authentication failed" }
        : failedCount > 0
          ? { reason: "One or more V3 batch files failed path, digest, trust, policy, or signature verification" }
          : {}),
    };
  }

  /** Verify a V3 manifest using one supplied MajikKey as a signer/sealer trust source. */
  static verifyMapWithKey(
    manifest: MajikSignatureMapV3,
    files: readonly BatchVerifyFileInputV3[],
    key: MajikKey,
    options: Omit<BatchVerifyOptionsV3, "trustProvider" | "expectedSignerId" | "requireTrustedSigners"> & {
      trustProvider?: TrustProvider;
    } = {},
  ): Promise<BatchMapVerificationV3> {
    return this.verifyMap(manifest, files, {
      ...options,
      expectedSignerId: key.fingerprint,
      requireTrustedSigners: true,
      trustProvider: trustProviderForKey(key, options.trustProvider),
    });
  }

  /** Verify one-shot streams against a V3 manifest, hashing all relevant algorithms in one pass per file. */
  static async verifyMapStream(
    manifest: MajikSignatureMapV3,
    files: readonly StreamingBatchVerifyInputV3[],
    options: BatchStreamingVerifyOptionsV3 = {},
  ): Promise<BatchMapVerificationV3> {
    assertUniquePaths(files);
    const rootVerification = await manifest.verifyRoot(options);
    const expectedRootSignerPresent = options.expectedSignerId === undefined ||
      manifest.rootEnvelope.signatures.some((entry) => entry.signerId === options.expectedSignerId);
    const manifestVerification: EnvelopeVerificationV3 = expectedRootSignerPresent
      ? rootVerification
      : {
          ...rootVerification,
          valid: false,
          reason: "The expected V3 signer is not present in the authenticated manifest root envelope",
        };
    const algorithms = manifestHashAlgorithms(manifest);
    const results: BatchFileVerificationV3[] = [];
    const usedEntries = new Set<string>();
    for (let index = 0; index < files.length; index++) {
      const input = files[index]!;
      const path = normalizeBatchPath(input.path);
      const hashed = await hashSourceAlgorithms(input.source, algorithms, {
        ...(input.totalBytes !== undefined ? { totalBytes: input.totalBytes } : {}),
        ...(options.streaming?.maxBytes !== undefined ? { maxBytes: options.streaming.maxBytes } : {}),
        ...(options.streaming?.chunkSize !== undefined ? { chunkSize: options.streaming.chunkSize } : {}),
        ...(options.streaming?.signal !== undefined ? { signal: options.streaming.signal } : {}),
        onProgress: (progress) => options.onProgress?.({
          index,
          totalFiles: files.length,
          path,
          bytesProcessed: progress.bytesProcessed,
          ...(progress.totalBytes !== undefined ? { totalBytes: progress.totalBytes } : {}),
        }),
      });
      const resolved = resolveFromHashes(manifest, path, hashed.hashes);
      // A supplied file at a committed path counts as present even when its
      // digest is tampered. Do not report the same entry as both tampered and missing.
      if (resolved.entry && resolved.status === "path_tampered") {
        usedEntries.add(resolved.entry.path);
      }
      if (!resolved.entry || (resolved.status !== "path_match" && resolved.status !== "relocated")) {
        results.push({
          path,
          valid: false,
          status: resolved.status,
          reason: resolved.status === "path_tampered"
            ? "V3 stream digest does not match the manifest entry committed at this path"
            : "V3 stream content was not found in the authenticated manifest",
        });
        continue;
      }
      if (usedEntries.has(resolved.entry.path)) {
        results.push({
          path,
          valid: false,
          status: "not_found",
          originalPath: resolved.entry.path,
          reason: "The same authenticated V3 manifest entry was supplied more than once",
        });
        continue;
      }
      usedEntries.add(resolved.entry.path);
      const envelope = MajikSignatureEnvelopeV3.fromJSON(resolved.entry.envelope);
      const expectedFileSignerPresent = options.expectedSignerId === undefined ||
        envelope.signatures.some((entry) => entry.signerId === options.expectedSignerId);
      const entryVerification = await envelope.verify(options);
      const valid = manifestVerification.valid && entryVerification.valid && expectedFileSignerPresent;
      results.push({
        path,
        valid,
        status: resolved.status,
        ...(resolved.originalPath ? { originalPath: resolved.originalPath } : {}),
        entryVerification,
        ...(!valid ? {
          reason: !manifestVerification.valid
            ? manifestVerification.reason ?? "V3 manifest root authentication failed"
            : !expectedFileSignerPresent
              ? "The expected V3 signer is not present in this streamed file envelope"
              : entryVerification.reason ?? "V3 stream signature commitment verification failed",
        } : {}),
      });
    }
    const missing = manifest.entries.map((entry) => entry.path).filter((path) => !usedEntries.has(path));
    if (options.requireAllPresent !== false) {
      for (const path of missing) {
        results.push({
          path,
          valid: false,
          status: "not_found",
          reason: "The authenticated V3 manifest entry was not supplied for streaming verification",
        });
      }
    }
    const verifiedCount = results.filter((entry) => entry.valid).length;
    const failedCount = results.length - verifiedCount;
    const valid = manifestVerification.valid && failedCount === 0 &&
      (options.requireAllPresent === false || missing.length === 0);
    return {
      valid,
      manifestVerification,
      files: Object.freeze(results),
      verifiedCount,
      failedCount,
      missing: Object.freeze(missing),
      ...(!manifestVerification.valid
        ? { reason: manifestVerification.reason ?? "V3 batch manifest root authentication failed" }
        : failedCount > 0
          ? { reason: "One or more V3 streaming batch files failed verification" }
          : {}),
    };
  }

  /** Verify one-shot streams while resolving the supplied MajikKey as trusted evidence. */
  static verifyMapStreamWithKey(
    manifest: MajikSignatureMapV3,
    files: readonly StreamingBatchVerifyInputV3[],
    key: MajikKey,
    options: Omit<BatchStreamingVerifyOptionsV3, "trustProvider" | "expectedSignerId" | "requireTrustedSigners"> & {
      trustProvider?: TrustProvider;
    } = {},
  ): Promise<BatchMapVerificationV3> {
    return this.verifyMapStream(manifest, files, {
      ...options,
      expectedSignerId: key.fingerprint,
      requireTrustedSigners: true,
      trustProvider: trustProviderForKey(key, options.trustProvider),
    });
  }

  /** Summarize V3 batch-file verification results. */
  static summarizeBatchVerification(
    results: readonly BatchFileVerificationV3[],
  ): BatchVerifySummaryV3 {
    const verified = results.filter((entry) => entry.valid).length;
    const tampered = results.filter((entry) => entry.status === "path_tampered").length;
    const notFound = results.filter((entry) => entry.status === "not_found").length;
    const relocated = results.filter((entry) => entry.status === "relocated" && entry.valid).length;
    return {
      total: results.length,
      verified,
      invalid: results.length - verified - tampered - notFound,
      tampered,
      notFound,
      relocated,
      allValid: results.length > 0 && verified === results.length,
    };
  }
}

/**
 * Developer-facing MJKSMAP construction helpers. These compose the existing
 * streaming hasher, V2 envelope, and V2 manifest implementations.
 */
import { hashSource } from "../core/hash/streaming/sha256-stream.js";
import type {
  StreamingByteSource,
  StreamingHashOptions,
} from "../core/hash/streaming/types.js";
import { MajikSignatureEnvelopeV2 } from "../protocol/v2/envelope.js";
import { MajikSignatureMapV2 } from "../protocol/v2/mjksmap.js";
import type { MjksMapEntryV2 } from "../protocol/v2/mjksmap.js";
import type { MultiSigEnvelopeV2JSON } from "../protocol/v2/types.js";

/** Text or streaming byte source used to compute a manifest entry's content digest. */
export type MjksMapContentSource = string | StreamingByteSource;
/** Streaming controls accepted by the entry builder; the digest algorithm and total length are derived. */
export type MjksMapEntryHashOptions = Omit<
  StreamingHashOptions,
  "algorithm" | "totalBytes"
>;

/** Inputs required to build and verify a single V2 manifest entry. */
export interface CreateMjksMapEntryV2Input {
  path: string;
  content: MjksMapContentSource;
  envelope: MajikSignatureEnvelopeV2 | MultiSigEnvelopeV2JSON;
  /** Optional expected byte count; the stream must match it exactly. */
  size?: number;
  /** Optional MIME type; a Blob's declared type is used when omitted. */
  mimeType?: string;
  /** Streaming controls; the hash algorithm is derived from the envelope. */
  hashOptions?: MjksMapEntryHashOptions;
}

/** Inputs for constructing an immutable V2 manifest from validated entries. */
export interface CreateMjksMapV2Input {
  entries: readonly MjksMapEntryV2[];
  createdAt?: string;
}

function getKnownByteLength(source: StreamingByteSource): number | undefined {
  if (source instanceof Uint8Array) return source.byteLength;
  if (source instanceof ArrayBuffer) return source.byteLength;
  if (typeof Blob !== "undefined" && source instanceof Blob) return source.size;
  return undefined;
}

/**
 * Create a validated V2 map entry from original content and its envelope.
 *
 * The hash algorithm is inferred from the first signer record. Every signer
 * must commit to the same digest, and the computed content digest must match
 * it. Blob, ReadableStream, and AsyncIterable sources use the shared bounded-
 * memory hasher; the helper does not buffer a full large file.
 */
/**
 * Hash original content and build a validated V2 manifest entry.
 * The computed digest must match the digest committed by every signature in
 * the supplied envelope; stream controls are forwarded to the shared hasher.
 */
export async function createMjksMapEntryV2(
  input: CreateMjksMapEntryV2Input,
): Promise<MjksMapEntryV2> {
  if (!input || typeof input !== "object") {
    throw new TypeError("createMjksMapEntryV2() requires an options object");
  }

  const envelope = input.envelope instanceof MajikSignatureEnvelopeV2
    ? input.envelope
    : MajikSignatureEnvelopeV2.fromJSON(input.envelope);
  if (envelope.signatures.length === 0) {
    throw new TypeError("A MJKSMAP entry requires an envelope with signatures");
  }

  const expectedHash = envelope.signatures[0]!.contentHash;
  for (const signature of envelope.signatures) {
    if (!signature.contentHash.equals(expectedHash)) {
      throw new TypeError(
        "All signatures in a MJKSMAP entry must commit to the same content hash",
      );
    }
  }

  const content: StreamingByteSource = typeof input.content === "string"
    ? new TextEncoder().encode(input.content)
    : input.content;
  const knownSize = getKnownByteLength(content);
  if (
    input.size !== undefined &&
    (!Number.isSafeInteger(input.size) ||
      input.size < 0 ||
      (knownSize !== undefined && input.size !== knownSize))
  ) {
    throw new RangeError(
      "size must be a non-negative safe integer matching the source length",
    );
  }

  const expectedSize = input.size ?? knownSize;
  const result = await hashSource(content, {
    ...input.hashOptions,
    algorithm: expectedHash.alg,
    ...(expectedSize !== undefined ? { totalBytes: expectedSize } : {}),
  });
  const actualHash = result.hash;
  if (!actualHash) {
    throw new Error("Streaming hash did not return its requested algorithm");
  }
  if (!actualHash.equals(expectedHash)) {
    throw new TypeError(
      "Provided content does not match the hash committed by the envelope",
    );
  }

  const blobType =
    typeof Blob !== "undefined" && content instanceof Blob
      ? content.type.trim()
      : "";
  const mimeType = input.mimeType ?? (blobType || undefined);
  const entry: MjksMapEntryV2 = {
    path: input.path,
    contentHash: actualHash.toJSON(),
    size: result.bytesProcessed,
    ...(mimeType !== undefined ? { mimeType } : {}),
    envelope: envelope.toJSON(),
  };

  // Reuse the protocol model's normalization and structural validation.
  const validated = MajikSignatureMapV2.empty().withEntry(entry);
  const normalized = validated.getByPath(input.path);
  if (!normalized) throw new Error("Validated MJKSMAP entry could not be retrieved");
  return normalized;
}

/**
 * Build an immutable manifest. The V2 model performs path normalization,
 * duplicate detection, envelope validation, and canonical SHA3-512 hash
 * derivation. Callers cannot supply or override the root hash.
 */
/** Build a validated immutable V2 manifest and derive its canonical root hash. */
export function createMjksMapV2(
  input: CreateMjksMapV2Input,
): MajikSignatureMapV2 {
  if (!input || typeof input !== "object" || !Array.isArray(input.entries)) {
    throw new TypeError("createMjksMapV2() requires an entries array");
  }
  return MajikSignatureMapV2.fromJSON({
    version: 2,
    createdAt: input.createdAt ?? new Date().toISOString(),
    entries: [...input.entries],
  });
}

/** Descriptive alias for consumers who prefer the full class name. */
export const createMajikSignatureMapV2 = createMjksMapV2;

/**
 * majik-hash.ts
 *
 * MajikHash — immutable, algorithm-agile digest value object.
 *
 * Canonical JSON uses namespaced algorithm IDs and lowercase hexadecimal
 * digests. CBOR uses the same algorithm ID and a native byte string.
 */

import { sha256, sha384, sha512 } from "@noble/hashes/sha2.js";
import { sha3_256, sha3_512 } from "@noble/hashes/sha3.js";

/** Stable, namespaced identifiers for registered digest algorithms. */
export const HASH_ALGORITHM_ID = {
  SHA_256: "hash:sha-256",
  SHA_384: "hash:sha-384",
  SHA_512: "hash:sha-512",
  SHA3_256: "hash:sha3-256",
  SHA3_512: "hash:sha3-512",
} as const;

/** Digest algorithm identifier carried by every serialized MajikHash. */
export type HashAlgorithmId =
  (typeof HASH_ALGORITHM_ID)[keyof typeof HASH_ALGORITHM_ID];

/** Canonical JSON representation: lowercase hexadecimal digest. */
export interface MajikHashJSON {
  alg: HashAlgorithmId;
  hash: string;
}

/** Explicit Base64 JSON representation for integrations that require it. */
export interface MajikHashBase64JSON {
  alg: HashAlgorithmId;
  hash: string;
}

/** CBOR representation: algorithm ID plus a native CBOR byte string. */
export interface MajikHashCBOR {
  alg: HashAlgorithmId;
  hash: Uint8Array;
}

/** Alias used by higher-level v2 signature/envelope schemas. */
export type HashEntry = MajikHashJSON;

/** Metadata exposed for a registered digest algorithm. */
export interface HashAlgorithmInfo {
  readonly id: HashAlgorithmId;
  readonly name: string;
  readonly digestLengthBytes: number;
}

interface IncrementalHasher {
  update(data: Uint8Array): unknown;
  digest(): Uint8Array;
}

interface HashAlgorithmDefinition extends HashAlgorithmInfo {
  digest(input: Uint8Array): Uint8Array;
  create(): IncrementalHasher;
}

const REGISTRY: Readonly<Record<HashAlgorithmId, HashAlgorithmDefinition>> = {
  [HASH_ALGORITHM_ID.SHA_256]: {
    id: HASH_ALGORITHM_ID.SHA_256,
    name: "SHA-256",
    digestLengthBytes: 32,
    digest: (input) => sha256(input),
    create: () => sha256.create(),
  },
  [HASH_ALGORITHM_ID.SHA_384]: {
    id: HASH_ALGORITHM_ID.SHA_384,
    name: "SHA-384",
    digestLengthBytes: 48,
    digest: (input) => sha384(input),
    create: () => sha384.create(),
  },
  [HASH_ALGORITHM_ID.SHA_512]: {
    id: HASH_ALGORITHM_ID.SHA_512,
    name: "SHA-512",
    digestLengthBytes: 64,
    digest: (input) => sha512(input),
    create: () => sha512.create(),
  },
  [HASH_ALGORITHM_ID.SHA3_256]: {
    id: HASH_ALGORITHM_ID.SHA3_256,
    name: "SHA3-256",
    digestLengthBytes: 32,
    digest: (input) => sha3_256(input),
    create: () => sha3_256.create(),
  },
  [HASH_ALGORITHM_ID.SHA3_512]: {
    id: HASH_ALGORITHM_ID.SHA3_512,
    name: "SHA3-512",
    digestLengthBytes: 64,
    digest: (input) => sha3_512(input),
    create: () => sha3_512.create(),
  },
};

const HEX = /^[0-9a-f]+$/i;
const BASE64 = /^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/;

function isRecord(value: unknown): value is Record<string, unknown> {
  return (
    value !== null &&
    typeof value === "object" &&
    !Array.isArray(value) &&
    !(value instanceof Uint8Array)
  );
}

function resolveAlgorithm(alg: unknown): HashAlgorithmDefinition {
  if (
    typeof alg !== "string" ||
    !Object.prototype.hasOwnProperty.call(REGISTRY, alg)
  ) {
    throw new TypeError(`Unsupported hash algorithm: ${String(alg)}`);
  }
  return REGISTRY[alg as HashAlgorithmId];
}

function bytesToHex(bytes: Uint8Array): string {
  let result = "";
  for (const byte of bytes) result += byte.toString(16).padStart(2, "0");
  return result;
}

function hexToBytes(hex: string, expectedLength: number): Uint8Array {
  if (
    typeof hex !== "string" ||
    hex.length !== expectedLength * 2 ||
    !HEX.test(hex)
  ) {
    throw new TypeError(
      `Hash must be exactly ${expectedLength * 2} hexadecimal characters`,
    );
  }

  const bytes = new Uint8Array(expectedLength);
  for (let i = 0; i < expectedLength; i++) {
    bytes[i] = Number.parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  return bytes;
}

function bytesToBase64(bytes: Uint8Array): string {
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary);
}

function base64ToBytes(value: string, expectedLength: number): Uint8Array {
  if (typeof value !== "string" || !BASE64.test(value)) {
    throw new TypeError("Legacy hash must be canonical Base64");
  }

  let binary: string;
  try {
    binary = atob(value);
  } catch {
    throw new TypeError("Legacy hash must be canonical Base64");
  }

  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    bytes[i] = binary.charCodeAt(i);
  }

  if (
    bytes.length !== expectedLength ||
    bytesToBase64(bytes) !== value
  ) {
    throw new TypeError(
      `Legacy Base64 hash must encode exactly ${expectedLength} bytes`,
    );
  }
  return bytes;
}

/**
 * An incremental digest writer. It can be finalized exactly once.
 * All updates must be supplied in their original byte order.
 */
export interface MajikHashWriter {
  update(chunk: Uint8Array): void;
  digest(): MajikHash;
}

/**
 * Immutable representation of a cryptographic digest.
 *
 * Internally the digest is always raw bytes. JSON and human-readable output
 * are canonical lowercase hex; CBOR uses a native byte string. Base64 is
 * available only as an explicit compatibility/export representation.
 */
export class MajikHash {
  private readonly _alg: HashAlgorithmId;
  private readonly _bytes: Uint8Array;

  private constructor(alg: HashAlgorithmId, bytes: Uint8Array) {
    const definition = resolveAlgorithm(alg);
    if (!(bytes instanceof Uint8Array)) {
      throw new TypeError("Hash digest must be a Uint8Array");
    }
    if (bytes.byteLength !== definition.digestLengthBytes) {
      throw new TypeError(
        `${definition.name} digest must be ${definition.digestLengthBytes} bytes; received ${bytes.byteLength}`,
      );
    }

    this._alg = alg;
    this._bytes = Uint8Array.from(bytes);
    Object.freeze(this);
  }

  /** Registered algorithms available in this release. */
  static algorithms(): readonly HashAlgorithmInfo[] {
    return Object.freeze(
      Object.values(REGISTRY).map(({ id, name, digestLengthBytes }) =>
        Object.freeze({ id, name, digestLengthBytes }),
      ),
    );
  }

  /** Algorithm ID for this digest. */
  get alg(): HashAlgorithmId {
    return this._alg;
  }

  /** Descriptive algorithm name, such as SHA-256 or SHA3-512. */
  get algorithm(): string {
    return resolveAlgorithm(this._alg).name;
  }

  /** Digest length in bytes. */
  get byteLength(): number {
    return this._bytes.byteLength;
  }

  /** Canonical lowercase hexadecimal digest. */
  get hash(): string {
    return this.toHex();
  }

  /** Return a defensive copy of the raw digest bytes. */
  toBytes(): Uint8Array {
    return Uint8Array.from(this._bytes);
  }

  /** Canonical lowercase hexadecimal encoding, without a 0x prefix. */
  toHex(): string {
    return bytesToHex(this._bytes);
  }

  /** Explicit Base64 encoding for legacy/API interoperability. */
  toBase64(): string {
    return bytesToBase64(this._bytes);
  }

  /** Canonical JSON representation. */
  toJSON(): MajikHashJSON {
    return this.toJSONHex();
  }

  /** Canonical JSON representation using lowercase hexadecimal. */
  toJSONHex(): MajikHashJSON {
    return { alg: this._alg, hash: this.toHex() };
  }

  /** Explicit non-canonical Base64 JSON representation. */
  toJSONBase64(): MajikHashBase64JSON {
    return { alg: this._alg, hash: this.toBase64() };
  }

  /** CBOR-ready representation; hash is a native byte string, never text. */
  toCBOR(): MajikHashCBOR {
    return { alg: this._alg, hash: this.toBytes() };
  }

  /** Compare algorithm and digest bytes without exposing internal storage. */
  equals(other: unknown): boolean {
    if (!(other instanceof MajikHash) || this._alg !== other._alg) {
      return false;
    }
    let difference = 0;
    for (let i = 0; i < this._bytes.length; i++) {
      difference |= this._bytes[i] ^ other._bytes[i];
    }
    return difference === 0;
  }

  /** Compute a digest over bytes or UTF-8 text. Defaults to SHA-256. */
  static digest(
    input: Uint8Array | string,
    alg: HashAlgorithmId = HASH_ALGORITHM_ID.SHA_256,
  ): MajikHash {
    const definition = resolveAlgorithm(alg);
    const bytes =
      typeof input === "string" ? new TextEncoder().encode(input) : input;
    if (!(bytes instanceof Uint8Array)) {
      throw new TypeError("Hash input must be a string or Uint8Array");
    }
    return new MajikHash(alg, definition.digest(bytes));
  }

  /** Create an incremental writer for large files and streaming inputs. */
  static createWriter(
    alg: HashAlgorithmId = HASH_ALGORITHM_ID.SHA_256,
  ): MajikHashWriter {
    const hasher = resolveAlgorithm(alg).create();
    let finalized = false;

    return Object.freeze({
      update(chunk: Uint8Array): void {
        if (finalized) throw new Error("MajikHash writer is already finalized");
        if (!(chunk instanceof Uint8Array)) {
          throw new TypeError("Hash chunks must be Uint8Array values");
        }
        if (chunk.byteLength > 0) hasher.update(chunk);
      },
      digest(): MajikHash {
        if (finalized) throw new Error("MajikHash writer is already finalized");
        finalized = true;
        return new MajikHash(alg, hasher.digest());
      },
    });
  }

  /** Construct from raw digest bytes, validating the registered digest size. */
  static fromBytes(bytes: Uint8Array, alg: HashAlgorithmId): MajikHash {
    return new MajikHash(alg, bytes);
  }

  /** Construct from a hex digest. Output is normalized to lowercase. */
  static fromHex(hex: string, alg: HashAlgorithmId): MajikHash {
    const definition = resolveAlgorithm(alg);
    return new MajikHash(
      alg,
      hexToBytes(hex, definition.digestLengthBytes),
    );
  }

  /** Strictly parse canonical v2 JSON (namespaced ID + lowercase hex). */
  static fromJSON(input: unknown): MajikHash {
    if (!isRecord(input)) {
      throw new TypeError("MajikHash JSON must be an object");
    }
    const definition = resolveAlgorithm(input.alg);
    if (
      typeof input.hash !== "string" ||
      input.hash !== input.hash.toLowerCase()
    ) {
      throw new TypeError("MajikHash JSON hash must be lowercase hexadecimal");
    }
    return new MajikHash(
      definition.id,
      hexToBytes(input.hash, definition.digestLengthBytes),
    );
  }

  /** Parse the CBOR value produced by toCBOR(). */
  static fromCBOR(input: unknown): MajikHash {
    if (!isRecord(input)) {
      throw new TypeError("MajikHash CBOR value must be a map");
    }
    const definition = resolveAlgorithm(input.alg);
    if (!(input.hash instanceof Uint8Array)) {
      throw new TypeError("MajikHash CBOR hash must be a byte string");
    }
    return new MajikHash(definition.id, input.hash);
  }

  /** Parse an explicitly Base64-encoded hash entry. */
  static fromBase64(value: string, alg: HashAlgorithmId): MajikHash {
    const definition = resolveAlgorithm(alg);
    return new MajikHash(
      alg,
      base64ToBytes(value, definition.digestLengthBytes),
    );
  }

  /**
   * Explicit compatibility parser for legacy hash fields.
   *
   * The algorithm and encoding are mandatory. This intentionally does not
   * infer SHA-256/SHA3-512 or Base64/hex from string length/content.
   * Legacy hexadecimal may have a 0x prefix and uppercase digits.
   */
  static fromLegacy(
    value: string | { hash?: unknown; value?: unknown },
    options: { alg: HashAlgorithmId; encoding: "base64" | "hex" },
  ): MajikHash {
    const encoded =
      typeof value === "string"
        ? value
        : isRecord(value)
          ? value.hash ?? value.value
          : undefined;

    if (typeof encoded !== "string" || encoded.length === 0) {
      throw new TypeError("Legacy hash value must be a non-empty string");
    }

    if (options.encoding === "base64") {
      return MajikHash.fromBase64(encoded, options.alg);
    }

    const normalized = encoded.startsWith("0x")
      ? encoded.slice(2)
      : encoded;
    return MajikHash.fromHex(normalized, options.alg);
  }

  /** Compatibility helper for legacy Base64 digest fields. */
  static fromLegacyBase64(
    value: string,
    alg: HashAlgorithmId,
  ): MajikHash {
    return MajikHash.fromLegacy(value, { alg, encoding: "base64" });
  }

  /** Compatibility helper for legacy hexadecimal digest fields. */
  static fromLegacyHex(value: string, alg: HashAlgorithmId): MajikHash {
    return MajikHash.fromLegacy(value, { alg, encoding: "hex" });
  }
}

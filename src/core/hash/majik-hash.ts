/**
 * MajikHash — immutable, algorithm-agile digest value object.
 * Canonical JSON uses namespaced algorithm IDs and lowercase hexadecimal
 * digests. CBOR uses the same algorithm ID and a native byte string.
 */

import {
  HASH_ALGORITHM_ID,
  HASH_HANDLER_REGISTRY,
  resolveHashAlgorithm,
  type HashAlgorithmId,
  type HashAlgorithmInfo,
} from "./registry.js";
import { HashValidator } from "./validator.js";

export { HASH_ALGORITHM_ID, HASH_HANDLER_REGISTRY } from "./registry.js";
export type { HashAlgorithmId, HashAlgorithmInfo } from "./registry.js";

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

function isRecord(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === "object" &&
    !Array.isArray(value) && !(value instanceof Uint8Array);
}

function bytesToHex(bytes: Uint8Array): string {
  let result = "";
  for (const byte of bytes) result += byte.toString(16).padStart(2, "0");
  return result;
}

function bytesToBase64(bytes: Uint8Array): string {
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary);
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
 * Internally the digest is always raw bytes. JSON and human-readable output
 * are canonical lowercase hex; CBOR uses a native byte string. Base64 is
 * available only as an explicit compatibility/export representation.
 */
export class MajikHash {
  private readonly _alg: HashAlgorithmId;
  private readonly _bytes: Uint8Array;

  private constructor(alg: HashAlgorithmId, bytes: Uint8Array) {
    HashValidator.validateBytes(bytes, alg);
    this._alg = alg;
    this._bytes = Uint8Array.from(bytes);
    Object.freeze(this);
  }

  /** Registered algorithms available in this release. */
  static algorithms(): readonly HashAlgorithmInfo[] {
    return Object.freeze(
      HASH_HANDLER_REGISTRY.list().map(({ id, name, digestLengthBytes }) =>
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
    return resolveHashAlgorithm(this._alg).name;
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
    if (!(other instanceof MajikHash) || this._alg !== other._alg) return false;
    let difference = 0;
    for (let index = 0; index < this._bytes.length; index++) {
      difference |= this._bytes[index] ^ other._bytes[index];
    }
    return difference === 0;
  }

  /** Compute a digest over bytes or UTF-8 text. Defaults to SHA-256. */
  static digest(
    input: Uint8Array | string,
    alg: HashAlgorithmId = HASH_ALGORITHM_ID.SHA_256,
  ): MajikHash {
    const bytes = typeof input === "string" ? new TextEncoder().encode(input) : input;
    if (!(bytes instanceof Uint8Array)) {
      throw new TypeError("Hash input must be a string or Uint8Array");
    }
    return new MajikHash(alg, resolveHashAlgorithm(alg).digest(bytes));
  }

  /** Create an incremental writer for large files and streaming inputs. */
  static createWriter(
    alg: HashAlgorithmId = HASH_ALGORITHM_ID.SHA_256,
  ): MajikHashWriter {
    const hasher = resolveHashAlgorithm(alg).create();
    let finalized = false;
    return Object.freeze({
      update(chunk: Uint8Array): void {
        if (finalized) throw new Error("MajikHash writer is already finalized");
        if (!(chunk instanceof Uint8Array)) throw new TypeError("Hash chunks must be Uint8Array values");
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
    return new MajikHash(alg, HashValidator.parseHex(hex, alg).bytes);
  }

  /** Strictly parse canonical v2 JSON (namespaced ID + lowercase hex). */
  static fromJSON(input: unknown): MajikHash {
    const parsed = HashValidator.parseJSON(input);
    return new MajikHash(parsed.alg, parsed.bytes);
  }

  /** Parse the CBOR value produced by toCBOR(). */
  static fromCBOR(input: unknown): MajikHash {
    const parsed = HashValidator.parseCBOR(input);
    return new MajikHash(parsed.alg, parsed.bytes);
  }

  /** Parse an explicitly Base64-encoded hash entry. */
  static fromBase64(value: string, alg: HashAlgorithmId): MajikHash {
    return new MajikHash(alg, HashValidator.parseBase64(value, alg).bytes);
  }

  /**
   * Explicit compatibility parser for legacy hash fields.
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
    if (options.encoding === "base64") return MajikHash.fromBase64(encoded, options.alg);
    const normalized = encoded.startsWith("0x") ? encoded.slice(2) : encoded;
    return MajikHash.fromHex(normalized, options.alg);
  }

  /** Compatibility helper for legacy Base64 digest fields. */
  static fromLegacyBase64(value: string, alg: HashAlgorithmId): MajikHash {
    return MajikHash.fromLegacy(value, { alg, encoding: "base64" });
  }

  /** Compatibility helper for legacy hexadecimal digest fields. */
  static fromLegacyHex(value: string, alg: HashAlgorithmId): MajikHash {
    return MajikHash.fromLegacy(value, { alg, encoding: "hex" });
  }
}

/** Structural validation and content matching for registered digest algorithms. */

import { MajikSignatureValidationError } from "../errors.js";
import { isPlainDataRecord } from "../security/untrusted-input.js";
import {
  resolveHashAlgorithm,
  type HashAlgorithmId,
} from "./registry.js";

/** Canonical JSON digest shape: a registered algorithm ID and lowercase hexadecimal digest. */
export interface HashDigestJSONInput {
  readonly alg: HashAlgorithmId;
  readonly hash: string;
}

/** Parsed digest represented as validated raw bytes and its registered algorithm ID. */
export interface ParsedHashDigest {
  readonly alg: HashAlgorithmId;
  readonly bytes: Uint8Array;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return isPlainDataRecord(value);
}

function assertExactKeys(
  value: Record<string, unknown>,
  allowed: readonly string[],
  field: string,
): void {
  const allowedSet = new Set(allowed);
  const unexpected = Object.keys(value).filter((key) => !allowedSet.has(key));
  if (unexpected.length > 0) {
    throw new MajikSignatureValidationError(
      `${field} contains unsupported field(s): ${unexpected.join(", ")}`,
      field,
    );
  }
}

function bytesFromHex(value: unknown, expectedBytes: number, field: string, canonicalLowercase: boolean): Uint8Array {
  if (typeof value !== "string" ||
      value.length !== expectedBytes * 2 ||
      !/^[0-9a-f]+$/i.test(value) ||
      (canonicalLowercase && value !== value.toLowerCase())) {
    throw new MajikSignatureValidationError(
      `${field} must be ${expectedBytes * 2} hexadecimal characters`,
      field,
    );
  }
  const bytes = new Uint8Array(expectedBytes);
  for (let index = 0; index < expectedBytes; index++) {
    bytes[index] = Number.parseInt(value.slice(index * 2, index * 2 + 2), 16);
  }
  return bytes;
}

function bytesFromBase64(value: unknown, expectedBytes: number, field: string): Uint8Array {
  const expectedChars = Math.ceil(expectedBytes / 3) * 4;
  if (typeof value !== "string" ||
      value.length !== expectedChars ||
      !/^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/.test(value)) {
    throw new MajikSignatureValidationError(
      `${field} must be canonical Base64 encoding of exactly ${expectedBytes} bytes`,
      field,
    );
  }
  let binary: string;
  try {
    binary = atob(value);
  } catch (error) {
    throw new MajikSignatureValidationError(
      `${field} must be canonical Base64 encoding of exactly ${expectedBytes} bytes`,
      field,
      error,
    );
  }
  const bytes = new Uint8Array(binary.length);
  for (let index = 0; index < binary.length; index++) {
    bytes[index] = binary.charCodeAt(index);
  }
  if (bytes.length !== expectedBytes || toBase64(bytes) !== value) {
    throw new MajikSignatureValidationError(
      `${field} must be canonical Base64 encoding of exactly ${expectedBytes} bytes`,
      field,
    );
  }
  return bytes;
}

function toBase64(bytes: Uint8Array): string {
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary);
}

function equalBytes(left: Uint8Array, right: Uint8Array): boolean {
  if (left.byteLength !== right.byteLength) return false;
  let difference = 0;
  for (let index = 0; index < left.byteLength; index++) {
    difference |= left[index] ^ right[index];
  }
  return difference === 0;
}

/**
 * Validates that digest metadata and payload bytes agree with the selected
 * namespaced hash algorithm. This checks structure and length; it does not
 * establish that a digest belongs to particular content unless verify() is used.
 */
export class HashValidator {
  /** Resolve only digest algorithms registered by this package. */
  static getHandler(alg: unknown) {
    try {
      return resolveHashAlgorithm(alg);
    } catch (error) {
      throw new MajikSignatureValidationError(
        `Unsupported hash algorithm: ${String(alg)}`,
        "alg",
        error,
      );
    }
  }

  /** Assert the raw digest bytes have the exact length required by their algorithm. */
  static validateBytes(
    digest: unknown,
    alg: unknown,
    field = "hash",
  ): asserts digest is Uint8Array {
    const handler = this.getHandler(alg);
    if (!(digest instanceof Uint8Array)) {
      throw new MajikSignatureValidationError(`${field} must be a Uint8Array`, field);
    }
    if (digest.byteLength !== handler.digestLengthBytes) {
      throw new MajikSignatureValidationError(
        `${field} for ${handler.id} must be exactly ${handler.digestLengthBytes} bytes; received ${digest.byteLength}`,
        field,
      );
    }
  }

  /** Parse a hexadecimal digest. Uppercase is accepted for legacy hex input. */
  static parseHex(value: unknown, alg: unknown, field = "hash"): ParsedHashDigest {
    const handler = this.getHandler(alg);
    return {
      alg: handler.id,
      bytes: bytesFromHex(value, handler.digestLengthBytes, field, false),
    };
  }

  /** Parse a canonical lowercase-hex v2 digest object. */
  static parseJSON(input: unknown): ParsedHashDigest {
    if (!isRecord(input)) {
      throw new MajikSignatureValidationError("Hash JSON must be an object");
    }
    assertExactKeys(input, ["alg", "hash", "scope"], "Hash JSON");
    if (
      input.scope !== undefined &&
      input.scope !== "content" &&
      input.scope !== "signature"
    ) {
      throw new MajikSignatureValidationError(
        "Hash JSON scope must be content or signature",
        "scope",
      );
    }
    const handler = this.getHandler(input.alg);
    return {
      alg: handler.id,
      bytes: bytesFromHex(input.hash, handler.digestLengthBytes, "hash", true),
    };
  }

  /** Validate a JSON digest without constructing a MajikHash value object. */
  static validateJSON(input: unknown): asserts input is HashDigestJSONInput {
    this.parseJSON(input);
  }

  /** Parse the CBOR map representation using native byte-string digest bytes. */
  static parseCBOR(input: unknown): ParsedHashDigest {
    if (!isRecord(input)) {
      throw new MajikSignatureValidationError("Hash CBOR value must be a map");
    }
    assertExactKeys(input, ["alg", "hash", "scope"], "Hash CBOR");
    if (
      input.scope !== undefined &&
      input.scope !== "content" &&
      input.scope !== "signature"
    ) {
      throw new MajikSignatureValidationError(
        "Hash CBOR scope must be content or signature",
        "scope",
      );
    }
    this.validateBytes(input.hash, input.alg);
    const handler = this.getHandler(input.alg);
    return { alg: handler.id, bytes: Uint8Array.from(input.hash as Uint8Array) };
  }

  /** Parse canonical Base64 digest bytes for legacy V1 fields. */
  static parseBase64(value: unknown, alg: unknown, field = "hash"): ParsedHashDigest {
    const handler = this.getHandler(alg);
    return {
      alg: handler.id,
      bytes: bytesFromBase64(value, handler.digestLengthBytes, field),
    };
  }

  /** Validate a canonical Base64 digest field and return its decoded bytes. */
  static validateBase64(value: unknown, alg: unknown, field = "hash"): Uint8Array {
    return this.parseBase64(value, alg, field).bytes;
  }

  /** Compare an already-computed digest to a canonical hash JSON entry. */
  static matchesBytes(digest: Uint8Array, expected: unknown): boolean {
    const parsed = this.parseJSON(expected);
    this.validateBytes(digest, parsed.alg);
    return equalBytes(digest, parsed.bytes);
  }

  /** Compare an already-computed digest to a canonical legacy Base64 field. */
  static matchesBase64(digest: Uint8Array, alg: unknown, expected: unknown, field = "hash"): boolean {
    const parsed = this.parseBase64(expected, alg, field);
    this.validateBytes(digest, parsed.alg, field);
    return equalBytes(digest, parsed.bytes);
  }

  /** Recompute the content digest using the declared algorithm and compare it. */
  static verify(content: Uint8Array | string, expected: unknown): boolean {
    const parsed = this.parseJSON(expected);
    const input = typeof content === "string" ? new TextEncoder().encode(content) : content;
    if (!(input instanceof Uint8Array)) {
      throw new MajikSignatureValidationError("Hash content must be a string or Uint8Array", "content");
    }
    const actual = this.getHandler(parsed.alg).digest(input);
    return equalBytes(actual, parsed.bytes);
  }
}

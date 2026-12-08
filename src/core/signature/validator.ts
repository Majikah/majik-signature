/** Structural validation and cryptographic verification for signature algorithms. */

import {
  MajikSignatureKeyError,
  MajikSignatureValidationError,
} from "../errors.js";
import {
  SIGNATURE_HANDLER_REGISTRY,
  type SignatureHandler,
} from "./algorithms.js";

type SignatureBytesInput = Uint8Array | string;

function decodeCanonicalBase64(value: string, field: string): Uint8Array {
  if (value.length === 0 ||
      !/^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/.test(value)) {
    throw new MajikSignatureValidationError(`${field} must be canonical Base64`, field);
  }
  let binary: string;
  try {
    binary = atob(value);
  } catch (error) {
    throw new MajikSignatureValidationError(`${field} must be canonical Base64`, field, error);
  }
  const bytes = new Uint8Array(binary.length);
  for (let index = 0; index < binary.length; index++) bytes[index] = binary.charCodeAt(index);
  let encoded = "";
  for (const byte of bytes) encoded += String.fromCharCode(byte);
  if (btoa(encoded) !== value) {
    throw new MajikSignatureValidationError(`${field} must be canonical Base64`, field);
  }
  return bytes;
}

function isValidLength(length: number, constraint: number | { readonly min: number; readonly max: number }): boolean {
  return typeof constraint === "number"
    ? length === constraint
    : length >= constraint.min && length <= constraint.max;
}

function describeLength(constraint: number | { readonly min: number; readonly max: number }): string {
  return typeof constraint === "number"
    ? `${constraint} bytes`
    : `${constraint.min}–${constraint.max} bytes`;
}

function toBytes(value: unknown, field: string, keyMaterial: boolean): Uint8Array {
  if (value instanceof Uint8Array) return value;
  if (typeof value === "string") return decodeCanonicalBase64(value, field);
  if (keyMaterial) {
    throw new MajikSignatureKeyError(`${field} must be a Uint8Array or canonical Base64 string`);
  }
  throw new MajikSignatureValidationError(`${field} must be a Uint8Array or canonical Base64 string`, field);
}

/**
 * Validates the key and signature payloads against the selected KeyId and
 * handler metadata. verify() additionally performs the actual public-key
 * cryptographic verification over the supplied message.
 */
export class SignatureValidator {
  /** Resolve a supported signature-purpose algorithm. KEM and unknown IDs fail closed. */
  static getHandler(keyId: unknown): SignatureHandler {
    if (typeof keyId !== "string") {
      throw new MajikSignatureValidationError("Signature algorithm ID must be a string", "alg");
    }
    const handler = SIGNATURE_HANDLER_REGISTRY.get(keyId);
    if (!handler) {
      throw new MajikSignatureValidationError(
        `Unsupported signature algorithm: ${keyId}`,
        "alg",
      );
    }
    return handler;
  }

  /** Decode and validate public-key bytes for the selected signature algorithm. */
  static validatePublicKey(keyId: unknown, value: SignatureBytesInput | unknown, field = "publicKey"): Uint8Array {
    const handler = this.getHandler(keyId);
    const bytes = toBytes(value, field, true);
    if (!isValidLength(bytes.byteLength, handler.sizes.publicKey)) {
      throw new MajikSignatureKeyError(
        `${field} for ${handler.keyId} must be ${typeof value === "string" ? "canonical Base64 encoding of " : ""}${describeLength(handler.sizes.publicKey)}; received ${bytes.byteLength} bytes`,
      );
    }
    return bytes;
  }

  /** Decode and validate private-key bytes for the selected signature algorithm. */
  static validatePrivateKey(keyId: unknown, value: SignatureBytesInput | unknown, field = "privateKey"): Uint8Array {
    const handler = this.getHandler(keyId);
    const bytes = toBytes(value, field, true);
    if (!isValidLength(bytes.byteLength, handler.sizes.privateKey)) {
      throw new MajikSignatureKeyError(
        `${field} for ${handler.keyId} must be ${typeof value === "string" ? "canonical Base64 encoding of " : ""}${describeLength(handler.sizes.privateKey)}; received ${bytes.byteLength} bytes`,
      );
    }
    return bytes;
  }

  /** Decode and validate signature bytes for the selected signature algorithm. */
  static validateSignature(keyId: unknown, value: SignatureBytesInput | unknown, field = "signature"): Uint8Array {
    const handler = this.getHandler(keyId);
    const bytes = toBytes(value, field, false);
    if (!isValidLength(bytes.byteLength, handler.sizes.signature)) {
      throw new MajikSignatureValidationError(
        `${field} for ${handler.keyId} must be ${typeof value === "string" ? "canonical Base64 encoding of " : ""}${describeLength(handler.sizes.signature)}; received ${bytes.byteLength} bytes`,
        field,
      );
    }
    return bytes;
  }

  /** Validate a key/signature pair as it appears in the V2 record wire format. */
  static validateEntry(input: {
    readonly alg: unknown;
    readonly publicKey: unknown;
    readonly signature: unknown;
  }, field = "signatureEntry"): void {
    const key = this.validatePublicKey(input.alg, input.publicKey, `${field}.publicKey`);
    const signature = this.validateSignature(input.alg, input.signature, `${field}.signature`);
    if (key.byteLength === 0 || signature.byteLength === 0) {
      throw new MajikSignatureValidationError(`${field} key and signature must not be empty`, field);
    }
  }

  /** Validate sizes and invoke the registered algorithm's real verify primitive. */
  static async verify(input: {
    readonly keyId: unknown;
    readonly message: Uint8Array;
    readonly signature: SignatureBytesInput;
    readonly publicKey: SignatureBytesInput;
  }): Promise<boolean> {
    if (!(input?.message instanceof Uint8Array)) {
      throw new MajikSignatureValidationError("message must be a Uint8Array", "message");
    }
    const handler = this.getHandler(input.keyId);
    const signature = this.validateSignature(handler.keyId, input.signature);
    const publicKey = this.validatePublicKey(handler.keyId, input.publicKey);
    return handler.verify({ message: input.message, signature, publicKey });
  }
}

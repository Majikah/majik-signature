import type { KeyId as MajikKeyId, MajikKey } from "@majikah/majik-key";
import { MajikKeySignatureAdapter } from "../../adapters/majik-key/index.js";
import { SignatureValidator } from "./validator.js";
import { isPlainDataRecord } from "../security/untrusted-input.js";
import type { RsaSignatureOptions } from "./handler.js";

/** Options for signing raw bytes with exactly one registered KeyId. */
export interface SignBytesOptions {
  readonly keyId: MajikKeyId;
  readonly context?: Uint8Array;
  /** Optional RSA padding/hash tuple; format metadata and verification must match. */
  readonly rsa?: RsaSignatureOptions;
}

/** Options for verifying raw bytes with one explicitly trusted public key. */
export interface VerifyBytesOptions {
  readonly keyId: MajikKeyId;
  readonly context?: Uint8Array;
  /** Must match the signing parameters; omitted means RSA-PSS with SHA-256. */
  readonly rsa?: RsaSignatureOptions;
}

function toMessageBytes(message: Uint8Array | string): Uint8Array {
  if (typeof message === "string") return new TextEncoder().encode(message);
  if (!(message instanceof Uint8Array)) {
    throw new TypeError("message must be a Uint8Array or UTF-8 string");
  }
  return Uint8Array.from(message);
}

/**
 * Sign raw message bytes using one key held by a Majik Key account.
 * Returns primitive signature bytes only, not an MJKSIG record or format object.
 */
export async function signBytes(
  message: Uint8Array | string,
  key: MajikKey,
  options: SignBytesOptions,
): Promise<Uint8Array> {
  if (!isPlainDataRecord(options) || typeof options.keyId !== "string") {
    throw new TypeError("Signing options must be a plain data object with a KeyId");
  }
  if (Object.keys(options).some((key) => !["keyId", "context", "rsa"].includes(key))) {
    throw new TypeError("Signing options contain an unsupported property");
  }
  const bytes = toMessageBytes(message);
  try {
    return await new MajikKeySignatureAdapter(key).sign(
      options.keyId,
      bytes,
      options.context,
      options.rsa,
    );
  } finally {
    bytes.fill(0);
  }
}

/**
 * Verify raw message bytes against a caller-supplied public key. The function
 * does not establish trust in that key; trust selection belongs to the caller.
 */
export async function verifyBytes(
  message: Uint8Array | string,
  signature: Uint8Array | string,
  publicKey: Uint8Array | string,
  options: VerifyBytesOptions,
): Promise<boolean> {
  if (!isPlainDataRecord(options) || typeof options.keyId !== "string") {
    throw new TypeError("Verification options must be a plain data object with a KeyId");
  }
  if (Object.keys(options).some((key) => !["keyId", "context", "rsa"].includes(key))) {
    throw new TypeError("Verification options contain an unsupported property");
  }
  const bytes = toMessageBytes(message);
  try {
    return await SignatureValidator.verify({
      keyId: options.keyId,
      message: bytes,
      signature,
      publicKey,
      ...(options.context === undefined ? {} : { context: options.context }),
      ...(options.rsa === undefined ? {} : { rsa: options.rsa }),
    });
  } finally {
    bytes.fill(0);
  }
}

/** Return a detached public-key copy for one signature-purpose KeyId. */
export function publicKeyFromMajikKey(key: MajikKey, keyId: MajikKeyId): Uint8Array {
  SignatureValidator.getHandler(keyId);
  if (!key || typeof key !== "object" || !key.hasKey(keyId)) {
    throw new TypeError("Majik Key account does not contain the requested signing key: " + keyId);
  }
  return Uint8Array.from(key.getPublicKey(keyId));
}

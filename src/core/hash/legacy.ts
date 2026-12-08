/**
 * hash.ts
 *
 * Compatibility helpers for existing Majik Signature callers.
 * New code should use MajikHash and its namespaced algorithm registry.
 */

import {
  HASH_ALGORITHM_ID,
  MajikHash,
  type HashAlgorithmId,
} from "./majik-hash.js";

/**
 * Legacy SHA-256 helper retained for source compatibility.
 * Returns raw 32-byte digest bytes.
 */
export function sha256Bytes(input: Uint8Array): Uint8Array {
  return MajikHash.digest(input, HASH_ALGORITHM_ID.SHA_256).toBytes();
}

/**
 * Legacy content helper retained for source compatibility.
 * Strings are UTF-8 encoded and all calls use SHA-256.
 */
export function hashContent(content: Uint8Array | string): Uint8Array {
  return MajikHash.digest(content, HASH_ALGORITHM_ID.SHA_256).toBytes();
}

/** Algorithm-agile content hash helper returning a MajikHash value object. */
export function hashContentWithAlgorithm(
  content: Uint8Array | string,
  alg: HashAlgorithmId = HASH_ALGORITHM_ID.SHA_256,
): MajikHash {
  return MajikHash.digest(content, alg);
}

/** Encode raw bytes to Base64 (legacy JSON compatibility). */
export function bytesToBase64(bytes: Uint8Array): string {
  let binary = "";
  for (let i = 0; i < bytes.length; i++) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary);
}

/** Decode Base64 to raw bytes (legacy JSON compatibility). */
export function base64ToBytes(b64: string): Uint8Array {
  const binary = atob(b64);
  const out = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    out[i] = binary.charCodeAt(i);
  }
  return out;
}

/** Registry of the digest algorithms implemented by Majik Signature. */

import { sha256, sha384, sha512 } from "@noble/hashes/sha2.js";
import { sha3_256, sha3_512 } from "@noble/hashes/sha3.js";
import { HashHandlerRegistry, MajikHashHandler, type HashHandler } from "./handler.js";

/** Stable, namespaced digest algorithm identifiers. */
/** Canonical namespaced hash algorithm identifiers supported by this package. */
export const HASH_ALGORITHM_ID = Object.freeze({
  SHA_256: "hash:sha-256",
  SHA_384: "hash:sha-384",
  SHA_512: "hash:sha-512",
  SHA3_256: "hash:sha3-256",
  SHA3_512: "hash:sha3-512",
} as const);

/** Union of hash algorithm IDs registered by the current SDK build. */
export type HashAlgorithmId =
  (typeof HASH_ALGORITHM_ID)[keyof typeof HASH_ALGORITHM_ID];

/** Public descriptive metadata for one supported hash algorithm. */
export interface HashAlgorithmInfo {
  readonly id: HashAlgorithmId;
  readonly name: string;
  readonly digestLengthBytes: number;
}

/** Immutable hash-handler registry used by the MajikHash and validator APIs. */
export const HASH_HANDLER_REGISTRY = new HashHandlerRegistry<HashAlgorithmId>([
  new MajikHashHandler({ id: HASH_ALGORITHM_ID.SHA_256, name: "SHA-256", digestLengthBytes: 32, digest: (input) => sha256(input), create: () => sha256.create() }),
  new MajikHashHandler({ id: HASH_ALGORITHM_ID.SHA_384, name: "SHA-384", digestLengthBytes: 48, digest: (input) => sha384(input), create: () => sha384.create() }),
  new MajikHashHandler({ id: HASH_ALGORITHM_ID.SHA_512, name: "SHA-512", digestLengthBytes: 64, digest: (input) => sha512(input), create: () => sha512.create() }),
  new MajikHashHandler({ id: HASH_ALGORITHM_ID.SHA3_256, name: "SHA3-256", digestLengthBytes: 32, digest: (input) => sha3_256(input), create: () => sha3_256.create() }),
  new MajikHashHandler({ id: HASH_ALGORITHM_ID.SHA3_512, name: "SHA3-512", digestLengthBytes: 64, digest: (input) => sha3_512(input), create: () => sha3_512.create() }),
]);

/** Resolve a registered digest algorithm or reject an unsupported namespace/ID. */
/** Resolve and validate an algorithm identifier against the package registry. */
export function resolveHashAlgorithm(alg: unknown): HashHandler<HashAlgorithmId> {
  if (typeof alg !== "string") {
    throw new TypeError("Hash algorithm ID must be a string");
  }
  const handler = HASH_HANDLER_REGISTRY.get(alg as HashAlgorithmId);
  if (!handler) {
    throw new TypeError(`Unsupported hash algorithm: ${alg}`);
  }
  return handler;
}

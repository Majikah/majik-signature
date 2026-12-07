/**
 * signature-algorithms.ts
 *
 * Majik Signature's operation registry. Majik Key owns the permanent KeyId
 * namespace and key lifecycle; this registry adds the signature primitive
 * adapters used by the signing protocol.
 */

import * as ed25519 from "@stablelib/ed25519";
import {
  ml_dsa44,
  ml_dsa65,
  ml_dsa87,
} from "@noble/post-quantum/ml-dsa.js";
import {
  slh_dsa_sha2_128s,
  slh_dsa_sha2_128f,
  slh_dsa_sha2_192s,
  slh_dsa_sha2_192f,
  slh_dsa_sha2_256s,
  slh_dsa_sha2_256f,
  slh_dsa_shake_128s,
  slh_dsa_shake_128f,
  slh_dsa_shake_192s,
  slh_dsa_shake_192f,
  slh_dsa_shake_256s,
  slh_dsa_shake_256f,
} from "@noble/post-quantum/slh-dsa.js";
import { falcon512, falcon1024 } from "@noble/post-quantum/falcon.js";
import {
  KEY_ALGORITHMS,
  KeyId,
  type KeyId as MajikKeyId,
} from "@majikah/majik-key";
import type { KeyStatus } from "@majikah/majik-key";

/** Public metadata and operation contract for a supported signature algorithm. */
export interface SignatureAlgorithm {
  readonly id: MajikKeyId;
  readonly name: string;
  readonly standard: string;
  readonly status: KeyStatus;
  readonly publicKeyLength: number;
  readonly secretKeyLength: number;
  readonly signatureLength: number;
  /** Sign the exact canonical payload bytes with this algorithm's secret key. */
  sign(message: Uint8Array, secretKey: Uint8Array): Uint8Array;
  /** Verify a signature over the exact canonical payload bytes. */
  verify(
    signature: Uint8Array,
    message: Uint8Array,
    publicKey: Uint8Array,
  ): boolean;
}

interface NobleSignaturePrimitive {
  readonly lengths: {
    readonly publicKey: number;
    readonly secretKey: number;
    readonly signature: number;
  };
  sign(message: Uint8Array, secretKey: Uint8Array): Uint8Array;
  verify(
    signature: Uint8Array,
    message: Uint8Array,
    publicKey: Uint8Array,
  ): boolean;
}

function nobleAdapter(
  id: MajikKeyId,
  name: string,
  primitive: NobleSignaturePrimitive,
): SignatureAlgorithm {
  const keyDefinition = KEY_ALGORITHMS[id];
  if (!keyDefinition || keyDefinition.purpose !== "signature") {
    throw new TypeError(`Majik Key registry does not classify ${id} as a signature algorithm`);
  }

  return Object.freeze({
    id,
    name,
    standard: keyDefinition.standard,
    status: keyDefinition.status,
    publicKeyLength: primitive.lengths.publicKey,
    secretKeyLength: primitive.lengths.secretKey,
    signatureLength: primitive.lengths.signature,
    sign: (message: Uint8Array, secretKey: Uint8Array) => {
      assertLength(secretKey, primitive.lengths.secretKey, `${id} secret key`);
      return Uint8Array.from(primitive.sign(message, secretKey));
    },
    verify: (
      signature: Uint8Array,
      message: Uint8Array,
      publicKey: Uint8Array,
    ) => {
      assertLength(publicKey, primitive.lengths.publicKey, `${id} public key`);
      assertLength(signature, primitive.lengths.signature, `${id} signature`);
      return primitive.verify(signature, message, publicKey);
    },
  });
}

function assertLength(
  bytes: Uint8Array,
  expected: number,
  field: string,
): void {
  if (!(bytes instanceof Uint8Array) || bytes.byteLength !== expected) {
    throw new TypeError(
      `${field} must be ${expected} bytes${bytes instanceof Uint8Array ? `; received ${bytes.byteLength}` : ""}`,
    );
  }
}

function ed25519Adapter(): SignatureAlgorithm {
  const id = KeyId.ED25519;
  const keyDefinition = KEY_ALGORITHMS[id];

  return Object.freeze({
    id,
    name: "Ed25519",
    standard: keyDefinition.standard,
    status: keyDefinition.status,
    publicKeyLength: 32,
    secretKeyLength: 64,
    signatureLength: 64,
    sign(message: Uint8Array, secretKey: Uint8Array): Uint8Array {
      assertLength(secretKey, 64, "classic:ed25519 secret key");
      return ed25519.sign(secretKey, message);
    },
    verify(
      signature: Uint8Array,
      message: Uint8Array,
      publicKey: Uint8Array,
    ): boolean {
      assertLength(publicKey, 32, "classic:ed25519 public key");
      assertLength(signature, 64, "classic:ed25519 signature");
      return ed25519.verify(publicKey, message, signature);
    },
  });
}

const ALGORITHMS: readonly SignatureAlgorithm[] = Object.freeze([
  ed25519Adapter(),
  nobleAdapter(KeyId.ML_DSA_44, "ML-DSA-44", ml_dsa44),
  nobleAdapter(KeyId.ML_DSA_65, "ML-DSA-65", ml_dsa65),
  nobleAdapter(KeyId.ML_DSA_87, "ML-DSA-87", ml_dsa87),
  nobleAdapter(KeyId.SLH_DSA_SHA2_128S, "SLH-DSA-SHA2-128s", slh_dsa_sha2_128s),
  nobleAdapter(KeyId.SLH_DSA_SHA2_128F, "SLH-DSA-SHA2-128f", slh_dsa_sha2_128f),
  nobleAdapter(KeyId.SLH_DSA_SHA2_192S, "SLH-DSA-SHA2-192s", slh_dsa_sha2_192s),
  nobleAdapter(KeyId.SLH_DSA_SHA2_192F, "SLH-DSA-SHA2-192f", slh_dsa_sha2_192f),
  nobleAdapter(KeyId.SLH_DSA_SHA2_256S, "SLH-DSA-SHA2-256s", slh_dsa_sha2_256s),
  nobleAdapter(KeyId.SLH_DSA_SHA2_256F, "SLH-DSA-SHA2-256f", slh_dsa_sha2_256f),
  nobleAdapter(KeyId.SLH_DSA_SHAKE_128S, "SLH-DSA-SHAKE-128s", slh_dsa_shake_128s),
  nobleAdapter(KeyId.SLH_DSA_SHAKE_128F, "SLH-DSA-SHAKE-128f", slh_dsa_shake_128f),
  nobleAdapter(KeyId.SLH_DSA_SHAKE_192S, "SLH-DSA-SHAKE-192s", slh_dsa_shake_192s),
  nobleAdapter(KeyId.SLH_DSA_SHAKE_192F, "SLH-DSA-SHAKE-192f", slh_dsa_shake_192f),
  nobleAdapter(KeyId.SLH_DSA_SHAKE_256S, "SLH-DSA-SHAKE-256s", slh_dsa_shake_256s),
  nobleAdapter(KeyId.SLH_DSA_SHAKE_256F, "SLH-DSA-SHAKE-256f", slh_dsa_shake_256f),
  nobleAdapter(KeyId.FALCON_512, "Falcon-512 (Round 3)", falcon512),
  nobleAdapter(KeyId.FALCON_1024, "Falcon-1024 (Round 3)", falcon1024),
]);

const BY_ID: ReadonlyMap<MajikKeyId, SignatureAlgorithm> = new Map(
  ALGORITHMS.map((algorithm) => [algorithm.id, algorithm]),
);

/** Default signing profile: classical Ed25519 plus post-quantum ML-DSA-87. */
export const DEFAULT_SIGNATURE_ALGORITHMS: readonly MajikKeyId[] = Object.freeze([
  KeyId.ED25519,
  KeyId.ML_DSA_87,
]);

/** All signature primitives implemented by this package, including experimental entries. */
export function knownSignatureAlgorithms(): readonly SignatureAlgorithm[] {
  return ALGORITHMS;
}

/** Resolve one algorithm, rejecting unknown, reserved, unsupported, or non-signature identifiers. */
export function getSignatureAlgorithm(
  id: string,
): SignatureAlgorithm | undefined {
  const definition = KEY_ALGORITHMS[id as MajikKeyId];
  if (
    !definition ||
    definition.purpose !== "signature" ||
    !definition.implemented ||
    (definition.status !== "stable" && definition.status !== "experimental")
  ) {
    return undefined;
  }
  return BY_ID.get(id as MajikKeyId);
}

/**
 * Resolve and canonicalize a requested algorithm set.
 *
 * The set is non-empty, duplicate-free, restricted to signature-purpose IDs,
 * and deterministically ordered by code point. This does not silently append
 * a fallback algorithm: callers get exactly the policy they requested.
 */
export function resolveSignatureAlgorithms(
  requested: readonly string[] = DEFAULT_SIGNATURE_ALGORITHMS,
): readonly SignatureAlgorithm[] {
  if (!Array.isArray(requested) || requested.length === 0) {
    throw new TypeError("At least one signature algorithm must be selected");
  }

  const seen = new Set<string>();
  const resolved: SignatureAlgorithm[] = [];

  for (const id of requested) {
    if (typeof id !== "string" || seen.has(id)) {
      throw new TypeError(`Signature algorithms must be unique strings; invalid or duplicate id: ${String(id)}`);
    }
    seen.add(id);

    const definition = KEY_ALGORITHMS[id as MajikKeyId];
    if (!definition) {
      throw new TypeError(`Unknown Majik Key algorithm: ${id}`);
    }
    if (definition.purpose !== "signature") {
      throw new TypeError(`${id} is a ${definition.purpose} key, not a signature algorithm`);
    }
    if (definition.status === "reserved" || definition.status === "unsupported") {
      throw new TypeError(`${id} is ${definition.status} and cannot be used for signing`);
    }
    if (!definition.implemented) {
      throw new TypeError(`${id} is registered by Majik Key but not implemented`);
    }

    const adapter = BY_ID.get(id as MajikKeyId);
    if (!adapter) {
      throw new TypeError(`${id} is not implemented by Majik Signature`);
    }
    resolved.push(adapter);
  }

  resolved.sort((a, b) => (a.id < b.id ? -1 : a.id > b.id ? 1 : 0));
  return Object.freeze(resolved);
}

/** Canonical, sorted algorithm IDs represented by a resolved signature set. */
export function signatureAlgorithmIds(
  algorithms: readonly SignatureAlgorithm[],
): readonly MajikKeyId[] {
  return Object.freeze(algorithms.map((algorithm) => algorithm.id));
}

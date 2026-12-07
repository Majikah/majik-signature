/**
 * signature-algorithms.ts
 *
 * Majik Signature's algorithm adapter registry. Majik Key owns the permanent
 * KeyId namespace and key lifecycle; this registry adds vetted sign/verify
 * primitive adapters for the IDs whose purpose is "signature".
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
import {
  MajikSignatureHandler,
  type SignatureHandler,
} from "./signature-handler.js";

export {
  MajikSignatureHandler,
  type SignatureHandler,
  type SignatureHandlerSizes,
  type SignatureByteLength,
  type SignatureSignInput,
  type SignatureVerifyInput,
} from "./signature-handler.js";

/** Backward-compatible name for the registry handler contract. */
export type SignatureAlgorithm = SignatureHandler;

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
  keyId: MajikKeyId,
  name: string,
  primitive: NobleSignaturePrimitive,
): SignatureHandler {
  return new MajikSignatureHandler({
    keyId,
    name,
    sizes: {
      publicKey: primitive.lengths.publicKey,
      privateKey: primitive.lengths.secretKey,
      signature: primitive.lengths.signature,
    },
    sign: ({ message, privateKey }) =>
      primitive.sign(message, privateKey),
    verify: ({ message, signature, publicKey }) =>
      primitive.verify(signature, message, publicKey),
  });
}

function ed25519Adapter(): SignatureHandler {
  return new MajikSignatureHandler({
    keyId: KeyId.ED25519,
    name: "Ed25519",
    sizes: {
      publicKey: 32,
      privateKey: 64,
      signature: 64,
    },
    sign: ({ message, privateKey }) =>
      ed25519.sign(privateKey, message),
    verify: ({ message, signature, publicKey }) =>
      ed25519.verify(publicKey, message, signature),
  });
}

const ALGORITHMS: readonly SignatureHandler[] = Object.freeze([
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

const BY_ID: ReadonlyMap<MajikKeyId, SignatureHandler> = new Map(
  ALGORITHMS.map((handler) => [handler.keyId, handler]),
);

/** Default signing profile: classical Ed25519 plus post-quantum ML-DSA-87. */
export const DEFAULT_SIGNATURE_ALGORITHMS: readonly MajikKeyId[] = Object.freeze([
  KeyId.ED25519,
  KeyId.ML_DSA_87,
]);

/** All signature primitives implemented by this package, including experimental entries. */
export function knownSignatureAlgorithms(): readonly SignatureHandler[] {
  return ALGORITHMS;
}

/** Resolve one algorithm, rejecting unknown, reserved, unsupported, or non-signature identifiers. */
export function getSignatureAlgorithm(
  id: string,
): SignatureHandler | undefined {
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
 * and deterministically ordered by code point. No fallback algorithm is ever
 * silently added to a caller's explicit policy.
 */
export function resolveSignatureAlgorithms(
  requested: readonly string[] = DEFAULT_SIGNATURE_ALGORITHMS,
): readonly SignatureHandler[] {
  if (!Array.isArray(requested) || requested.length === 0) {
    throw new TypeError("At least one signature algorithm must be selected");
  }

  const seen = new Set<string>();
  const resolved: SignatureHandler[] = [];

  for (const id of requested) {
    if (typeof id !== "string" || seen.has(id)) {
      throw new TypeError(
        `Signature algorithms must be unique strings; invalid or duplicate id: ${String(id)}`,
      );
    }
    seen.add(id);

    const definition = KEY_ALGORITHMS[id as MajikKeyId];
    if (!definition) {
      throw new TypeError(`Unknown Majik Key algorithm: ${id}`);
    }
    if (definition.purpose !== "signature") {
      throw new TypeError(
        `${id} is a ${definition.purpose} key, not a signature algorithm`,
      );
    }
    if (definition.status === "reserved" || definition.status === "unsupported") {
      throw new TypeError(
        `${id} is ${definition.status} and cannot be used for signing`,
      );
    }
    if (!definition.implemented) {
      throw new TypeError(
        `${id} is registered by Majik Key but not implemented`,
      );
    }

    const handler = BY_ID.get(id as MajikKeyId);
    if (!handler) {
      throw new TypeError(
        `${id} is not implemented by Majik Signature`,
      );
    }
    resolved.push(handler);
  }

  resolved.sort((a, b) =>
    a.keyId < b.keyId ? -1 : a.keyId > b.keyId ? 1 : 0,
  );
  return Object.freeze(resolved);
}

/** Canonical, sorted algorithm IDs represented by a resolved handler set. */
export function signatureAlgorithmIds(
  handlers: readonly SignatureHandler[],
): readonly MajikKeyId[] {
  return Object.freeze(handlers.map((handler) => handler.keyId));
}

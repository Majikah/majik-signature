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
import { falcon512padded, falcon1024padded } from "@noble/post-quantum/falcon.js";
import { sha512 } from "@noble/hashes/sha2.js";
import { MAX_ALGORITHM_ID_CHARS, MAX_SIGNATURE_ALGORITHMS_PER_RECORD } from "../constants.js";
import { isDenseDataArray } from "../security/untrusted-input.js";
import {
  KEY_ALGORITHMS,
  KeyId,
  type KeyId as MajikKeyId,
} from "@majikah/majik-key";
import {
  MajikSignatureHandler,
  type SignatureHandler,
  type SignatureHandlerSizes,
} from "./handler.js";
import { SIGNATURE_PROFILE_HYBRID_STANDARD_ALGORITHMS } from "./profiles.js";

export {
  MajikSignatureHandler,
  type SignatureHandler,
  type SignatureHandlerSizes,
  type SignatureByteLength,
  type SignatureSignInput,
  type SignatureVerifyInput,
  type MaybePromise,
} from "./handler.js";

/** Backward-compatible name for the registered signature-handler contract. */
export type SignatureAlgorithm = SignatureHandler;

/** RFC 10073 composite key identifier added by the coordinated Majik Key release. */
const COMPOSITE_ML_DSA_65_ED25519_KEY_ID =
  "pq:composite-ml-dsa-65-ed25519" as MajikKeyId;
const COMPOSITE_PREFIX = new TextEncoder().encode("CompositeAlgorithmSignatures2025");
const COMPOSITE_LABEL = new TextEncoder().encode("COMPSIG-MLDSA65-Ed25519-SHA512");

/**
 * Build RFC 10073 M' for the empty application context:
 * Prefix || Label || len(ctx) || ctx || SHA-512(message).
 */
function compositeMessageRepresentative(message: Uint8Array): Uint8Array {
  const prehash = sha512(message);
  const representative = new Uint8Array(
    COMPOSITE_PREFIX.length + COMPOSITE_LABEL.length + 1 + prehash.length,
  );
  let offset = 0;
  representative.set(COMPOSITE_PREFIX, offset);
  offset += COMPOSITE_PREFIX.length;
  representative.set(COMPOSITE_LABEL, offset);
  offset += COMPOSITE_LABEL.length;
  representative[offset] = 0;
  offset += 1;
  representative.set(prehash, offset);
  prehash.fill(0);
  return representative;
}

function compositeMlDsa65Ed25519Adapter(): SignatureHandler | undefined {
  const definition = KEY_ALGORITHMS[COMPOSITE_ML_DSA_65_ED25519_KEY_ID];
  // Majik Signature remains importable with Majik Key 1.4.x while the
  // coordinated 1.5.0 composite-key prerequisite is awaiting release.
  if (!definition || !definition.implemented ||
      definition.purpose !== "signature" ||
      (definition.status !== "stable" && definition.status !== "experimental")) {
    return undefined;
  }
  return new MajikSignatureHandler({
    keyId: COMPOSITE_ML_DSA_65_ED25519_KEY_ID,
    name: "Composite ML-DSA-65 + Ed25519 (RFC 10073)",
    sizes: { publicKey: 1984, privateKey: 64, signature: 3373 },
    sign: ({ message, privateKey }) => {
      const representative = compositeMessageRepresentative(message);
      let mlDsaSecret: Uint8Array | undefined;
      let ed25519Secret: Uint8Array | undefined;
      try {
        const mlDsa = ml_dsa65.keygen(privateKey.subarray(0, 32));
        mlDsaSecret = mlDsa.secretKey;
        const classical = ed25519.generateKeyPairFromSeed(privateKey.subarray(32, 64));
        ed25519Secret = classical.secretKey;
        const mlDsaSignature = ml_dsa65.sign(
          representative,
          mlDsaSecret,
          { context: COMPOSITE_LABEL },
        );
        const ed25519Signature = ed25519.sign(ed25519Secret, representative);
        const signature = new Uint8Array(3309 + 64);
        signature.set(mlDsaSignature, 0);
        signature.set(ed25519Signature, 3309);
        return signature;
      } finally {
        representative.fill(0);
        mlDsaSecret?.fill(0);
        ed25519Secret?.fill(0);
      }
    },
    verify: ({ message, signature, publicKey }) => {
      const representative = compositeMessageRepresentative(message);
      try {
        // RFC 10073 serialization order: ML-DSA component first, Ed25519 second.
        const mlDsaValid = ml_dsa65.verify(
          signature.subarray(0, 3309),
          representative,
          publicKey.subarray(0, 1952),
          { context: COMPOSITE_LABEL },
        );
        const ed25519Valid = ed25519.verify(
          publicKey.subarray(1952, 1984),
          representative,
          signature.subarray(3309, 3373),
        );
        // Evaluate both components; a composite is valid iff both are valid.
        return mlDsaValid && ed25519Valid;
      } finally {
        representative.fill(0);
      }
    },
  });
}

interface NobleSignaturePrimitive {
  sign(message: Uint8Array, secretKey: Uint8Array): Uint8Array;
  verify(
    signature: Uint8Array,
    message: Uint8Array,
    publicKey: Uint8Array,
  ): boolean;
}

/**
 * Sizes are pinned to each named algorithm, rather than inferred from Noble's
 * generic primitive type. This is protocol validation metadata, not a
 * derivation recipe; it must agree with the selected KeyId's standard.
 */
const SIGNATURE_SIZES: Readonly<Record<string, SignatureHandlerSizes>> = Object.freeze({
  [COMPOSITE_ML_DSA_65_ED25519_KEY_ID]: { publicKey: 1984, privateKey: 64, signature: 3373 },
  [KeyId.ML_DSA_44]: { publicKey: 1312, privateKey: 2560, signature: 2420 },
  [KeyId.ML_DSA_65]: { publicKey: 1952, privateKey: 4032, signature: 3309 },
  [KeyId.ML_DSA_87]: { publicKey: 2592, privateKey: 4896, signature: 4627 },

  [KeyId.SLH_DSA_SHA2_128S]: { publicKey: 32, privateKey: 64, signature: 7856 },
  [KeyId.SLH_DSA_SHA2_128F]: { publicKey: 32, privateKey: 64, signature: 17088 },
  [KeyId.SLH_DSA_SHA2_192S]: { publicKey: 48, privateKey: 96, signature: 16224 },
  [KeyId.SLH_DSA_SHA2_192F]: { publicKey: 48, privateKey: 96, signature: 35664 },
  [KeyId.SLH_DSA_SHA2_256S]: { publicKey: 64, privateKey: 128, signature: 29792 },
  [KeyId.SLH_DSA_SHA2_256F]: { publicKey: 64, privateKey: 128, signature: 49856 },

  [KeyId.SLH_DSA_SHAKE_128S]: { publicKey: 32, privateKey: 64, signature: 7856 },
  [KeyId.SLH_DSA_SHAKE_128F]: { publicKey: 32, privateKey: 64, signature: 17088 },
  [KeyId.SLH_DSA_SHAKE_192S]: { publicKey: 48, privateKey: 96, signature: 16224 },
  [KeyId.SLH_DSA_SHAKE_192F]: { publicKey: 48, privateKey: 96, signature: 35664 },
  [KeyId.SLH_DSA_SHAKE_256S]: { publicKey: 64, privateKey: 128, signature: 29792 },
  [KeyId.SLH_DSA_SHAKE_256F]: { publicKey: 64, privateKey: 128, signature: 49856 },

  // These are the existing Falcon Round 3 primitives, not the reserved FN-DSA IDs.
  [KeyId.FALCON_512]: { publicKey: 897, privateKey: 1281, signature: 666 },
  [KeyId.FALCON_1024]: { publicKey: 1793, privateKey: 2305, signature: 1280 },
});

function nobleAdapter(
  keyId: MajikKeyId,
  name: string,
  primitive: NobleSignaturePrimitive,
): SignatureHandler {
  const sizes = SIGNATURE_SIZES[keyId];
  if (!sizes) {
    throw new TypeError(`No fixed cryptographic size metadata is registered for ${keyId}`);
  }
  return new MajikSignatureHandler({
    keyId,
    name,
    sizes,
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

const compositeMlDsa65Ed25519 = compositeMlDsa65Ed25519Adapter();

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
  nobleAdapter(KeyId.FALCON_512, "Falcon-512 (Round 3, padded)", falcon512padded),
  nobleAdapter(KeyId.FALCON_1024, "Falcon-1024 (Round 3, padded)", falcon1024padded),
  ...(compositeMlDsa65Ed25519 ? [compositeMlDsa65Ed25519] : []),
]);

/**
 * Immutable lookup/validation boundary for algorithm handlers.
 *
 * New handlers are supplied at construction time, duplicates are rejected,
 * and every handler must agree with Majik Key's purpose/status registry.
 */
export class SignatureHandlerRegistry {
  readonly #handlers: ReadonlyMap<MajikKeyId, SignatureHandler>;

  constructor(handlers: readonly SignatureHandler[]) {
    const map = new Map<MajikKeyId, SignatureHandler>();
    for (const handler of handlers) {
      if (map.has(handler.keyId)) {
        throw new TypeError(`Duplicate SignatureHandler for ${handler.keyId}`);
      }
      const definition = KEY_ALGORITHMS[handler.keyId];
      if (
        !definition ||
        definition.purpose !== "signature" ||
        !definition.implemented ||
        (definition.status !== "stable" && definition.status !== "experimental")
      ) {
        throw new TypeError(
          `SignatureHandler ${handler.keyId} is not permitted by the Majik Key registry`,
        );
      }
      if (
        handler.standard !== definition.standard ||
        handler.status !== definition.status
      ) {
        throw new TypeError(
          `SignatureHandler metadata for ${handler.keyId} does not match Majik Key`,
        );
      }
      map.set(handler.keyId, handler);
    }
    this.#handlers = map;
    Object.freeze(this);
  }

  /** All handlers in deterministic KeyId order. */
  list(): readonly SignatureHandler[] {
    return Object.freeze(
      [...this.#handlers.values()].sort((a, b) =>
        a.keyId < b.keyId ? -1 : a.keyId > b.keyId ? 1 : 0,
      ),
    );
  }

  /** Lookup without throwing when a handler is not registered. */
  get(keyId: string): SignatureHandler | undefined {
    return this.#handlers.get(keyId as MajikKeyId);
  }

  /** Resolve a required handler or fail closed. */
  require(keyId: string): SignatureHandler {
    const handler = this.get(keyId);
    if (!handler) {
      throw new TypeError(`No SignatureHandler is registered for ${keyId}`);
    }
    return handler;
  }

  /** Resolve a caller-selected non-empty set and canonicalize its order. */
  resolve(keyIds: readonly string[]): readonly SignatureHandler[] {
    if (!Array.isArray(keyIds) || keyIds.length === 0) {
      throw new TypeError("At least one signature algorithm must be selected");
    }
    if (!isDenseDataArray(keyIds, MAX_SIGNATURE_ALGORITHMS_PER_RECORD)) {
      throw new TypeError(
        `Signature algorithms must be a dense array with at most ${MAX_SIGNATURE_ALGORITHMS_PER_RECORD} entries`,
      );
    }
    const seen = new Set<string>();
    const handlers: SignatureHandler[] = [];
    for (const keyId of keyIds) {
      if (
        typeof keyId !== "string" ||
        keyId.length === 0 ||
        keyId.length > MAX_ALGORITHM_ID_CHARS ||
        seen.has(keyId)
      ) {
        throw new TypeError(
          `Signature algorithms must be unique strings; invalid or duplicate id: ${String(keyId)}`,
        );
      }
      seen.add(keyId);
      const definition = KEY_ALGORITHMS[keyId as MajikKeyId];
      if (!definition) {
        throw new TypeError(`Unknown Majik Key algorithm: ${keyId}`);
      }
      if (definition.purpose !== "signature") {
        throw new TypeError(
          `${keyId} is a ${definition.purpose} key, not a signature algorithm`,
        );
      }
      if (definition.status === "reserved" || definition.status === "unsupported") {
        throw new TypeError(
          `${keyId} is ${definition.status} and cannot be used for signing`,
        );
      }
      if (!definition.implemented) {
        throw new TypeError(
          `${keyId} is registered by Majik Key but not implemented`,
        );
      }
      handlers.push(this.require(keyId));
    }
    handlers.sort((a, b) =>
      a.keyId < b.keyId ? -1 : a.keyId > b.keyId ? 1 : 0,
    );
    return Object.freeze(handlers);
  }
}

/** Immutable registry of concrete signature primitives supported by this SDK build. */
export const SIGNATURE_HANDLER_REGISTRY = new SignatureHandlerRegistry(ALGORITHMS);

/** Default V2 signing profile: classical Ed25519 plus post-quantum ML-DSA-87. */
export const DEFAULT_SIGNATURE_ALGORITHMS: readonly MajikKeyId[] =
  SIGNATURE_PROFILE_HYBRID_STANDARD_ALGORITHMS;

/** Return a frozen snapshot of all signature handlers registered in this build, including experimental entries. */
export function knownSignatureAlgorithms(): readonly SignatureHandler[] {
  return SIGNATURE_HANDLER_REGISTRY.list();
}

/** Resolve one algorithm, rejecting unknown, reserved, unsupported, or non-signature identifiers. */
export function getSignatureAlgorithm(
  id: string,
): SignatureHandler | undefined {
  return SIGNATURE_HANDLER_REGISTRY.get(id);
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
  return SIGNATURE_HANDLER_REGISTRY.resolve(requested);
}

/** Return the canonical, sorted algorithm IDs represented by a resolved handler set. */
export function signatureAlgorithmIds(
  handlers: readonly SignatureHandler[],
): readonly MajikKeyId[] {
  return Object.freeze(handlers.map((handler) => handler.keyId));
}

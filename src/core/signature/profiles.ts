/**
 * Immutable, recommended signing algorithm combinations.
 *
 * Presets are policy conveniences over Majik Key's permanent KeyId namespace.
 * They do not change key derivation, registry status, or verification policy.
 */
import { KeyId, type KeyId as MajikKeyId } from "@majikah/majik-key";

/** Added by Majik Key 1.5.0; cast keeps 1.4.x consumers source-compatible during coordinated rollout. */
const COMPOSITE_ML_DSA_44_ED25519_KEY_ID =
  "pq:composite-ml-dsa-44-ed25519" as unknown as MajikKeyId;
const COMPOSITE_ML_DSA_65_ED25519_KEY_ID =
  "pq:composite-ml-dsa-65-ed25519" as unknown as MajikKeyId;

/**
 * Hybrid Standard (system default).
 * Ed25519 + ML-DSA-87.
 */
export const SIGNATURE_PROFILE_HYBRID_STANDARD_ALGORITHMS = Object.freeze([
  KeyId.ED25519,
  KeyId.ML_DSA_87,
] as const satisfies readonly MajikKeyId[]);

/**
 * Hybrid Light.
 * Ed25519 + ML-DSA-44.
 */
export const SIGNATURE_PROFILE_HYBRID_LIGHT_ALGORITHMS = Object.freeze([
  KeyId.ED25519,
  KeyId.ML_DSA_44,
] as const satisfies readonly MajikKeyId[]);

/**
 * PQ Hybrid Compact.
 * ML-DSA-87 + SLH-DSA-SHA2-128S.
 */
export const SIGNATURE_PROFILE_PQ_HYBRID_COMPACT_ALGORITHMS = Object.freeze([
  KeyId.ML_DSA_87,
  KeyId.SLH_DSA_SHA2_128S,
] as const satisfies readonly MajikKeyId[]);

/**
 * Maximum PQ.
 * ML-DSA-87 + SLH-DSA-SHAKE-256S.
 */
export const SIGNATURE_PROFILE_MAXIMUM_PQ_ALGORITHMS = Object.freeze([
  KeyId.ML_DSA_87,
  KeyId.SLH_DSA_SHAKE_256S,
] as const satisfies readonly MajikKeyId[]);


/**
 * Composite ML-DSA-65 + Ed25519 (RFC 10073 / RFC 10082).
 * One algorithm-level hybrid value; requires a Majik Key composite keypair.
 */
export const SIGNATURE_PROFILE_COMPOSITE_ML_DSA_65_ED25519_ALGORITHMS =
  Object.freeze([COMPOSITE_ML_DSA_65_ED25519_KEY_ID] as const);


/** Composite ML-DSA-65 + ECDSA P-256, the ETSI-recommended PAdES hybrid. */
const COMPOSITE_ML_DSA_65_ECDSA_P256_KEY_ID =
  "pq:composite-ml-dsa-65-ecdsa-p256" as unknown as MajikKeyId;

export const SIGNATURE_PROFILE_COMPOSITE_ML_DSA_65_ECDSA_P256_ALGORITHMS =
  Object.freeze([COMPOSITE_ML_DSA_65_ECDSA_P256_KEY_ID] as const);

/** Composite ML-DSA-44 + Ed25519 (RFC 10073 / RFC 10082), general-purpose. */
export const SIGNATURE_PROFILE_COMPOSITE_ML_DSA_44_ED25519_ALGORITHMS =
  Object.freeze([COMPOSITE_ML_DSA_44_ED25519_KEY_ID] as const);

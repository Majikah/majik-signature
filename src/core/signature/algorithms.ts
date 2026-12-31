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
import { p256 } from "@noble/curves/nist.js";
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
import { CLASSICAL_SIGNATURE_HANDLERS } from "./classical.js";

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
const COMPOSITE_ML_DSA_44_ED25519_KEY_ID = KeyId.COMPOSITE_ML_DSA_44_ED25519;
const COMPOSITE_ML_DSA_65_ED25519_KEY_ID = KeyId.COMPOSITE_ML_DSA_65_ED25519;
const COMPOSITE_PREFIX = new TextEncoder().encode("CompositeAlgorithmSignatures2025");
const COMPOSITE44_LABEL = new TextEncoder().encode("COMPSIG-MLDSA44-Ed25519-SHA512");
const COMPOSITE_LABEL = new TextEncoder().encode("COMPSIG-MLDSA65-Ed25519-SHA512");

const COMPOSITE_ML_DSA_65_ECDSA_P256_KEY_ID = KeyId.COMPOSITE_ML_DSA_65_ECDSA_P256;
const COMPOSITE_P256_LABEL = new TextEncoder().encode("COMPSIG-MLDSA65-ECDSA-P256-SHA512");
const RFC10073_LABELS: Readonly<Record<string, Uint8Array>> = Object.freeze({
  [COMPOSITE_ML_DSA_44_ED25519_KEY_ID]: COMPOSITE44_LABEL,
  [COMPOSITE_ML_DSA_65_ED25519_KEY_ID]: COMPOSITE_LABEL,
  [COMPOSITE_ML_DSA_65_ECDSA_P256_KEY_ID]: COMPOSITE_P256_LABEL,
});
/** Supported RFC 10073 composite algorithm identifiers exposed by the Majik Signature integration. */
export type RFC10073CompositeKeyId =
  | typeof COMPOSITE_ML_DSA_44_ED25519_KEY_ID
  | typeof COMPOSITE_ML_DSA_65_ED25519_KEY_ID
  | typeof COMPOSITE_ML_DSA_65_ECDSA_P256_KEY_ID;

/** Build Prefix || Label || len(ctx) || ctx || SHA-512(message) per RFC 10073. */
export function buildRFC10073MessageRepresentative(
  message: Uint8Array,
  keyId: RFC10073CompositeKeyId,
  applicationContext: Uint8Array = new Uint8Array(),
): Uint8Array {
  if (!(message instanceof Uint8Array)) throw new TypeError("message must be a Uint8Array");
  if (!(applicationContext instanceof Uint8Array)) throw new TypeError("applicationContext must be a Uint8Array");
  if (applicationContext.byteLength > 255) throw new RangeError("RFC 10073 application context must not exceed 255 bytes");
  if (!Object.hasOwn(RFC10073_LABELS, keyId)) {
    throw new TypeError("Unsupported RFC 10073 composite key identifier: " + keyId);
  }
  const label = RFC10073_LABELS[keyId];
  if (!label) throw new TypeError("Unsupported RFC 10073 composite key identifier: " + keyId);
  const prehash = sha512(message);
  const representative = new Uint8Array(
    COMPOSITE_PREFIX.length + label.length + 1 + applicationContext.length + prehash.length,
  );
  let offset = 0;
  representative.set(COMPOSITE_PREFIX, offset); offset += COMPOSITE_PREFIX.length;
  representative.set(label, offset); offset += label.length;
  representative[offset] = applicationContext.length; offset += 1;
  representative.set(applicationContext, offset); offset += applicationContext.length;
  representative.set(prehash, offset);
  prehash.fill(0);
  return representative;
}

function encodeDerInteger(value: Uint8Array): Uint8Array {
  let first = 0;
  while (first < value.length && value[first] === 0) first += 1;
  if (first === value.length) {
    throw new TypeError("ECDSA signature integer cannot be zero");
  }
  const significant = value.subarray(first);
  const prefix = (significant[0]! & 0x80) !== 0 ? 1 : 0;
  const output = new Uint8Array(2 + prefix + significant.length);
  output[0] = 0x02;
  output[1] = prefix + significant.length;
  if (prefix) output[2] = 0;
  output.set(significant, 2 + prefix);
  return output;
}

/** Encode raw r||s as the RFC 3279 DER Ecdsa-Sig-Value representation. */
function encodeEcdsaDerSignature(compact: Uint8Array): Uint8Array {
  if (compact.length !== 64) {
    throw new TypeError("P-256 compact ECDSA signature must contain exactly 64 bytes");
  }
  const r = encodeDerInteger(compact.subarray(0, 32));
  const s = encodeDerInteger(compact.subarray(32, 64));
  const bodyLength = r.length + s.length;
  const output = new Uint8Array(2 + bodyLength);
  output[0] = 0x30;
  output[1] = bodyLength;
  output.set(r, 2);
  output.set(s, 2 + r.length);
  return output;
}

function decodeDerInteger(
  der: Uint8Array,
  offset: number,
): { readonly value: Uint8Array; readonly next: number } | undefined {
  if (offset + 2 > der.length || der[offset] !== 0x02) return undefined;
  const length = der[offset + 1]!;
  const start = offset + 2;
  const end = start + length;
  if (length < 1 || length > 33 || end > der.length) return undefined;
  const encoded = der.subarray(start, end);
  if ((encoded[0]! & 0x80) !== 0) return undefined; // INTEGER must be non-negative.
  if (encoded.length > 1 && encoded[0] === 0 && (encoded[1]! & 0x80) === 0) {
    return undefined; // Reject unnecessary sign padding.
  }
  if (encoded.length === 33 && encoded[0] !== 0) return undefined;
  const significant = encoded[0] === 0 ? encoded.subarray(1) : encoded;
  if (significant.length === 0 || significant.length > 32 ||
      significant.every((byte) => byte === 0)) return undefined;
  const value = new Uint8Array(32);
  value.set(significant, 32 - significant.length);
  return { value, next: end };
}

/** Strict DER parser; rejects trailing data, non-minimal INTEGERs and invalid lengths. */
function decodeEcdsaDerSignature(der: Uint8Array): Uint8Array | undefined {
  if (der.length < 8 || der.length > 72 || der[0] !== 0x30 ||
      der[1] !== der.length - 2) return undefined;
  const r = decodeDerInteger(der, 2);
  if (!r) return undefined;
  const s = decodeDerInteger(der, r.next);
  if (!s || s.next !== der.length) return undefined;
  const compact = new Uint8Array(64);
  compact.set(r.value, 0);
  compact.set(s.value, 32);
  return compact;
}

function compositeMlDsa65EcdsaP256Adapter(): SignatureHandler | undefined {
  const definition = KEY_ALGORITHMS[COMPOSITE_ML_DSA_65_ECDSA_P256_KEY_ID];
  if (!definition || !definition.implemented ||
      definition.purpose !== "signature" ||
      (definition.status !== "stable" && definition.status !== "experimental")) {
    return undefined;
  }
  return new MajikSignatureHandler({
    keyId: COMPOSITE_ML_DSA_65_ECDSA_P256_KEY_ID,
    name: "Composite ML-DSA-65 + ECDSA P-256 (RFC 10073)",
    sizes: {
      publicKey: 2017,
      privateKey: 64,
      signature: { min: 3317, max: 3381 },
    },
    applicationContext: { maxLength: 255 },
    sign: ({ message, privateKey, context }) => {
      const representative = buildRFC10073MessageRepresentative(message, COMPOSITE_ML_DSA_65_ECDSA_P256_KEY_ID, context);
      let mlDsaSecret: Uint8Array | undefined;
      try {
        const mlDsa = ml_dsa65.keygen(privateKey.subarray(0, 32));
        mlDsaSecret = mlDsa.secretKey;
        const p256Secret = privateKey.subarray(32, 64);
        if (!p256.utils.isValidSecretKey(p256Secret)) {
          throw new TypeError("Composite ECDSA P-256 private scalar is invalid");
        }
        const mlDsaSignature = ml_dsa65.sign(
          representative,
          mlDsaSecret,
          { context: COMPOSITE_P256_LABEL },
        );
        // The registered traditional component is ecdsa-with-SHA256.
        const compactEcdsaSignature = p256.sign(representative, p256Secret);
        const derEcdsaSignature = encodeEcdsaDerSignature(compactEcdsaSignature);
        const signature = new Uint8Array(mlDsaSignature.length + derEcdsaSignature.length);
        signature.set(mlDsaSignature, 0);
        signature.set(derEcdsaSignature, mlDsaSignature.length);
        compactEcdsaSignature.fill(0);
        derEcdsaSignature.fill(0);
        return signature;
      } finally {
        representative.fill(0);
        mlDsaSecret?.fill(0);
      }
    },
    verify: ({ message, signature, publicKey, context }) => {
      if (signature.length <= 3309) return false;
      const representative = buildRFC10073MessageRepresentative(message, COMPOSITE_ML_DSA_65_ECDSA_P256_KEY_ID, context);
      const compactEcdsaSignature = decodeEcdsaDerSignature(signature.subarray(3309));
      if (!compactEcdsaSignature) {
        representative.fill(0);
        return false;
      }
      try {
        const mlDsaValid = ml_dsa65.verify(
          signature.subarray(0, 3309),
          representative,
          publicKey.subarray(0, 1952),
          { context: COMPOSITE_P256_LABEL },
        );
        const ecdsaValid = p256.verify(
          compactEcdsaSignature,
          representative,
          publicKey.subarray(1952, 2017),
          // RFC 10073 does not impose low-S on received ECDSA signatures.
          // Signing remains low-S by default; verification accepts any valid r,s.
          { lowS: false },
        );
        return mlDsaValid && ecdsaValid;
      } finally {
        representative.fill(0);
        compactEcdsaSignature.fill(0);
      }
    },
  });
}

function compositeMlDsa44Ed25519Adapter(): SignatureHandler | undefined {
  const definition = KEY_ALGORITHMS[COMPOSITE_ML_DSA_44_ED25519_KEY_ID];
  if (!definition || !definition.implemented ||
      definition.purpose !== "signature" ||
      (definition.status !== "stable" && definition.status !== "experimental")) {
    return undefined;
  }
  return new MajikSignatureHandler({
    keyId: COMPOSITE_ML_DSA_44_ED25519_KEY_ID,
    name: "Composite ML-DSA-44 + Ed25519 (RFC 10073)",
    sizes: { publicKey: 1344, privateKey: 64, signature: 2484 },
    applicationContext: { maxLength: 255 },
    sign: ({ message, privateKey, context }) => {
      const representative = buildRFC10073MessageRepresentative(message, COMPOSITE_ML_DSA_44_ED25519_KEY_ID, context);
      let mlDsaSecret: Uint8Array | undefined;
      let ed25519Secret: Uint8Array | undefined;
      try {
        const mlDsa = ml_dsa44.keygen(privateKey.subarray(0, 32));
        mlDsaSecret = mlDsa.secretKey;
        const classical = ed25519.generateKeyPairFromSeed(privateKey.subarray(32, 64));
        ed25519Secret = classical.secretKey;
        const mlDsaSignature = ml_dsa44.sign(
          representative,
          mlDsaSecret,
          { context: COMPOSITE44_LABEL },
        );
        const ed25519Signature = ed25519.sign(ed25519Secret, representative);
        const signature = new Uint8Array(2420 + 64);
        signature.set(mlDsaSignature, 0);
        signature.set(ed25519Signature, 2420);
        return signature;
      } finally {
        representative.fill(0);
        mlDsaSecret?.fill(0);
        ed25519Secret?.fill(0);
      }
    },
    verify: ({ message, signature, publicKey, context }) => {
      const representative = buildRFC10073MessageRepresentative(message, COMPOSITE_ML_DSA_44_ED25519_KEY_ID, context);
      try {
        const mlDsaValid = ml_dsa44.verify(
          signature.subarray(0, 2420),
          representative,
          publicKey.subarray(0, 1312),
          { context: COMPOSITE44_LABEL },
        );
        const ed25519Valid = ed25519.verify(
          publicKey.subarray(1312, 1344),
          representative,
          signature.subarray(2420, 2484),
        );
        return mlDsaValid && ed25519Valid;
      } finally {
        representative.fill(0);
      }
    },
  });
}

function compositeMlDsa65Ed25519Adapter(): SignatureHandler | undefined {
  const definition = KEY_ALGORITHMS[COMPOSITE_ML_DSA_65_ED25519_KEY_ID];
  // The package requires Majik Key >=1.6.0, which includes these composite-key
  // definitions. Keep the guard for alternate registry/status configurations.
  if (!definition || !definition.implemented ||
      definition.purpose !== "signature" ||
      (definition.status !== "stable" && definition.status !== "experimental")) {
    return undefined;
  }
  return new MajikSignatureHandler({
    keyId: COMPOSITE_ML_DSA_65_ED25519_KEY_ID,
    name: "Composite ML-DSA-65 + Ed25519 (RFC 10073)",
    sizes: { publicKey: 1984, privateKey: 64, signature: 3373 },
    applicationContext: { maxLength: 255 },
    sign: ({ message, privateKey, context }) => {
      const representative = buildRFC10073MessageRepresentative(message, COMPOSITE_ML_DSA_65_ED25519_KEY_ID, context);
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
    verify: ({ message, signature, publicKey, context }) => {
      const representative = buildRFC10073MessageRepresentative(message, COMPOSITE_ML_DSA_65_ED25519_KEY_ID, context);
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
  [COMPOSITE_ML_DSA_44_ED25519_KEY_ID]: { publicKey: 1344, privateKey: 64, signature: 2484 },
  [COMPOSITE_ML_DSA_65_ED25519_KEY_ID]: { publicKey: 1984, privateKey: 64, signature: 3373 },
  [COMPOSITE_ML_DSA_65_ECDSA_P256_KEY_ID]: {
    publicKey: 2017,
    privateKey: 64,
    signature: { min: 3317, max: 3381 },
  },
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

const compositeMlDsa44Ed25519 = compositeMlDsa44Ed25519Adapter();
const compositeMlDsa65Ed25519 = compositeMlDsa65Ed25519Adapter();
const compositeMlDsa65EcdsaP256 = compositeMlDsa65EcdsaP256Adapter();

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
  ...(compositeMlDsa44Ed25519 ? [compositeMlDsa44Ed25519] : []),
  ...(compositeMlDsa65Ed25519 ? [compositeMlDsa65Ed25519] : []),
  ...(compositeMlDsa65EcdsaP256 ? [compositeMlDsa65EcdsaP256] : []),
  ...CLASSICAL_SIGNATURE_HANDLERS,
]);

/**
 * Immutable lookup/validation boundary for algorithm handlers.
 *
 * New handlers are supplied at construction time, duplicates are rejected,
 * and every handler must agree with Majik Key's purpose/status registry.
 */
export class SignatureHandlerRegistry {
  readonly #handlers: ReadonlyMap<MajikKeyId, SignatureHandler>;

  /** Creates an immutable registry and rejects duplicate or invalid signature algorithm identifiers. */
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

/** Default hybrid signing profile for V2 and V3: Ed25519 plus ML-DSA-87. */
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

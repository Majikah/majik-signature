/**
 * V3 canonical signing payloads.
 *
 * All cryptographic payloads are domain-separated deterministic CBOR. V3
 * deliberately does not reuse V1/V2 JSON.stringify preimages.
 */
import type { MajikKeyFingerprint } from "@majikah/majik-key";
import type {
  MajikSignatureV3JSON,
  MajikTSAPayloadV3,
  MajikTimestampPolicyV3,
} from "../protocol/v3/types.js";
import { base64ToBytes, bytesToBase64, MajikHash, type MajikHashJSON } from "./hash/index.js";
import { encodeDeterministicCBOR } from "./cbor/deterministic.js";

/** Domain separator for V3 per-signer signature payloads. Its exact value is part of the V3 wire protocol and must not be changed. */
export const MAJIK_SIGNATURE_V3_DOMAIN = "majik-signature-v3:" as const;
/** Domain separator for the canonical V3 issuer-policy commitment. */
export const MAJIK_ENVELOPE_POLICY_V3_DOMAIN = "majik-envelope-policy-v3:" as const;
/** Domain separator for the canonical V3 authenticated-seal payload. */
export const MAJIK_ENVELOPE_SEAL_V3_DOMAIN = "majik-envelope-seal-v3:" as const;
/** Domain separator for the V3 envelope snapshot that an authenticated seal covers. */
export const MAJIK_ENVELOPE_SNAPSHOT_V3_DOMAIN = "majik-envelope-snapshot-v3:" as const;
/** Domain separator for V3 signature-record attestations that may be added without changing the original content-signing payload. */
export const MAJIK_SIGNATURE_ATTESTATION_V3_DOMAIN = "majik-signature-attestation-v3:" as const;
/** Domain separator for V3 timestamp-authority signed payloads. */
export const MAJIK_TSA_V3_DOMAIN = "majikah-tsa-v3:" as const;
/** Domain separator for the V3 timestamp-authority policy commitment. */
export const MAJIK_TSA_POLICY_V3_DOMAIN = "majikah-tsa-policy-v3:" as const;

/** Inputs committed by the canonical V3 signature payload, including the signer identity, algorithm list, and content hash. */
export interface PayloadFieldsV3 {
  signerId: MajikKeyFingerprint;
  algorithms: readonly string[];
  keys: readonly { id: string; publicKey: string }[];
  timestamp: string;
  contentHash: MajikHashJSON;
  contentType?: string;
  policyHash: MajikHashJSON;
  validUntil?: string;
  versionChainHash?: MajikHashJSON;
  sessionContextHash?: MajikHashJSON;
  /** Hash of the immediately preceding immutable V3 signature record. */
  previousSignatureHash?: MajikHashJSON;
}

function canonicalBase64(value: string, field: string, expectedBytes: number): Uint8Array {
  if (typeof value !== "string" || value.length !== Math.ceil(expectedBytes / 3) * 4) {
    throw new TypeError(`${field} must encode exactly ${expectedBytes} bytes`);
  }
  const bytes = base64ToBytes(value);
  if (bytes.byteLength !== expectedBytes || bytesToBase64(bytes) !== value) {
    throw new TypeError(`${field} must use canonical Base64 encoding`);
  }
  return bytes;
}

function hashToCBOR(value: MajikHashJSON, field: string): { alg: string; hash: Uint8Array } {
  try {
    return MajikHash.fromJSON(value).toCBOR();
  } catch (error) {
    throw new TypeError(`${field} must be a valid algorithm-tagged hash`, { cause: error });
  }
}

/** Build the exact domain-separated bytes that every V3 algorithm signs. */
export function buildSigningPayloadV3(fields: PayloadFieldsV3): Uint8Array {
  if (!fields || !Array.isArray(fields.algorithms) || !Array.isArray(fields.keys)) {
    throw new TypeError("V3 signing payload fields are malformed");
  }
  const algorithms = [...fields.algorithms].sort();
  if (algorithms.length === 0 || new Set(algorithms).size !== algorithms.length) {
    throw new TypeError("V3 algorithm IDs must be non-empty and unique");
  }
  const keys = [...fields.keys]
    .sort((a, b) => a.id < b.id ? -1 : a.id > b.id ? 1 : 0)
    .map((entry) => ({
      id: entry.id,
      publicKey: canonicalBase64(entry.publicKey, `keys[${entry.id}].publicKey`, base64ToBytes(entry.publicKey).byteLength),
    }));
  if (keys.length !== algorithms.length || keys.some((entry, index) => entry.id !== algorithms[index])) {
    throw new TypeError("V3 keys must match the sorted algorithm set exactly");
  }
  const meta = {
    v: 3,
    id: canonicalBase64(fields.signerId, "signerId", 32),
    alg: algorithms,
    keys,
    ts: fields.timestamp,
    ct: fields.contentType ?? null,
    hash: hashToCBOR(fields.contentHash, "contentHash"),
    ph: hashToCBOR(fields.policyHash, "policyHash"),
    ...(fields.validUntil !== undefined ? { vu: fields.validUntil } : {}),
    ...(fields.versionChainHash !== undefined ? { vch: hashToCBOR(fields.versionChainHash, "versionChainHash") } : {}),
    ...(fields.sessionContextHash !== undefined ? { sch: hashToCBOR(fields.sessionContextHash, "sessionContextHash") } : {}),
    ...(fields.previousSignatureHash !== undefined ? { psh: hashToCBOR(fields.previousSignatureHash, "previousSignatureHash") } : {}),
  };
  const prefix = new TextEncoder().encode(MAJIK_SIGNATURE_V3_DOMAIN);
  const body = encodeDeterministicCBOR(meta);
  const result = new Uint8Array(prefix.byteLength + body.byteLength);
  result.set(prefix);
  result.set(body, prefix.byteLength);
  return result;
}

/** Canonical domain-separated envelope-policy commitment. */
export function buildEnvelopePolicyPayloadV3(policy: unknown): Uint8Array {
  const prefix = new TextEncoder().encode(MAJIK_ENVELOPE_POLICY_V3_DOMAIN);
  const body = encodeDeterministicCBOR({ v: 3, policy });
  const result = new Uint8Array(prefix.byteLength + body.byteLength);
  result.set(prefix);
  result.set(body, prefix.byteLength);
  return result;
}

/** Canonical domain-separated V3 envelope snapshot bytes, excluding its seal and post-seal anchors. */
export function buildEnvelopeSnapshotPayloadV3(envelope: unknown): Uint8Array {
  const prefix = new TextEncoder().encode(MAJIK_ENVELOPE_SNAPSHOT_V3_DOMAIN);
  const body = encodeDeterministicCBOR(envelope);
  const result = new Uint8Array(prefix.byteLength + body.byteLength);
  result.set(prefix);
  result.set(body, prefix.byteLength);
  return result;
}

/** Canonical domain-separated data signed by an authenticated envelope sealer. */
export function buildEnvelopeSealPayloadV3(input: {
  snapshotHash: MajikHashJSON;
  timestamp: string;
  sealedBy: MajikKeyFingerprint;
  policyHash: MajikHashJSON;
}): Uint8Array {
  const prefix = new TextEncoder().encode(MAJIK_ENVELOPE_SEAL_V3_DOMAIN);
  const body = encodeDeterministicCBOR({
    v: 3,
    snapshotHash: hashToCBOR(input.snapshotHash, "snapshotHash"),
    timestamp: input.timestamp,
    sealedBy: canonicalBase64(input.sealedBy, "sealedBy", 32),
    policyHash: hashToCBOR(input.policyHash, "policyHash"),
  });
  const result = new Uint8Array(prefix.byteLength + body.byteLength);
  result.set(prefix);
  result.set(body, prefix.byteLength);
  return result;
}


/**
 * Build the canonical, TSA-attestable V3 signature representation.
 *
 * The attached TSA property is deliberately excluded so the token can be
 * added without changing the bytes it attests. This is not the V3 signing
 * preimage; it is a separate domain for a completed signature record.
 */
export function buildSignatureAttestationBytesV3(
  signature: MajikSignatureV3JSON,
): Uint8Array {
  if (!signature || signature.version !== 3 || signature.payloadVersion !== 3) {
    throw new TypeError("V3 signature attestation requires a V3 record");
  }
  const model = {
    version: 3,
    payloadVersion: 3,
    signerId: canonicalBase64(signature.signerId, "signerId", 32),
    keys: [...signature.keys]
      .sort((a, b) => a.id < b.id ? -1 : a.id > b.id ? 1 : 0)
      .map((entry) => ({
        id: entry.id,
        publicKey: canonicalBase64(
          entry.publicKey,
          `keys[${entry.id}].publicKey`,
          base64ToBytes(entry.publicKey).byteLength,
        ),
      })),
    contentHash: hashToCBOR(signature.contentHash, "contentHash"),
    ...(signature.contentType !== undefined ? { contentType: signature.contentType } : {}),
    timestamp: signature.timestamp,
    signatures: [...signature.signatures]
      .sort((a, b) => a.alg < b.alg ? -1 : a.alg > b.alg ? 1 : 0)
      .map((entry) => ({
        alg: entry.alg,
        signature: canonicalBase64(
          entry.signature,
          `signatures[${entry.alg}].signature`,
          base64ToBytes(entry.signature).byteLength,
        ),
      })),
    policyHash: hashToCBOR(signature.policyHash, "policyHash"),
    ...(signature.validUntil !== undefined ? { validUntil: signature.validUntil } : {}),
    ...(signature.versionChainHash !== undefined
      ? { versionChainHash: hashToCBOR(signature.versionChainHash, "versionChainHash") }
      : {}),
    ...(signature.sessionContextHash !== undefined
      ? { sessionContextHash: hashToCBOR(signature.sessionContextHash, "sessionContextHash") }
      : {}),
    ...(signature.previousSignatureHash !== undefined
      ? { previousSignatureHash: hashToCBOR(signature.previousSignatureHash, "previousSignatureHash") }
      : {}),
  };
  const prefix = new TextEncoder().encode(MAJIK_SIGNATURE_ATTESTATION_V3_DOMAIN);
  const body = encodeDeterministicCBOR(model);
  const result = new Uint8Array(prefix.byteLength + body.byteLength);
  result.set(prefix);
  result.set(body, prefix.byteLength);
  return result;
}

/** Build the versioned timestamp-policy commitment authenticated by the TSA signature. */
export function buildTimestampPolicyPayloadV3(
  policy: MajikTimestampPolicyV3,
): Uint8Array {
  if (!policy || policy.version !== 3 || !Array.isArray(policy.algorithms) ||
      policy.algorithms.length === 0 || policy.algorithms.length > 32) {
    throw new TypeError("V3 timestamp policy is malformed");
  }
  const algorithms = [...policy.algorithms].sort();
  if (new Set(algorithms).size !== algorithms.length) {
    throw new TypeError("V3 timestamp policy algorithms must be unique");
  }
  const body = encodeDeterministicCBOR({
    version: 3,
    tsaId: policy.tsaId,
    signerId: canonicalBase64(policy.signerId, "timestamp policy signerId", 32),
    algorithms,
  });
  const prefix = new TextEncoder().encode(MAJIK_TSA_POLICY_V3_DOMAIN);
  const result = new Uint8Array(prefix.byteLength + body.byteLength);
  result.set(prefix);
  result.set(body, prefix.byteLength);
  return result;
}

/** Build the V3 timestamp payload signed by the timestamp authority. */
export function buildTSACanonicalBytesV3(payload: MajikTSAPayloadV3): Uint8Array {
  if (!payload || typeof payload.requestId !== "string" || payload.requestId.length === 0) {
    throw new TypeError("V3 timestamp requestId is malformed");
  }
  if (payload.digest.scope !== "content" && payload.digest.scope !== "signature") {
    throw new TypeError("V3 timestamp digest scope must be content or signature");
  }
  const body = encodeDeterministicCBOR({
    version: 3,
    requestId: payload.requestId,
    digest: {
      ...hashToCBOR(payload.digest, "timestamp digest"),
      scope: payload.digest.scope,
    },
    nonce: canonicalBase64(payload.nonce, "timestamp nonce", 32),
    timestamp: payload.timestamp,
    ...(payload.accuracyMs !== undefined ? { accuracyMs: payload.accuracyMs } : {}),
    tsa: {
      id: payload.tsa.id,
      signerFingerprint: canonicalBase64(
        payload.tsa.signerFingerprint,
        "timestamp TSA signer fingerprint",
        32,
      ),
      ...(payload.tsa.policyId !== undefined ? { policyId: payload.tsa.policyId } : {}),
    },
  });
  const prefix = new TextEncoder().encode(MAJIK_TSA_V3_DOMAIN);
  const result = new Uint8Array(prefix.byteLength + body.byteLength);
  result.set(prefix);
  result.set(body, prefix.byteLength);
  return result;
}

/** Domain separator for the canonical V3 MJKSMAP manifest-root payload. */
export const MAJIK_MJKSMAP_MANIFEST_V3_DOMAIN = "majikah-mjksmap-manifest-v3:" as const;
/** Domain separator for V3 SignRoom session-context commitments. */
export const MAJIK_SIGNROOM_CONTEXT_V3_DOMAIN = "majikah-signroom-context-v3:" as const;

/**
 * Build the canonical domain-separated V3 MJKSMAP root payload.
 * Entries must already be converted to the deterministic-CBOR wire model.
 */
export function buildMJKSMAPManifestPayloadV3(input: {
  version: 3;
  createdAt: string;
  count: number;
  entries: readonly unknown[];
}): Uint8Array {
  if (!input || input.version !== 3 || !Array.isArray(input.entries) ||
      !Number.isSafeInteger(input.count) || input.count !== input.entries.length) {
    throw new TypeError("V3 MJKSMAP manifest payload is malformed");
  }
  const body = encodeDeterministicCBOR({
    version: 3,
    createdAt: input.createdAt,
    count: input.count,
    entries: input.entries,
  });
  const prefix = new TextEncoder().encode(MAJIK_MJKSMAP_MANIFEST_V3_DOMAIN);
  const result = new Uint8Array(prefix.byteLength + body.byteLength);
  result.set(prefix);
  result.set(body, prefix.byteLength);
  return result;
}

/** V3 SignRoom context commitment; challenge IDs are participant-specific and single-use by policy. */
export function buildSignRoomContextPayloadV3(input: {
  version: 3;
  sessionId: string;
  challengeId: string;
  policyHash: MajikHashJSON;
}): Uint8Array {
  function validateIdentifier(value: unknown, field: string): asserts value is string {
    if (typeof value !== "string" || value.length === 0 || value.length > 256 || value.trim() !== value) {
      throw new TypeError(field + " must be a non-empty identifier of at most 256 characters without surrounding whitespace");
    }
  }
  if (!input || input.version !== 3) throw new TypeError("V3 SignRoom context version is invalid");
  validateIdentifier(input.sessionId, "sessionId");
  validateIdentifier(input.challengeId, "challengeId");
  const body = encodeDeterministicCBOR({
    version: 3,
    sessionId: input.sessionId,
    challengeId: input.challengeId,
    policyHash: hashToCBOR(input.policyHash, "SignRoom policyHash"),
  });
  const prefix = new TextEncoder().encode(MAJIK_SIGNROOM_CONTEXT_V3_DOMAIN);
  const result = new Uint8Array(prefix.byteLength + body.byteLength);
  result.set(prefix);
  result.set(body, prefix.byteLength);
  return result;
}

/** Return the algorithm-tagged V3 SignRoom context commitment. */
export function buildSignRoomContextHashV3(
  input: {
    version: 3;
    sessionId: string;
    challengeId: string;
    policyHash: MajikHashJSON;
  },
  algorithm: import("./hash/index.js").HashAlgorithmId,
): MajikHash {
  return MajikHash.digest(buildSignRoomContextPayloadV3(input), algorithm);
}

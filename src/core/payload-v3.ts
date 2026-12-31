/**
 * V3 canonical signing payloads.
 *
 * All cryptographic payloads are domain-separated deterministic CBOR. V3
 * deliberately does not reuse V1/V2 JSON.stringify preimages.
 */
import type { MajikKeyFingerprint } from "@majikah/majik-key";
import { base64ToBytes, bytesToBase64, MajikHash, type MajikHashJSON } from "./hash/index.js";
import { encodeDeterministicCBOR } from "./cbor/deterministic.js";

export const MAJIK_SIGNATURE_V3_DOMAIN = "majik-signature-v3:" as const;
export const MAJIK_ENVELOPE_POLICY_V3_DOMAIN = "majik-envelope-policy-v3:" as const;
export const MAJIK_ENVELOPE_SEAL_V3_DOMAIN = "majik-envelope-seal-v3:" as const;
export const MAJIK_ENVELOPE_SNAPSHOT_V3_DOMAIN = "majik-envelope-snapshot-v3:" as const;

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

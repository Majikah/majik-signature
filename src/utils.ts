/**
 * Version migration helpers for persisted Majik Signature data.
 *
 * These helpers normalize legacy V1 structures into the current V2 runtime
 * contracts. They do not re-sign content: migrated records retain the V1
 * canonical-payload version so their existing signatures remain verifiable.
 */

import { MajikSignatureEnvelope } from "./protocol/v1/envelope.js";
import { MajikSignatureRecordV1 } from "./protocol/v1/signature.js";
import { MajikSignatureMap } from "./protocol/v1/mjksmap.js";
import { MajikSignatureRecordV2 } from "./protocol/v2/signature.js";
import { MajikSignatureEnvelopeV2 } from "./protocol/v2/envelope.js";
import { MajikSignatureMapV2 } from "./protocol/v2/mjksmap.js";
import type {
  FileLike,
  MajikSignatureEnvelopeJSON,
  MajikSignatureJSON,
  MjksMapJSON,
} from "./protocol/v1/types.js";

/** Accepted inputs for migrating one legacy V1 per-signer signature record. */
export type SignatureV1Input = MajikSignatureRecordV1 | MajikSignatureJSON;

/** Accepted inputs for migrating a V1 envelope, including a bare legacy record. */
export type EnvelopeV1Input =
  | MajikSignatureEnvelope
  | MajikSignatureRecordV1
  | MajikSignatureEnvelopeJSON
  | MajikSignatureJSON
  | string;

/**
 * Accepted inputs for migrating a V1 MJKSMAP model or binary container.
 *
 * Binary inputs may use either the legacy JSON container encoding or the
 * later CBOR container encoding, provided the contained manifest is schema 1.
 */
export type MjksMapV1Input =
  | MajikSignatureMap
  | MjksMapJSON
  | string
  | Blob
  | Uint8Array
  | ArrayBuffer;

/**
 * Migrate a V1 signature record into the V2 runtime representation.
 *
 * The original Ed25519 and ML-DSA-87 keys, signatures, digest, timestamps, and
 * signed commitments are preserved. The result has schema version 2 but
 * payloadVersion 1, allowing verification against the exact V1 signing
 * payload. No private key or re-signing operation is required.
 */
export function migrateSignatureV1ToV2(
  input: SignatureV1Input,
): MajikSignatureRecordV2 {
  const legacy = input instanceof MajikSignatureRecordV1
    ? input.toJSON()
    : input;

  return MajikSignatureRecordV2.fromLegacyJSON(legacy);
}

/**
 * Migrate a V1 multi-signature envelope into the V2 runtime representation.
 *
 * Accepts a V1 envelope instance, its JSON model, a bare V1 signature record,
 * or a JSON string containing either model. Legacy signatures and commitments
 * retain their original payload versions; envelope policy, seal, chain-anchor,
 * and revision metadata are normalized by the V2 compatibility parser.
 */
export function migrateEnvelopeV1ToV2(
  input: EnvelopeV1Input,
): MajikSignatureEnvelopeV2 {
  let legacy: MajikSignatureEnvelope;

  if (input instanceof MajikSignatureEnvelope) {
    legacy = input;
  } else if (input instanceof MajikSignatureRecordV1) {
    legacy = MajikSignatureEnvelope.fromJSON(input.toJSON());
  } else {
    legacy = MajikSignatureEnvelope.fromJSON(input);
  }

  return MajikSignatureEnvelopeV2.fromLegacyJSON(legacy.toJSON());
}

/**
 * Migrate a V1 MJKSMAP model/container into an immutable V2 map.
 *
 * The nested envelopes are migrated as V2 envelopes, paths and content hashes
 * are normalized, and the V2 map constructor computes its SHA3-512 integrity
 * hash from the canonical V2 payload. A supplied legacy root hash is not
 * trusted or copied; the new hash is always derived from the migrated data.
 */
export async function migrateMjksmapV1ToV2(
  input: MjksMapV1Input,
): Promise<MajikSignatureMapV2> {
  const normalizedInput = input instanceof ArrayBuffer
    ? new Uint8Array(input)
    : input;

  let legacy: MajikSignatureMap;
  if (normalizedInput instanceof MajikSignatureMap) {
    legacy = normalizedInput;
  } else if (typeof normalizedInput === "string") {
    legacy = MajikSignatureMap.fromJSON(normalizedInput);
  } else {
    legacy = await MajikSignatureMap.from(normalizedInput);
  }

  return MajikSignatureMapV2.fromLegacyJSON(legacy.toJSON());
}

/**
 * Migrate a V1 MJKSMAP model/container directly to current binary bytes.
 *
 * This is a serialization convenience over migrateMjksmapV1ToV2(); the
 * returned bytes use the current MJKSMAP CBOR container.
 */
export async function migrateMjksmapV1ToV2Bytes(
  input: MjksMapV1Input,
): Promise<Uint8Array> {
  const migrated = await migrateMjksmapV1ToV2(input);
  return migrated.toMJKSMAPBytes();
}

/**
 * Migrate a V1 .mjksig file/container into the current V2 .mjksig container.
 *
 * Accepts Blob/File, Uint8Array, or ArrayBuffer input. Both JSON and CBOR
 * container encodings are accepted when they contain a logical V1 envelope.
 * The output is a Uint8Array containing a V2 envelope in the current CBOR
 * container format.
 *
 * This is intentionally a convenience wrapper over migrateEnvelopeV1ToV2:
 * .mjksig is the serialized envelope, not a separate logical data model.
 */
export async function migrateMjksigV1ToV2(
  input: FileLike,
): Promise<Uint8Array> {
  const containerVersion =
    await MajikSignatureEnvelope.getMJKSIGVersion(input);

  if (containerVersion === null) {
    throw new TypeError("Input does not contain an MJKSIG container header");
  }

  // Parse through the V1 reader so the payload is fully framed and validated.
  // The reader supports both legacy JSON and V1-schema CBOR containers.
  const legacy = await MajikSignatureEnvelope.fromMJKSIG(input);
  if (legacy.version !== 1) {
    throw new TypeError(
      \`Expected a V1 MJKSIG envelope, received logical version \${legacy.version}\`,
    );
  }

  return migrateEnvelopeV1ToV2(legacy).toMJKSIGBytes();
}

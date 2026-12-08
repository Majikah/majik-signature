/**
 * embedded-envelope-codec-v2.ts
 *
 * V2-aware codec for envelope payloads embedded through FormatHandler.
 * New writes use the same version-tagged CBOR transport prefix as v1 writers;
 * reads distinguish the inner envelope schema and normalize legacy inputs.
 */

import { decodeCBOR } from "../cbor/index.js";
import { envelopeFromCBOR } from "../cbor/cbor-wire.js";
import { MajikSignatureSerializationError } from "../errors.js";
import { base64ToBytes, bytesToBase64 } from "../hash/index.js";
import { EMBEDDED_CBOR_PREFIX } from "./embedded-envelope-codec.js";


import { MajikSignatureEnvelopeV2 } from "../../protocol/v2/majik-signature-envelope-v2.js";
import { MultiSigEnvelope } from "../../protocol/v1/types.js";

const STRICT_BASE64 =
  /^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/;

function isRecord(value: unknown): value is Record<string, unknown> {
  return (
    value !== null &&
    typeof value === "object" &&
    !Array.isArray(value) &&
    !(value instanceof Uint8Array)
  );
}

function legacyEnvelope(input: unknown): MajikSignatureEnvelopeV2 {
  if (!isRecord(input)) {
    throw new MajikSignatureSerializationError(
      "Legacy embedded signature payload must be a JSON object",
    );
  }

  if (input.version === 1 && typeof input.edSignature === "string") {
    return MajikSignatureEnvelopeV2.fromLegacyJSON({
      version: 1,
      signatures: [input as unknown as MultiSigEnvelope["signatures"][number]],
    });
  }

  return MajikSignatureEnvelopeV2.fromLegacyJSON(input as unknown as MultiSigEnvelope);
}

/** Serialize a v2 envelope as the CBOR transport string embedded in files. */
export function serializeEmbeddedEnvelopeV2(
  envelope: MajikSignatureEnvelopeV2,
): string {
  const cbor = envelope.toCBOR();
  if (cbor.byteLength === 0) {
    throw new MajikSignatureSerializationError(
      "Cannot embed an empty v2 CBOR envelope payload",
    );
  }
  return `${EMBEDDED_CBOR_PREFIX}${bytesToBase64(cbor)}`;
}

/**
 * Parse an embedded payload into the v2 envelope runtime model.
 *
 * Legacy unprefixed JSON and prefixed CBOR v1 schema envelopes are normalized
 * through their dedicated migration path. Malformed prefixed CBOR is never
 * retried as JSON.
 */
export function parseEmbeddedEnvelopeV2(
  payload: string,
): MajikSignatureEnvelopeV2 {
  if (typeof payload !== "string" || payload.length === 0) {
    throw new MajikSignatureSerializationError(
      "Embedded envelope payload must be a non-empty string",
    );
  }

  if (!payload.startsWith(EMBEDDED_CBOR_PREFIX)) {
    let decoded: unknown;
    try {
      decoded = JSON.parse(payload);
    } catch (error) {
      throw new MajikSignatureSerializationError(
        "Embedded envelope payload is not valid JSON",
        error,
      );
    }
    if (isRecord(decoded) && decoded.version === 2) {
      return MajikSignatureEnvelopeV2.fromJSON(decoded);
    }
    return legacyEnvelope(decoded);
  }

  const encoded = payload.slice(EMBEDDED_CBOR_PREFIX.length);
  if (
    encoded.length === 0 ||
    encoded.length % 4 !== 0 ||
    !STRICT_BASE64.test(encoded)
  ) {
    throw new MajikSignatureSerializationError(
      "Malformed embedded CBOR envelope: invalid Base64 payload",
    );
  }

  let bytes: Uint8Array;
  try {
    bytes = base64ToBytes(encoded);
  } catch (error) {
    throw new MajikSignatureSerializationError(
      "Malformed embedded CBOR envelope: failed to decode Base64",
      error,
    );
  }

  if (bytesToBase64(bytes) !== encoded) {
    throw new MajikSignatureSerializationError(
      "Malformed embedded CBOR envelope: non-canonical Base64 encoding",
    );
  }

  let decoded: unknown;
  try {
    decoded = decodeCBOR(bytes);
  } catch (error) {
    throw new MajikSignatureSerializationError(
      "Malformed embedded CBOR envelope: invalid CBOR payload",
      error,
    );
  }

  if (isRecord(decoded) && decoded.version === 2) {
    return MajikSignatureEnvelopeV2.fromCBOR(bytes);
  }
  if (isRecord(decoded) && decoded.version === 1) {
    return MajikSignatureEnvelopeV2.fromLegacyJSON(envelopeFromCBOR(decoded));
  }

  throw new MajikSignatureSerializationError(
    "Unsupported embedded envelope schema version",
  );
}

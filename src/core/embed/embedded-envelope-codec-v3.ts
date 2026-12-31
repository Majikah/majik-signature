/**
 * Strict V3 embedded-envelope codec.
 *
 * V3 embeddings use the shared CBOR transport marker but require the inner
 * logical envelope version to be exactly 3 and the CBOR bytes to be in RFC 8949
 * deterministic form. Legacy V1/V2 artifacts must use their original parser.
 */
import { EMBEDDED_CBOR_PREFIX } from "./embedded-envelope-codec.js";
import { MAX_ENVELOPE_BYTES } from "../constants.js";
import { base64ToBytes, bytesToBase64 } from "../hash/index.js";
import { decodeDeterministicCBOR } from "../cbor/deterministic.js";
import { MajikSignatureEnvelopeV3 } from "../../protocol/v3/envelope.js";
import { MajikSignatureSerializationError } from "../errors.js";

const STRICT_BASE64 =
  /^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/;

/** Serialize a V3 envelope into the transport string stored by format adapters. */
export function serializeEmbeddedEnvelopeV3(envelope: MajikSignatureEnvelopeV3): string {
  if (!(envelope instanceof MajikSignatureEnvelopeV3)) {
    throw new TypeError("serializeEmbeddedEnvelopeV3 requires a V3 envelope");
  }
  const cbor = envelope.toCBOR();
  if (cbor.byteLength === 0 || cbor.byteLength > MAX_ENVELOPE_BYTES) {
    throw new RangeError("V3 embedded envelope is empty or exceeds the configured size limit");
  }
  return `${EMBEDDED_CBOR_PREFIX}${bytesToBase64(cbor)}`;
}

/** Parse only an explicit V3 deterministic-CBOR envelope. */
export function parseEmbeddedEnvelopeV3(payload: string): MajikSignatureEnvelopeV3 {
  if (typeof payload !== "string" || !payload.startsWith(EMBEDDED_CBOR_PREFIX)) {
    throw new MajikSignatureSerializationError(
      "Embedded payload is not an explicitly tagged V3 CBOR envelope",
    );
  }
  const encoded = payload.slice(EMBEDDED_CBOR_PREFIX.length);
  const maximumEncodedLength = Math.ceil(MAX_ENVELOPE_BYTES / 3) * 4;
  if (encoded.length === 0 || encoded.length > maximumEncodedLength ||
      encoded.length % 4 !== 0 || !STRICT_BASE64.test(encoded)) {
    throw new MajikSignatureSerializationError("Malformed V3 embedded envelope Base64");
  }
  let bytes: Uint8Array;
  try {
    bytes = base64ToBytes(encoded);
  } catch (error) {
    throw new MajikSignatureSerializationError("Unable to decode V3 embedded envelope Base64", error);
  }
  if (bytesToBase64(bytes) !== encoded || bytes.byteLength > MAX_ENVELOPE_BYTES) {
    throw new MajikSignatureSerializationError("V3 embedded envelope Base64 is non-canonical or oversized");
  }
  try {
    const decoded = decodeDeterministicCBOR(bytes);
    if (typeof decoded !== "object" || decoded === null ||
        Array.isArray(decoded) || !("version" in decoded) ||
        (decoded as { version?: unknown }).version !== 3) {
      throw new TypeError("Embedded CBOR does not declare logical protocol version 3");
    }
    return MajikSignatureEnvelopeV3.fromCBOR(bytes);
  } catch (error) {
    throw new MajikSignatureSerializationError("Malformed or unsupported V3 embedded envelope", error);
  }
}

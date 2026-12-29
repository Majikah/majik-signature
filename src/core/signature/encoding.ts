import type { KeyId as MajikKeyId } from "@majikah/majik-key";

const ECDSA_COORDINATE_BYTES: Readonly<Record<string, number>> = Object.freeze({
  "classic:ecdsa-p256": 32,
  "classic:ecdsa-p384": 48,
  "classic:ecdsa-p521": 66,
  "classic:ecdsa-secp256k1": 32,
  "classic:ecdsa-brainpool-p256r1": 32,
  "classic:ecdsa-brainpool-p384r1": 48,
  "classic:ecdsa-brainpool-p512r1": 64,
});

function concat(...parts: readonly Uint8Array[]): Uint8Array {
  const length = parts.reduce((total, part) => total + part.length, 0);
  const output = new Uint8Array(length);
  let offset = 0;
  for (const part of parts) {
    output.set(part, offset);
    offset += part.length;
  }
  return output;
}

function encodeLength(length: number): Uint8Array {
  if (!Number.isSafeInteger(length) || length < 0) {
    throw new RangeError("DER length must be a non-negative safe integer");
  }
  if (length < 0x80) return new Uint8Array([length]);
  const bytes: number[] = [];
  let remaining = length;
  while (remaining > 0) {
    bytes.unshift(remaining & 0xff);
    remaining = Math.floor(remaining / 256);
  }
  if (bytes.length > 2) throw new RangeError("ECDSA DER signature length is too large");
  return new Uint8Array([0x80 | bytes.length, ...bytes]);
}

function encodeTlv(tag: number, value: Uint8Array): Uint8Array {
  return concat(new Uint8Array([tag]), encodeLength(value.length), value);
}

function encodeInteger(value: Uint8Array): Uint8Array {
  let first = 0;
  while (first < value.length && value[first] === 0) first += 1;
  if (first === value.length) throw new TypeError("ECDSA signature integer cannot be zero");
  const significant = value.subarray(first);
  const body = (significant[0]! & 0x80) !== 0
    ? concat(new Uint8Array([0]), significant)
    : Uint8Array.from(significant);
  try {
    return encodeTlv(0x02, body);
  } finally {
    body.fill(0);
  }
}

/**
 * Convert fixed-width ECDSA r||s bytes into the ASN.1 DER Ecdsa-Sig-Value
 * representation used by X.509 and CMS. The input is not a DER signature.
 */
export function encodeEcdsaDerSignature(
  keyId: MajikKeyId | string,
  compactSignature: Uint8Array,
): Uint8Array {
  const coordinateBytes = ECDSA_COORDINATE_BYTES[keyId];
  if (!coordinateBytes) throw new TypeError("KeyId is not a registered ECDSA algorithm: " + keyId);
  if (!(compactSignature instanceof Uint8Array) || compactSignature.length !== coordinateBytes * 2) {
    throw new TypeError("Compact ECDSA signature must contain exactly " + (coordinateBytes * 2) + " bytes");
  }
  const r = encodeInteger(compactSignature.subarray(0, coordinateBytes));
  const s = encodeInteger(compactSignature.subarray(coordinateBytes));
  const body = concat(r, s);
  try {
    return encodeTlv(0x30, body);
  } finally {
    r.fill(0);
    s.fill(0);
    body.fill(0);
  }
}

interface DerLength {
  readonly length: number;
  readonly next: number;
}

function readLength(bytes: Uint8Array, offset: number): DerLength {
  if (offset >= bytes.length) throw new TypeError("Truncated DER length");
  const first = bytes[offset]!;
  if ((first & 0x80) === 0) return { length: first, next: offset + 1 };
  const count = first & 0x7f;
  if (count === 0 || count > 2 || offset + 1 + count > bytes.length) {
    throw new TypeError("Invalid DER length");
  }
  if (bytes[offset + 1] === 0) throw new TypeError("Non-canonical DER length");
  let length = 0;
  for (let i = 0; i < count; i += 1) length = length * 256 + bytes[offset + 1 + i]!;
  if (length < 0x80) throw new TypeError("Non-canonical DER long-form length");
  return { length, next: offset + 1 + count };
}

function readInteger(
  bytes: Uint8Array,
  offset: number,
  coordinateBytes: number,
): { readonly value: Uint8Array; readonly next: number } {
  if (offset >= bytes.length || bytes[offset] !== 0x02) {
    throw new TypeError("ECDSA DER signature must contain two INTEGER values");
  }
  const length = readLength(bytes, offset + 1);
  const start = length.next;
  const end = start + length.length;
  if (length.length < 1 || end > bytes.length || length.length > coordinateBytes + 1) {
    throw new TypeError("Invalid ECDSA DER INTEGER length");
  }
  const integer = bytes.subarray(start, end);
  if ((integer[0]! & 0x80) !== 0) throw new TypeError("ECDSA DER INTEGER must be non-negative");
  if (integer.length > 1 && integer[0] === 0 && (integer[1]! & 0x80) === 0) {
    throw new TypeError("ECDSA DER INTEGER has unnecessary sign padding");
  }
  if (integer.length === coordinateBytes + 1 && integer[0] !== 0) {
    throw new TypeError("ECDSA DER INTEGER exceeds the curve width");
  }
  const significant = integer[0] === 0 ? integer.subarray(1) : integer;
  if (significant.length === 0 || significant.length > coordinateBytes ||
      significant.every((byte) => byte === 0)) {
    throw new TypeError("ECDSA DER INTEGER is zero or out of range");
  }
  const output = new Uint8Array(coordinateBytes);
  output.set(significant, coordinateBytes - significant.length);
  return { value: output, next: end };
}

/**
 * Strictly decode ASN.1 DER Ecdsa-Sig-Value into fixed-width r||s bytes.
 * Rejects indefinite/non-minimal lengths, negative or zero integers, and
 * trailing data. Scalar range is checked by the signature verifier.
 */
export function decodeEcdsaDerSignature(
  keyId: MajikKeyId | string,
  derSignature: Uint8Array,
): Uint8Array {
  const coordinateBytes = ECDSA_COORDINATE_BYTES[keyId];
  if (!coordinateBytes) throw new TypeError("KeyId is not a registered ECDSA algorithm: " + keyId);
  if (!(derSignature instanceof Uint8Array) || derSignature.length < 8 ||
      derSignature.length > (coordinateBytes * 2 + 12) || derSignature[0] !== 0x30) {
    throw new TypeError("Invalid ECDSA DER signature");
  }
  const sequenceLength = readLength(derSignature, 1);
  if (sequenceLength.next + sequenceLength.length !== derSignature.length) {
    throw new TypeError("ECDSA DER signature has invalid sequence length or trailing data");
  }
  const r = readInteger(derSignature, sequenceLength.next, coordinateBytes);
  const s = readInteger(derSignature, r.next, coordinateBytes);
  if (s.next !== derSignature.length) {
    r.value.fill(0);
    s.value.fill(0);
    throw new TypeError("ECDSA DER signature must contain exactly two INTEGER values");
  }
  const output = concat(r.value, s.value);
  r.value.fill(0);
  s.value.fill(0);
  return output;
}

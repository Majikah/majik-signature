/**
 * RFC 8949 core deterministic CBOR for cryptographic V3 payloads.
 *
 * Supported values are deliberately limited to null, booleans, safe integers,
 * UTF-8 strings, byte strings, dense arrays, and plain string-keyed records.
 * Floating point, tags, indefinite-length items, accessors, and custom classes
 * are rejected rather than being assigned an application-specific meaning.
 */
import { decodeCBOR } from "./cbor.js";
import { MAX_CBOR_INPUT_BYTES } from "../constants.js";
import { isDenseDataArray, isPlainDataRecord } from "../security/untrusted-input.js";

const MAX_DEPTH = 32;
const MAX_NODES = 100_000;

function concatenate(parts: readonly Uint8Array[]): Uint8Array {
  const length = parts.reduce((sum, part) => sum + part.byteLength, 0);
  if (length > MAX_CBOR_INPUT_BYTES) {
    throw new TypeError(`Deterministic CBOR exceeds ${MAX_CBOR_INPUT_BYTES} bytes`);
  }
  const output = new Uint8Array(length);
  let offset = 0;
  for (const part of parts) {
    output.set(part, offset);
    offset += part.byteLength;
  }
  return output;
}

function head(major: number, value: number | bigint): Uint8Array {
  const n = typeof value === "bigint" ? value : BigInt(value);
  if (n < 0n || n > 0xffffffffffffffffn) {
    throw new TypeError("CBOR length/integer is outside the uint64 range");
  }
  if (n < 24n) return Uint8Array.of((major << 5) | Number(n));
  if (n <= 0xffn) return Uint8Array.of((major << 5) | 24, Number(n));
  if (n <= 0xffffn) {
    return Uint8Array.of((major << 5) | 25, Number(n >> 8n), Number(n & 0xffn));
  }
  if (n <= 0xffffffffn) {
    return Uint8Array.of(
      (major << 5) | 26,
      Number((n >> 24n) & 0xffn),
      Number((n >> 16n) & 0xffn),
      Number((n >> 8n) & 0xffn),
      Number(n & 0xffn),
    );
  }
  const out = new Uint8Array(9);
  out[0] = (major << 5) | 27;
  for (let i = 0; i < 8; i++) {
    out[i + 1] = Number((n >> BigInt(56 - i * 8)) & 0xffn);
  }
  return out;
}

function encodeUtf8Strict(value: string): Uint8Array {
  for (let index = 0; index < value.length; index++) {
    const code = value.charCodeAt(index);
    if (code >= 0xd800 && code <= 0xdbff) {
      if (index + 1 >= value.length) {
        throw new TypeError("Deterministic CBOR text must not contain an unpaired high surrogate");
      }
      const next = value.charCodeAt(index + 1);
      if (next < 0xdc00 || next > 0xdfff) {
        throw new TypeError("Deterministic CBOR text must not contain an unpaired high surrogate");
      }
      index++;
    } else if (code >= 0xdc00 && code <= 0xdfff) {
      throw new TypeError("Deterministic CBOR text must not contain an unpaired low surrogate");
    }
  }
  return new TextEncoder().encode(value);
}

function compareCanonicalKeys(left: Uint8Array, right: Uint8Array): number {
  if (left.byteLength !== right.byteLength) return left.byteLength - right.byteLength;
  for (let i = 0; i < left.byteLength; i++) {
    if (left[i] !== right[i]) return left[i] - right[i];
  }
  return 0;
}

function encodeValue(
  value: unknown,
  depth: number,
  state: { nodes: number },
): Uint8Array {
  if (depth > MAX_DEPTH) throw new TypeError("Deterministic CBOR nesting limit exceeded");
  state.nodes++;
  if (state.nodes > MAX_NODES) throw new TypeError("Deterministic CBOR item-count limit exceeded");

  if (value === null) return Uint8Array.of(0xf6);
  if (value === false) return Uint8Array.of(0xf4);
  if (value === true) return Uint8Array.of(0xf5);

  if (typeof value === "number") {
    if (!Number.isSafeInteger(value) || Object.is(value, -0)) {
      throw new TypeError("Deterministic CBOR accepts safe integers only; floating point is prohibited");
    }
    return value >= 0
      ? head(0, value)
      : head(1, BigInt(-1 - value));
  }

  if (typeof value === "string") {
    const bytes = encodeUtf8Strict(value);
    return concatenate([head(3, bytes.byteLength), bytes]);
  }

  if (value instanceof Uint8Array) {
    const bytes = Uint8Array.from(value);
    return concatenate([head(2, bytes.byteLength), bytes]);
  }

  if (Array.isArray(value)) {
    if (!isDenseDataArray(value, MAX_NODES)) {
      throw new TypeError("Deterministic CBOR arrays must be dense ordinary data arrays");
    }
    const encoded = value.map((entry) => encodeValue(entry, depth + 1, state));
    return concatenate([head(4, encoded.length), ...encoded]);
  }

  if (isPlainDataRecord(value)) {
    const entries = Object.keys(value).map((key) => {
      const encodedKey = encodeValue(key, depth + 1, state);
      const encodedValue = encodeValue(value[key], depth + 1, state);
      return { encodedKey, encodedValue };
    });
    entries.sort((a, b) => compareCanonicalKeys(a.encodedKey, b.encodedKey));
    for (let i = 1; i < entries.length; i++) {
      if (compareCanonicalKeys(entries[i - 1].encodedKey, entries[i].encodedKey) === 0) {
        throw new TypeError("Deterministic CBOR maps must not contain duplicate encoded keys");
      }
    }
    return concatenate([
      head(5, entries.length),
      ...entries.flatMap((entry) => [entry.encodedKey, entry.encodedValue]),
    ]);
  }

  throw new TypeError("Unsupported value in deterministic CBOR; use plain records and protocol primitives");
}

/** Encode one value using RFC 8949 core deterministic CBOR ordering and shortest forms. */
export function encodeDeterministicCBOR(value: unknown): Uint8Array {
  return encodeValue(value, 0, { nodes: 0 });
}

function normalizeDecodedValue(
  value: unknown,
  depth: number,
  state: { nodes: number },
): unknown {
  if (depth > MAX_DEPTH) {
    throw new TypeError("Deterministic CBOR nesting limit exceeded");
  }
  state.nodes++;
  if (state.nodes > MAX_NODES) {
    throw new TypeError("Deterministic CBOR item-count limit exceeded");
  }

  if (typeof value === "bigint") {
    if (
      value < BigInt(Number.MIN_SAFE_INTEGER) ||
      value > BigInt(Number.MAX_SAFE_INTEGER)
    ) {
      throw new TypeError("Deterministic CBOR integer exceeds JavaScript's safe-integer range");
    }
    return Number(value);
  }

  if (
    value === null ||
    typeof value === "boolean" ||
    typeof value === "number" ||
    typeof value === "string"
  ) {
    return value;
  }

  if (value instanceof Uint8Array) {
    return Uint8Array.from(value);
  }

  if (Array.isArray(value)) {
    if (!isDenseDataArray(value, MAX_NODES)) {
      throw new TypeError("Decoded deterministic CBOR arrays must be dense");
    }
    return value.map((entry) => normalizeDecodedValue(entry, depth + 1, state));
  }

  if (isPlainDataRecord(value)) {
    const normalized = Object.create(null) as Record<string, unknown>;
    for (const key of Object.keys(value)) {
      Object.defineProperty(normalized, key, {
        value: normalizeDecodedValue(value[key], depth + 1, state),
        enumerable: true,
        writable: true,
        configurable: true,
      });
    }
    return normalized;
  }

  throw new TypeError("Unsupported decoded value in deterministic CBOR");
}

/**
 * Decode one CBOR document and reject it unless its bytes are already in the
 * V3 deterministic representation. This detects non-shortest integers,
 * reordered map keys, indefinite forms, duplicate keys and trailing items.
 */
export function decodeDeterministicCBOR(input: Uint8Array | ArrayBuffer): unknown {
  const bytes = input instanceof Uint8Array ? Uint8Array.from(input) : new Uint8Array(input);
  if (bytes.byteLength > MAX_CBOR_INPUT_BYTES) {
    throw new TypeError(`Deterministic CBOR input exceeds ${MAX_CBOR_INPUT_BYTES} bytes`);
  }
  const decoded = decodeCBOR(bytes);
  const value = normalizeDecodedValue(decoded, 0, { nodes: 0 });
  const canonical = encodeDeterministicCBOR(value);
  if (canonical.byteLength !== bytes.byteLength) {
    throw new TypeError("CBOR document is not in deterministic V3 form");
  }
  for (let i = 0; i < bytes.byteLength; i++) {
    if (canonical[i] !== bytes[i]) {
      throw new TypeError("CBOR document is not in deterministic V3 form");
    }
  }
  return value;
}

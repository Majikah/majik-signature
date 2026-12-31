import { describe, expect, it } from "vitest";
import { decodeDeterministicCBOR, encodeDeterministicCBOR } from "../src/core/cbor/deterministic.js";

describe("V3 deterministic CBOR", () => {
  it("encodes maps independently of insertion order", () => {
    const left = encodeDeterministicCBOR({ longer: 2, a: 1, bytes: new Uint8Array([1, 2]) });
    const right = encodeDeterministicCBOR({ bytes: new Uint8Array([1, 2]), a: 1, longer: 2 });
    expect(left).toEqual(right);
    expect(decodeDeterministicCBOR(left)).toEqual({
      a: 1,
      bytes: new Uint8Array([1, 2]),
      longer: 2,
    });
  });

  it("uses shortest integer and length encodings", () => {
    expect(encodeDeterministicCBOR(23)).toEqual(Uint8Array.of(0x17));
    expect(encodeDeterministicCBOR(24)).toEqual(Uint8Array.of(0x18, 0x18));
    expect(() => decodeDeterministicCBOR(Uint8Array.of(0x18, 0x17))).toThrow(/deterministic/i);
  });

  it("rejects floats, sparse arrays, accessors, and custom objects", () => {
    expect(() => encodeDeterministicCBOR(1.5)).toThrow(/safe integers/i);
    const sparse = new Array(2);
    expect(() => encodeDeterministicCBOR(sparse)).toThrow(/dense/i);
    const accessor = Object.defineProperty({}, "value", { enumerable: true, get: () => 1 });
    expect(() => encodeDeterministicCBOR(accessor)).toThrow(/Unsupported/i);
    expect(() => encodeDeterministicCBOR(new Date())).toThrow(/Unsupported/i);
    expect(() => encodeDeterministicCBOR(String.fromCharCode(0xd800))).toThrow(/unpaired/i);
    expect(() => encodeDeterministicCBOR(String.fromCharCode(0xdc00))).toThrow(/unpaired/i);
  });

  it("rejects non-deterministic map order and trailing CBOR documents", () => {
    const nonCanonicalMap = Uint8Array.of(
      0xa2, 0x61, 0x62, 0x01, 0x61, 0x61, 0x02,
    );
    expect(() => decodeDeterministicCBOR(nonCanonicalMap)).toThrow(/deterministic/i);
    expect(() => decodeDeterministicCBOR(Uint8Array.of(0x01, 0x02))).toThrow();
  });

  it("supports only safe signed integers and stable byte-string copies", () => {
    const value = { min: Number.MIN_SAFE_INTEGER, max: Number.MAX_SAFE_INTEGER, data: new Uint8Array([9]) };
    const encoded = encodeDeterministicCBOR(value);
    const decoded = decodeDeterministicCBOR(encoded) as { data: Uint8Array };
    decoded.data[0] = 1;
    expect((decodeDeterministicCBOR(encoded) as { data: Uint8Array }).data[0]).toBe(9);
  });
});

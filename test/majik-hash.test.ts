import { describe, expect, it } from "vitest";
import {
  HASH_ALGORITHM_ID,
  MajikHash,
} from "../src/core/majik-hash";

describe("MajikHash", () => {
  it("computes SHA-256 and emits canonical lowercase-hex JSON", () => {
    const hash = MajikHash.digest("abc");

    expect(hash.alg).toBe(HASH_ALGORITHM_ID.SHA_256);
    expect(hash.algorithm).toBe("SHA-256");
    expect(hash.byteLength).toBe(32);
    expect(hash.toHex()).toBe(
      "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
    );
    expect(hash.toJSON()).toEqual({
      alg: "hash:sha-256",
      hash: "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
    });
  });

  it("supports SHA3-512 through the same registry", () => {
    const hash = MajikHash.digest("abc", HASH_ALGORITHM_ID.SHA3_512);
    expect(hash.byteLength).toBe(64);
    expect(hash.toHex()).toBe(
      "b751850b1a57168a5693cd924b6b096e08f621827444f70d884f5d0240d2712e10e116e9192af3c91a7ec57647e3934057340b4cf408d5a56592f8274eec53f0",
    );
  });

  it("round-trips canonical JSON and CBOR-native byte strings", () => {
    const original = MajikHash.digest(
      new Uint8Array([0, 1, 2, 3, 254, 255]),
      HASH_ALGORITHM_ID.SHA3_512,
    );

    expect(MajikHash.fromJSON(original.toJSON()).equals(original)).toBe(true);
    const cbor = original.toCBOR();
    expect(cbor.hash).toBeInstanceOf(Uint8Array);
    expect(MajikHash.fromCBOR(cbor).equals(original)).toBe(true);
  });

  it("exposes Base64 only through an explicit compatibility representation", () => {
    const original = MajikHash.digest("legacy");
    const jsonBase64 = original.toJSONBase64();

    expect(jsonBase64.hash).toBe(original.toBase64());
    expect(MajikHash.fromBase64(jsonBase64.hash, jsonBase64.alg).equals(original))
      .toBe(true);
    expect(
      MajikHash.fromLegacyBase64(
        original.toBase64(),
        HASH_ALGORITHM_ID.SHA_256,
      ).equals(original),
    ).toBe(true);
  });

  it("normalizes legacy uppercase and 0x-prefixed hexadecimal", () => {
    const original = MajikHash.digest("legacy");
    const legacy = `0x${original.toHex().toUpperCase()}`;

    expect(
      MajikHash.fromLegacyHex(legacy, HASH_ALGORITHM_ID.SHA_256).toJSON(),
    ).toEqual(original.toJSON());
  });

  it("requires explicit algorithm and encoding for legacy input", () => {
    expect(() => MajikHash.fromJSON({ alg: "SHA-256", hash: "00" })).toThrow();
    expect(() =>
      MajikHash.fromHex("00", HASH_ALGORITHM_ID.SHA_256),
    ).toThrow();
    expect(() =>
      MajikHash.fromLegacy("00", {
        alg: HASH_ALGORITHM_ID.SHA_256,
        encoding: "base64",
      }),
    ).toThrow();
  });

  it("does not expose mutable internal digest bytes", () => {
    const hash = MajikHash.digest("immutable");
    const exposed = hash.toBytes();
    exposed.fill(0);
    expect(hash.equals(MajikHash.digest("immutable"))).toBe(true);
  });

  it("supports incremental hashing and prevents use after finalization", () => {
    const writer = MajikHash.createWriter(HASH_ALGORITHM_ID.SHA3_512);
    writer.update(new TextEncoder().encode("a"));
    writer.update(new TextEncoder().encode("bc"));
    const streamed = writer.digest();

    expect(streamed.equals(
      MajikHash.digest("abc", HASH_ALGORITHM_ID.SHA3_512),
    )).toBe(true);
    expect(() => writer.update(new Uint8Array([1]))).toThrow();
    expect(() => writer.digest()).toThrow();
  });

  it("rejects unknown algorithms and non-canonical JSON", () => {
    expect(() => MajikHash.digest("abc", "hash:unknown" as never)).toThrow();
    expect(() =>
      MajikHash.fromJSON({
        alg: HASH_ALGORITHM_ID.SHA_256,
        hash: "BA7816BF8F01CFEA414140DE5DAE2223B00361A396177A9CB410FF61F20015AD",
      }),
    ).toThrow();
  });
});

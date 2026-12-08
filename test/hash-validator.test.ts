import { describe, expect, it } from "vitest";
import {
  HASH_ALGORITHM_ID,
  HashValidator,
  MajikHash,
} from "../src/core/hash/index.js";

describe("HashValidator", () => {
  it("accepts registered namespaced algorithms and rejects unknown IDs", () => {
    expect(HashValidator.getHandler(HASH_ALGORITHM_ID.SHA_256).digestLengthBytes).toBe(32);
    expect(() => HashValidator.getHandler("SHA-256")).toThrow(/unsupported hash algorithm/i);
    expect(() => HashValidator.getHandler("signature:ed25519")).toThrow(/unsupported hash algorithm/i);
  });

  it("checks raw digest lengths against the selected algorithm", () => {
    expect(() => HashValidator.validateBytes(new Uint8Array(32), HASH_ALGORITHM_ID.SHA_256)).not.toThrow();
    expect(() => HashValidator.validateBytes(new Uint8Array(48), HASH_ALGORITHM_ID.SHA_256)).toThrow(/32 bytes/i);
    expect(() => HashValidator.validateBytes(new Uint8Array(32), HASH_ALGORITHM_ID.SHA_512)).toThrow(/64 bytes/i);
  });

  it("validates canonical v2 JSON and CBOR digest representations", () => {
    const hash = MajikHash.digest("hash validator", HASH_ALGORITHM_ID.SHA3_512);
    expect(HashValidator.parseJSON(hash.toJSON()).bytes).toEqual(hash.toBytes());
    expect(HashValidator.parseCBOR(hash.toCBOR()).bytes).toEqual(hash.toBytes());

    expect(() => HashValidator.parseJSON({
      alg: HASH_ALGORITHM_ID.SHA_256,
      hash: "ab".repeat(31),
    })).toThrow(/64 hexadecimal characters/i);
    expect(() => HashValidator.parseJSON({
      alg: HASH_ALGORITHM_ID.SHA_256,
      hash: "AB".repeat(32),
    })).toThrow(/64 hexadecimal characters/i);
    expect(() => HashValidator.parseJSON({
      alg: "SHA-256",
      hash: "ab".repeat(32),
    })).toThrow(/unsupported hash algorithm/i);
    expect(() => HashValidator.parseCBOR({
      alg: HASH_ALGORITHM_ID.SHA3_512,
      hash: new Uint8Array(32),
    })).toThrow(/64 bytes/i);
  });

  it("validates legacy Base64 digests and verifies that a digest matches content", () => {
    const content = "digest and namespace must agree";
    const hash = MajikHash.digest(content, HASH_ALGORITHM_ID.SHA_384);
    expect(HashValidator.validateBase64(
      hash.toBase64(),
      HASH_ALGORITHM_ID.SHA_384,
      "legacyHash",
    )).toEqual(hash.toBytes());
    expect(HashValidator.verify(content, hash.toJSON())).toBe(true);
    expect(HashValidator.verify("different content", hash.toJSON())).toBe(false);
    expect(HashValidator.matchesBase64(
      hash.toBytes(),
      HASH_ALGORITHM_ID.SHA_384,
      hash.toBase64(),
    )).toBe(true);
    expect(() => HashValidator.validateBase64(
      hash.toBase64(),
      HASH_ALGORITHM_ID.SHA_256,
    )).toThrow(/32 bytes/i);
  });
});

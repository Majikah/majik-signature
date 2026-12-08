import { describe, expect, it } from "vitest";
import { hashSource } from "../src/core/streaming/sha256-stream.js";
import {
  HASH_ALGORITHM_ID,
  MajikHash,
} from "../src/core/hash/index.js";

async function* split(bytes: Uint8Array): AsyncGenerator<Uint8Array> {
  yield bytes.subarray(0, 1);
  yield bytes.subarray(1, 3);
  yield bytes.subarray(3);
}

describe("algorithm-agile streaming hashes", () => {
  it("returns the selected MajikHash for incremental SHA3-512 input", async () => {
    const input = new TextEncoder().encode("streamed hash agility");
    const result = await hashSource(split(input), {
      algorithm: HASH_ALGORITHM_ID.SHA3_512,
    });

    expect(result.hash).toBeInstanceOf(MajikHash);
    expect(result.hash?.alg).toBe(HASH_ALGORITHM_ID.SHA3_512);
    expect(result.hash?.equals(
      MajikHash.digest(input, HASH_ALGORITHM_ID.SHA3_512),
    )).toBe(true);
    expect(result.digest).toEqual(result.hash?.toBytes());
    expect(result.bytesProcessed).toBe(input.byteLength);
  });

  it("keeps the legacy result shape when no algorithm is supplied", async () => {
    const input = new TextEncoder().encode("legacy stream");
    const result = await hashSource(split(input));

    expect(result.hash).toBeUndefined();
    expect(result.digest).toEqual(
      MajikHash.digest(input, HASH_ALGORITHM_ID.SHA_256).toBytes(),
    );
  });
});

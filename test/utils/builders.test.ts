import { beforeAll, describe, expect, it } from "vitest";
import type { MajikKey } from "@majikah/majik-key";
import { getTestKey } from "../helpers/crypto.js";
import { HASH_ALGORITHM_ID } from "../../src/core/hash/index.js";
import { MajikSignatureRecordV2 } from "../../src/protocol/v2/signature.js";
import { MajikSignatureEnvelopeV2 } from "../../src/protocol/v2/envelope.js";
import { MajikSignatureMapV2 } from "../../src/protocol/v2/mjksmap.js";
import {
  createMjksMapEntryV2,
  createMjksMapV2,
} from "../../src/utils/mjksmap.js";

const CREATED_AT = "2026-12-08T12:00:00.000Z";

describe("MJKSMAP V2 construction utilities", () => {
  let key: MajikKey;

  beforeAll(async () => {
    key = await getTestKey();
  }, 120000);

  it("creates and validates an entry by hashing the original content", async () => {
    const content = new TextEncoder().encode("manifest entry builder");
    const signature = await MajikSignatureRecordV2.sign(content, key, {
      hashAlgorithm: HASH_ALGORITHM_ID.SHA3_512,
    });
    const envelope = MajikSignatureEnvelopeV2.empty().withSignature(signature);

    const entry = await createMjksMapEntryV2({
      path: "docs/report.txt",
      content,
      envelope,
    });

    expect(entry.path).toBe("docs/report.txt");
    expect(entry.contentHash).toEqual(signature.contentHash.toJSON());
    expect(entry.size).toBe(content.byteLength);
    expect(entry.envelope.version).toBe(2);
  });

  it("supports Blob metadata and bounded-memory AsyncIterable sources", async () => {
    const bytes = new TextEncoder().encode("streamed manifest content");
    const signature = await MajikSignatureRecordV2.sign(bytes, key);
    const envelope = MajikSignatureEnvelopeV2.empty().withSignature(signature);
    const blob = new Blob([bytes as BlobPart], { type: "text/plain" });

    const fromBlob = await createMjksMapEntryV2({
      path: "blob.txt",
      content: blob,
      envelope,
    });
    expect(fromBlob.size).toBe(bytes.byteLength);
    expect(fromBlob.mimeType).toBe("text/plain");

    async function* source() {
      yield bytes.subarray(0, 5);
      yield bytes.subarray(5, 13);
      yield bytes.subarray(13);
    }
    const fromStream = await createMjksMapEntryV2({
      path: "stream.txt",
      content: source(),
      envelope,
      size: bytes.byteLength,
      hashOptions: { chunkSize: 65_536, maxBytes: 1024 },
    });
    expect(fromStream.contentHash).toEqual(signature.contentHash.toJSON());
    expect(fromStream.size).toBe(bytes.byteLength);
  });

  it("rejects mismatched content, unsafe paths, and incorrect size assertions", async () => {
    const content = new TextEncoder().encode("signed content");
    const signature = await MajikSignatureRecordV2.sign(content, key);
    const envelope = MajikSignatureEnvelopeV2.empty().withSignature(signature);

    await expect(
      createMjksMapEntryV2({
        path: "file.txt",
        content: new TextEncoder().encode("different content"),
        envelope,
      }),
    ).rejects.toThrow(/does not match/i);

    await expect(
      createMjksMapEntryV2({
        path: "../escape.txt",
        content,
        envelope,
      }),
    ).rejects.toThrow(/safe.*relative path/i);

    await expect(
      createMjksMapEntryV2({
        path: "file.txt",
        content,
        envelope,
        size: content.byteLength + 1,
      }),
    ).rejects.toThrow(/matching the source length/i);
  });

  it("builds an immutable manifest and derives its root integrity hash", async () => {
    const content = new TextEncoder().encode("manifest builder");
    const signature = await MajikSignatureRecordV2.sign(content, key);
    const envelope = MajikSignatureEnvelopeV2.empty().withSignature(signature);
    const first = await createMjksMapEntryV2({
      path: "one.txt",
      content,
      envelope,
    });
    const second = { ...first, path: "two.txt" };

    const map = createMjksMapV2({
      createdAt: CREATED_AT,
      entries: [first, second],
    });

    expect(map).toBeInstanceOf(MajikSignatureMapV2);
    expect(map.size).toBe(2);
    expect(map.hash.alg).toBe(HASH_ALGORITHM_ID.SHA3_512);
    expect(map.hash.hash).toMatch(/^[0-9a-f]{128}$/);
    expect(map.resolve("one.txt", content).hashMatches).toBe(true);

    expect(() =>
      createMjksMapV2({
        createdAt: CREATED_AT,
        entries: [first, first],
      }),
    ).toThrow(/duplicate/i);
  });
});

import { beforeAll, describe, expect, it } from "vitest";
import type { MajikKey } from "@majikah/majik-key";
import { getTestKey } from "./helpers/crypto.js";
import { MajikSignature } from "../src/majik-signature.js";

import { MajikSignatureMapV2 } from "../src/protocol/v2/mjksmap.js";
import { MajikSignatureV2 } from "../src/protocol/v2/handler.js";
import { MajikSignatureEnvelopeV2 } from "../src/protocol/v2/envelope.js";

import {
  bytesToBase64,
  hashContent,
  MajikHash,
  HASH_ALGORITHM_ID,
} from "../src/core/hash/index.js";
import { MJKSMAP_MAGIC_LEN, MJKSMAP_HEADER_LEN } from "../src/core/constants.js";
import { decodeCBOR } from "../src/core/cbor/cbor.js";
import type {
  MjksMapV2HashPayload,
  MjksMapV2JSON,
  MjksMapV2LegacyJSON,
} from "../src/protocol/v2/mjksmap.js";
import {
  MajikSignatureEnvelope,
  MajikSignatureMap,
} from "../src/protocol/v1/index.js";

const CREATED_AT = "2026-12-07T12:00:00.000Z";

function sortKeysDeep(value: unknown): unknown {
  if (Array.isArray(value)) return value.map(sortKeysDeep);
  if (value !== null && typeof value === "object" && !(value instanceof Uint8Array)) {
    const record = value as Record<string, unknown>;
    return Object.fromEntries(
      Object.keys(record)
        .sort()
        .map((key) => [key, sortKeysDeep(record[key])]),
    );
  }
  return value;
}

describe("MajikSignatureMapV2", () => {
  let key: MajikKey;

  beforeAll(async () => {
    key = await getTestKey();
  }, 120000);

  it("stores typed content hashes and algorithm-agile v2 envelopes", async () => {
    const bytes = new TextEncoder().encode("v2 map entry");
    const signature = await MajikSignatureV2.sign(bytes, key, {
      hashAlgorithm: HASH_ALGORITHM_ID.SHA3_512,
    });
    const envelope = MajikSignatureEnvelopeV2.empty().withSignature(signature);

    const map = MajikSignatureMapV2.empty(CREATED_AT).withEntry({
      path: "docs/readme.txt",
      contentHash: signature.contentHash.toJSON(),
      size: bytes.byteLength,
      mimeType: "text/plain",
      envelope: envelope.toJSON(),
    });

    expect(map.version).toBe(2);
    expect(map.entries[0].contentHash.alg).toBe(HASH_ALGORITHM_ID.SHA3_512);
    expect(map.entries[0].envelope.version).toBe(2);
    expect(map.resolve("docs/readme.txt", bytes).hashMatches).toBe(true);
    expect(
      map.resolve("docs/readme.txt", new TextEncoder().encode("tampered"))
        .hashMatches,
    ).toBe(false);
    expect(map.findByHash(signature.contentHash)[0].path).toBe(
      "docs/readme.txt",
    );
  });

  it("round-trips schema-v2 JSON and MJKSMAP v2 CBOR containers", async () => {
    const bytes = new TextEncoder().encode("round trip map");
    const signature = await MajikSignatureV2.sign(bytes, key);
    const envelope = MajikSignatureEnvelopeV2.empty().withSignature(signature);
    const map = MajikSignatureMapV2.empty(CREATED_AT).withEntry({
      path: "file.bin",
      contentHash: signature.contentHash.toJSON(),
      envelope: envelope.toJSON(),
    });

    const json = MajikSignatureMapV2.fromJSON(map.toJSON());
    expect(json.getByPath("file.bin")?.contentHash).toEqual(
      signature.contentHash.toJSON(),
    );
    expect(json.hash.alg).toBe(HASH_ALGORITHM_ID.SHA3_512);
    expect(json.hash.hash).toHaveLength(128);
    expect(json.hash).toEqual(map.hash);

    const payload = map.toMJKSMAPBytes();
    expect(payload[MJKSMAP_MAGIC_LEN]).toBe(2);
    const cborManifest = decodeCBOR(
      payload.subarray(MJKSMAP_HEADER_LEN),
    ) as Record<string, unknown>;
    expect(MajikHash.fromCBOR(cborManifest.hash).equals(map.hashValue)).toBe(true);
    const parsed = await MajikSignatureMapV2.fromMJKSMAP(payload);
    expect(parsed.version).toBe(2);
    expect(parsed.resolve("file.bin", bytes).hashMatches).toBe(true);
    expect(parsed.entries[0].envelope.signatures[0].payloadVersion).toBe(2);

    const blobParsed = await MajikSignatureMapV2.fromMJKSMAP(map.toMJKSMAP());
    expect(blobParsed.size).toBe(1);
    expect(blobParsed.hash).toEqual(map.hash);
  });

  it("normalizes legacy MJKSMAP schema-v1 CBOR and v1 signatures into the v2 runtime", async () => {
    const bytes = new TextEncoder().encode("legacy map entry");
    const legacySignature = await MajikSignature.v1.sign(bytes, key);
    const legacyEnvelope = MajikSignatureEnvelope.empty()
      .withSignature(legacySignature.toJSON())
      .toJSON();

    const legacyMap = MajikSignatureMap.fromJSON({
      version: 1,
      createdAt: CREATED_AT,
      entries: [
        {
          path: "legacy/file.txt",
          contentHash: bytesToBase64(hashContent(bytes)),
          envelope: legacyEnvelope,
        },
      ],
    });

    const migrated = await MajikSignatureMapV2.fromMJKSMAP(
      legacyMap.toMJKSMAPBytes(),
    );
    expect(migrated.version).toBe(2);
    expect(migrated.entries[0].contentHash.alg).toBe(HASH_ALGORITHM_ID.SHA_256);
    expect(migrated.entries[0].envelope.version).toBe(2);
    expect(migrated.entries[0].envelope.signatures[0].payloadVersion).toBe(1);
    expect(migrated.resolve("legacy/file.txt", bytes).hashMatches).toBe(true);
  });

  it("supports immutable path replacement and rejects traversal or duplicate JSON paths", async () => {
    const signatureHash = MajikHash.digest("map");
    const signature = await MajikSignatureV2.sign("map duplicate test", key);
    const validEnvelope = MajikSignatureEnvelopeV2.empty()
      .withSignature(signature)
      .toJSON();
    // Entries in a v2 map must contain a signature envelope.
    expect(() =>
      MajikSignatureMapV2.empty(CREATED_AT).withEntry({
        path: "../escape",
        contentHash: signatureHash.toJSON(),
        envelope: validEnvelope,
      }),
    ).toThrow(/safe.*relative path/i);

    const replaced = MajikSignatureMapV2.empty(CREATED_AT)
      .withEntry({
        path: "same.txt",
        contentHash: signatureHash.toJSON(),
        envelope: validEnvelope,
      })
      .withEntry({
        path: "same.txt",
        contentHash: signatureHash.toJSON(),
        envelope: validEnvelope,
        size: 5,
      });
    expect(replaced.size).toBe(1);
    expect(replaced.getByPath("same.txt")?.size).toBe(5);

    const invalid = {
      version: 2 as const,
      createdAt: CREATED_AT,
      entries: [
        {
          path: "same.txt",
          contentHash: signatureHash.toJSON(),
          envelope: validEnvelope,
        },
        {
          path: "same.txt",
          contentHash: signatureHash.toJSON(),
          envelope: validEnvelope,
        },
      ],
    };
    expect(() => MajikSignatureMapV2.fromJSON(invalid)).toThrow(/duplicate/i);
  });

  it("verifies the SHA3-512 manifest hash using a recursively key-sorted payload", async () => {
    const bytes = new TextEncoder().encode("manifest integrity");
    const signature = await MajikSignatureV2.sign(bytes, key);
    const envelope = MajikSignatureEnvelopeV2.empty().withSignature(signature);
    const map = MajikSignatureMapV2.empty(CREATED_AT).withEntry({
      path: "integrity.txt",
      contentHash: signature.contentHash.toJSON(),
      envelope: envelope.toJSON(),
    });

    const json = map.toJSON();
    const payload: MjksMapV2HashPayload = {
      version: 2,
      createdAt: json.createdAt,
      entries: json.entries,
      count: json.entries.length,
    };
    const canonical = JSON.stringify(sortKeysDeep(payload));
    expect(json.hash).toEqual(
      MajikHash.digest(canonical, HASH_ALGORITHM_ID.SHA3_512).toJSON(),
    );

    const reordered = sortKeysDeep(json) as MjksMapV2JSON;
    expect(MajikSignatureMapV2.fromJSON(reordered).hash).toEqual(json.hash);

    const tampered = map.toJSON();
    tampered.entries[0].path = "rewritten.txt";
    expect(() => MajikSignatureMapV2.fromJSON(tampered)).toThrow(/hash/i);

    // V2 manifests created before the hash field was introduced remain
    // readable; parsing normalizes them to the current hash-bearing JSON form.
    const preHashV2: MjksMapV2LegacyJSON = {
      version: 2,
      createdAt: json.createdAt,
      entries: json.entries,
    };
    const normalized = MajikSignatureMapV2.fromJSON(preHashV2);
    expect(normalized.hash).toEqual(json.hash);
    expect(normalized.toJSON().hash).toEqual(json.hash);
  });
});

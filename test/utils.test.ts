import { beforeAll, describe, expect, it } from "vitest";
import type { MajikKey } from "@majikah/majik-key";
import { getTestKey } from "./helpers/crypto.js";
import { MajikSignature } from "../src/majik-signature.js";
import { MajikSignatureEnvelope } from "../src/protocol/v1/envelope.js";
import { MajikSignatureMap } from "../src/protocol/v1/mjksmap.js";
import { MajikSignatureRecordV2 } from "../src/protocol/v2/signature.js";
import { MajikSignatureEnvelopeV2 } from "../src/protocol/v2/envelope.js";
import { MajikSignatureMapV2 } from "../src/protocol/v2/mjksmap.js";
import {
  MJKSIG_HEADER_LEN,
  MJKSIG_MAGIC,
  MJKSIG_MAGIC_LEN,
  MJKSMAP_HEADER_LEN,
  MJKSMAP_MAGIC,
  MJKSMAP_MAGIC_LEN,
} from "../src/core/constants.js";
import { HASH_ALGORITHM_ID } from "../src/core/hash/index.js";
import {
  migrateEnvelopeV1ToV2,
  migrateMjksigV1ToV2,
  migrateMjksmapV1ToV2,
  migrateMjksmapV1ToV2Bytes,
  migrateSignatureV1ToV2,
} from "../src/utils.js";

const CREATED_AT = "2026-12-08T12:00:00.000Z";

function encodeJsonContainer(
  magic: readonly number[],
  magicLength: number,
  headerLength: number,
  value: unknown,
): Uint8Array {
  const payload = new TextEncoder().encode(JSON.stringify(value));
  const output = new Uint8Array(headerLength + payload.byteLength);

  output.set(magic, 0);
  output[magicLength] = 1;
  output[magicLength + 1] = 0;
  new DataView(output.buffer).setUint32(magicLength + 2, payload.byteLength, false);
  output.set(payload, headerLength);

  return output;
}

describe("V1 to V2 migration utilities", () => {
  let key: MajikKey;

  beforeAll(async () => {
    key = await getTestKey();
  }, 120000);

  it("migrates a V1 signature record without re-signing its payload", async () => {
    const content = new TextEncoder().encode("signature migration");
    const legacy = await MajikSignature.v1.sign({ content, key });

    const migrated = migrateSignatureV1ToV2(legacy);

    expect(migrated.version).toBe(2);
    expect(migrated.payloadVersion).toBe(1);
    expect(migrated.contentHash.alg).toBe(HASH_ALGORITHM_ID.SHA_256);
    expect(migrated.algorithms).toEqual(["classic:ed25519", "pq:ml-dsa-87"]);

    const verification = await MajikSignatureRecordV2.verify(
      content,
      migrated,
      MajikSignature.v2.expectedSignerFromKey(key),
    );
    expect(verification.valid).toBe(true);
  });

  it("migrates a V1 envelope and preserves its original signature semantics", async () => {
    const content = new TextEncoder().encode("envelope migration");
    const legacySignature = await MajikSignature.v1.sign({ content, key });
    const legacy = MajikSignatureEnvelope.empty().withSignature(
      legacySignature.toJSON(),
    );

    const migrated = migrateEnvelopeV1ToV2(legacy);

    expect(migrated.version).toBe(2);
    expect(migrated.signatures).toHaveLength(1);
    expect(migrated.signatures[0].payloadVersion).toBe(1);
    expect(migrated.alg).toEqual(["classic:ed25519", "pq:ml-dsa-87"]);

    const verification = await MajikSignatureRecordV2.verify(
      content,
      migrated.signatures[0],
      MajikSignature.v2.expectedSignerFromKey(key),
    );
    expect(verification.valid).toBe(true);
  });

  it("migrates JSON-v1 and CBOR-container V1 .mjksig files to V2 CBOR", async () => {
    const content = new TextEncoder().encode("MJKSIG migration");
    const legacySignature = await MajikSignature.v1.sign({ content, key });
    const legacyEnvelope = MajikSignatureEnvelope.empty().withSignature(
      legacySignature.toJSON(),
    );

    const legacyJsonBytes = encodeJsonContainer(
      MJKSIG_MAGIC,
      MJKSIG_MAGIC_LEN,
      MJKSIG_HEADER_LEN,
      legacyEnvelope.toJSON(),
    );
    const migratedJsonBytes = await migrateMjksigV1ToV2(legacyJsonBytes);
    expect(migratedJsonBytes[MJKSIG_MAGIC_LEN]).toBe(2);

    const parsedJsonMigration =
      await MajikSignatureEnvelopeV2.fromMJKSIG(migratedJsonBytes);
    expect(parsedJsonMigration.version).toBe(2);
    expect(parsedJsonMigration.signatures[0].payloadVersion).toBe(1);

    // The V1 runtime already writes a CBOR container while retaining the V1
    // logical envelope schema. This encoding must also migrate successfully.
    const legacyCborBytes = legacyEnvelope.toMJKSIGBytes();
    const migratedCborBytes = await migrateMjksigV1ToV2(legacyCborBytes);
    const parsedCborMigration =
      await MajikSignatureEnvelopeV2.fromMJKSIG(migratedCborBytes);
    expect(parsedCborMigration.version).toBe(2);
    expect(parsedCborMigration.signatures[0].payloadVersion).toBe(1);

    const migratedBlob = await migrateMjksigV1ToV2(
      new Blob([legacyJsonBytes as BlobPart]),
    );
    expect(
      (await MajikSignatureEnvelopeV2.fromMJKSIG(migratedBlob)).signatures,
    ).toHaveLength(1);
  });

  it("migrates a V1 MJKSMAP and derives its V2 root hash from the migrated payload", async () => {
    const content = new TextEncoder().encode("MJKSMAP migration");
    const legacySignature = await MajikSignature.v1.sign({ content, key });
    const legacyEnvelope = MajikSignatureEnvelope.empty().withSignature(
      legacySignature.toJSON(),
    );
    const legacyMap = MajikSignatureMap.empty().withEntry({
      path: "docs/report.txt",
      contentHash: legacySignature.contentHash,
      envelope: legacyEnvelope.toJSON(),
      size: content.byteLength,
      mimeType: "text/plain",
    });

    const legacyJsonBytes = encodeJsonContainer(
      MJKSMAP_MAGIC,
      MJKSMAP_MAGIC_LEN,
      MJKSMAP_HEADER_LEN,
      legacyMap.toJSON(),
    );
    const migrated = await migrateMjksmapV1ToV2(legacyJsonBytes);

    expect(migrated.version).toBe(2);
    expect(migrated.hash.alg).toBe(HASH_ALGORITHM_ID.SHA3_512);
    expect(migrated.hash.hash).toMatch(/^[0-9a-f]{128}$/);
    expect(migrated.entries).toHaveLength(1);
    expect(migrated.entries[0].contentHash.alg).toBe(HASH_ALGORITHM_ID.SHA_256);
    expect(migrated.entries[0].envelope.version).toBe(2);
    expect(migrated.entries[0].envelope.signatures[0].payloadVersion).toBe(1);
    expect(migrated.resolve("docs/report.txt", content).hashMatches).toBe(true);

    const outputBytes = await migrateMjksmapV1ToV2Bytes(legacyJsonBytes);
    const parsed = await MajikSignatureMapV2.fromMJKSMAP(outputBytes);
    expect(outputBytes[MJKSMAP_MAGIC_LEN]).toBe(2);
    expect(parsed.hash).toEqual(migrated.hash);
    expect(parsed.entries[0].envelope.version).toBe(2);
  });

  it("accepts a V1 map instance and rejects non-MJKSIG input", async () => {
    const content = new TextEncoder().encode("map instance migration");
    const legacySignature = await MajikSignature.v1.sign({ content, key });
    const legacyEnvelope = MajikSignatureEnvelope.empty().withSignature(
      legacySignature.toJSON(),
    );
    const legacyMap = MajikSignatureMap.empty(CREATED_AT).withEntry({
      path: "file.txt",
      contentHash: legacySignature.contentHash,
      envelope: legacyEnvelope.toJSON(),
    });

    const migrated = await migrateMjksmapV1ToV2(legacyMap);
    expect(migrated.entries[0].path).toBe("file.txt");

    await expect(migrateMjksigV1ToV2(new Uint8Array([1, 2, 3]))).rejects.toThrow(
      /MJKSIG container header/i,
    );
  });
});

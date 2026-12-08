import { beforeAll, describe, expect, it } from "vitest";
import type { MajikKey } from "@majikah/majik-key";
import { getTestKey } from "../helpers/crypto.js";
import { MajikSignature } from "../../src/majik-signature.js";
import { MajikSignatureEnvelope } from "../../src/protocol/v1/envelope.js";
import { MajikSignatureRecordV2 } from "../../src/protocol/v2/signature.js";
import { MajikSignatureEnvelopeV2 } from "../../src/protocol/v2/envelope.js";
import {
  MJKSIG_MAGIC_LEN,
  MJKSMAP_MAGIC_LEN,
} from "../../src/core/constants.js";
import { HASH_ALGORITHM_ID } from "../../src/core/hash/index.js";
import { inspectMajikArtifact, migrateToLatest } from "../../src/utils/index.js";
import {
  createMjksMapEntryV2,
  createMjksMapV2,
} from "../../src/utils/mjksmap.js";

const CREATED_AT = "2026-12-08T12:00:00.000Z";

describe("Majik Signature inspection and universal migration", () => {
  let key: MajikKey;

  beforeAll(async () => {
    key = await getTestKey();
  }, 120000);

  it("inspects and validates V1 and V2 signature JSON models", async () => {
    const content = new TextEncoder().encode("inspect signature models");
    const legacy = await MajikSignature.v1.sign({ content, key });
    const legacyInspection = await inspectMajikArtifact(legacy.toJSON(), {
      validate: true,
    });
    expect(legacyInspection.kind).toBe("signature");
    expect(legacyInspection.schemaVersion).toBe(1);
    expect(legacyInspection.validation).toBe("valid");

    const modern = await MajikSignatureRecordV2.sign(content, key, {
      hashAlgorithm: HASH_ALGORITHM_ID.SHA3_512,
    });
    const modernInspection = await inspectMajikArtifact(
      JSON.stringify(modern.toJSON()),
      { validate: true },
    );
    expect(modernInspection.kind).toBe("signature");
    expect(modernInspection.schemaVersion).toBe(2);
    expect(modernInspection.encoding).toBe("json");
    expect(modernInspection.validation).toBe("valid");
  });

  it("inspects MJKSIG headers without full parsing, then validates on request", async () => {
    const content = new TextEncoder().encode("inspect MJKSIG");
    const legacy = await MajikSignature.v1.sign({ content, key });
    const legacyEnvelope = MajikSignatureEnvelope.empty().withSignature(
      legacy.toJSON(),
    );
    const bytes = legacyEnvelope.toMJKSIGBytes();

    const headerOnly = await inspectMajikArtifact(
      new Blob([bytes as BlobPart]),
    );
    expect(headerOnly.kind).toBe("mjksig");
    expect(headerOnly.containerVersion).toBe(2);
    expect(headerOnly.encoding).toBe("cbor");
    expect(headerOnly.validation).toBe("not-requested");

    const validated = await inspectMajikArtifact(bytes, { validate: true });
    expect(validated.schemaVersion).toBe(1);
    expect(validated.validation).toBe("valid");
  });

  it("inspects MJKSMAP JSON and CBOR with separate schema/container versions", async () => {
    const content = new TextEncoder().encode("inspect MJKSMAP");
    const signature = await MajikSignatureRecordV2.sign(content, key);
    const envelope = MajikSignatureEnvelopeV2.empty().withSignature(signature);
    const entry = await createMjksMapEntryV2({
      path: "inspect.txt",
      content,
      envelope,
    });
    const map = createMjksMapV2({
      createdAt: CREATED_AT,
      entries: [entry],
    });

    const jsonInspection = await inspectMajikArtifact(map.toJSON(), {
      validate: true,
    });
    expect(jsonInspection.kind).toBe("mjksmap");
    expect(jsonInspection.schemaVersion).toBe(2);
    expect(jsonInspection.encoding).toBe("object");
    expect(jsonInspection.validation).toBe("valid");

    const bytes = map.toMJKSMAPBytes();
    const containerInspection = await inspectMajikArtifact(bytes, {
      validate: true,
    });
    expect(containerInspection.kind).toBe("mjksmap");
    expect(containerInspection.containerVersion).toBe(2);
    expect(containerInspection.schemaVersion).toBe(2);
    expect(containerInspection.validation).toBe("valid");
    expect(bytes[MJKSMAP_MAGIC_LEN]).toBe(2);
  });

  it("migrates structured and binary artifacts through one discriminated API", async () => {
    const content = new TextEncoder().encode("universal migration");
    const legacy = await MajikSignature.v1.sign({ content, key });

    const signatureResult = await migrateToLatest(legacy.toJSON());
    expect(signatureResult.kind).toBe("signature");
    if (signatureResult.kind !== "signature") throw new Error("Expected signature result");
    expect(signatureResult.value.payloadVersion).toBe(1);

    const legacyEnvelope = MajikSignatureEnvelope.empty().withSignature(
      legacy.toJSON(),
    );
    const fileResult = await migrateToLatest(legacyEnvelope.toMJKSIGBytes());
    expect(fileResult.kind).toBe("mjksig");
    if (fileResult.kind !== "mjksig") throw new Error("Expected MJKSIG result");
    expect(fileResult.value.version).toBe(2);
    expect(fileResult.bytes[MJKSIG_MAGIC_LEN]).toBe(2);
    expect(fileResult.value.signatures[0]!.payloadVersion).toBe(1);

    const modernSignature = await MajikSignatureRecordV2.sign(content, key);
    const modernEnvelope = MajikSignatureEnvelopeV2.empty().withSignature(
      modernSignature,
    );
    const entry = await createMjksMapEntryV2({
      path: "current.txt",
      content,
      envelope: modernEnvelope,
    });
    const map = createMjksMapV2({ createdAt: CREATED_AT, entries: [entry] });
    const mapResult = await migrateToLatest(map.toMJKSMAPBytes());
    expect(mapResult.kind).toBe("mjksmap");
    if (mapResult.kind !== "mjksmap") throw new Error("Expected MJKSMAP result");
    expect(mapResult.bytes?.[MJKSMAP_MAGIC_LEN]).toBe(2);
    expect(mapResult.value.hash.alg).toBe(HASH_ALGORITHM_ID.SHA3_512);
  });

  it("reports malformed and unsupported artifacts without claiming validity", async () => {
    const unknown = await inspectMajikArtifact(new Uint8Array([1, 2, 3]), {
      validate: true,
    });
    expect(unknown.kind).toBe("unknown");
    expect(unknown.supported).toBe(false);
    expect(unknown.validation).toBe("invalid");

    const unsupported = new Uint8Array(32);
    unsupported.set([0x4d, 0x4a, 0x4b, 0x53, 0x49, 0x47], 0);
    unsupported[6] = 99;
    unsupported[7] = 0;
    new DataView(unsupported.buffer).setUint32(8, 20, false);
    const result = await inspectMajikArtifact(unsupported);
    expect(result.kind).toBe("mjksig");
    expect(result.containerVersion).toBe(99);
    expect(result.supported).toBe(false);
  });
});

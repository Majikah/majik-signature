import { beforeAll, describe, expect, it } from "vitest";
import type { MajikKey } from "@majikah/majik-key";
import { KeyId } from "@majikah/majik-key";
import { getTestKey } from "./helpers/crypto.js";
import { MajikSignature } from "../src/majik-signature.js";
import { MajikSignatureRecordV1 } from "../src/protocol/v1/signature.js";
import { MajikSignatureRecordV2 } from "../src/protocol/v2/signature.js";
import { MajikSignatureRecordV3 } from "../src/protocol/v3/signature.js";
import { MajikSignatureEnvelopeV3 } from "../src/protocol/v3/envelope.js";
import { MajikSignatureEnvelopeV2 } from "../src/protocol/v2/envelope.js";
import { MajikSignatureMapV2 } from "../src/protocol/v2/mjksmap.js";
import { MajikSignatureMapV3 } from "../src/protocol/v3/mjksmap.js";
import { MajikSignatureBatchV2 } from "../src/protocol/v2/batch.js";
import { MajikSignatureBatchV3 } from "../src/protocol/v3/batch.js";
import { MajikSignatureSessionV2 } from "../src/protocol/v2/session.js";
import { MajikSignatureSessionV3 } from "../src/protocol/v3/session.js";

import {
  bytesToBase64,
  HASH_ALGORITHM_ID,
  MajikHash,
} from "../src/core/hash/index.js";
import { encodeCBOR } from "../src/core/cbor/index.js";
import type { ExpectedSignerV2 } from "../src/protocol/v2/types.js";

function expectedSigner(
  key: MajikKey,
  ids: readonly KeyId[] = [KeyId.ED25519, KeyId.ML_DSA_87],
): ExpectedSignerV2 {
  return {
    signerId: key.fingerprint,
    keys: [...ids]
      .sort((a, b) => (a < b ? -1 : a > b ? 1 : 0))
      .map((id) => ({
        id,
        publicKey: bytesToBase64(key.getPublicKey(id)),
      })),
  };
}

describe("MajikSignature root defaults and V2 compatibility", () => {
  let key: MajikKey;

  beforeAll(async () => {
    key = await getTestKey();
  }, 120000);

  it("uses the V3 facade by default and keeps V1/V2 explicitly selectable", async () => {
    const content = new TextEncoder().encode("facade protocol dispatch");
    const modern = await MajikSignature.sign(content, key);
    expect(modern).toBeInstanceOf(MajikSignatureRecordV3);
    expect(
      (
        await MajikSignature.verify(
          content,
          modern,
          MajikSignature.expectedSignerFromKey(key),
        )
      ).valid,
    ).toBe(true);

    const explicitV2 = await MajikSignature.v2.sign({ content, key });
    expect(explicitV2).toBeInstanceOf(MajikSignatureRecordV2);
    expect((await MajikSignature.verify(content, explicitV2, MajikSignature.v2.expectedSignerFromKey(key))).valid).toBe(true);

    const objectStyle = await MajikSignature.v2.sign({
      content,
      key,
      options: { algorithms: [KeyId.ML_DSA_87] },
    });
    expect(objectStyle.algorithms).toEqual([KeyId.ML_DSA_87]);
    const objectStyleVerification = await MajikSignature.v2.verify({
      content,
      signature: objectStyle,
      signer: MajikSignature.v2.expectedSignerFromKey({
        key,
        algorithms: [KeyId.ML_DSA_87],
      }),
    });
    expect(objectStyleVerification.valid).toBe(true);

    const legacy = await MajikSignature.v1.sign({ content, key });
    const legacyResult = MajikSignature.verify(
      content,
      legacy,
      MajikSignature.v1.publicKeysFromMajikKey(key),
    );
    expect(legacyResult.valid).toBe(true);
    expect(MajikSignature.fromJSON(legacy.toJSON())).toBeInstanceOf(
      MajikSignatureRecordV1,
    );

    const tampered = modern.toJSON();
    tampered.contentHash.hash = MajikHash.digest(
      "not the original content",
    ).toHex();
    const tamperedResult = await MajikSignature.verify(
      content,
      tampered,
      MajikSignature.expectedSignerFromKey(key),
    );
    expect(tamperedResult.valid).toBe(false);
    expect(MajikSignature.currentProtocolVersion).toBe(3);
    expect(MajikSignature.v2.version).toBe(2);
    expect(MajikSignature.v1.version).toBe(1);
    expect(MajikSignature.v1.Signature).toBe(MajikSignatureRecordV1);
    expect(MajikSignature.Signature).toBe(MajikSignatureRecordV3);
    expect(MajikSignature.Envelope).toBe(MajikSignatureEnvelopeV3);
    expect(MajikSignature.Map).toBe(MajikSignatureMapV3);
    expect(MajikSignature.MapV3).toBe(MajikSignatureMapV3);
    expect(MajikSignature.MapV2).toBe(MajikSignatureMapV2);
    expect(MajikSignature.Batch).toBe(MajikSignatureBatchV3);
    expect(MajikSignature.BatchV3).toBe(MajikSignatureBatchV3);
    expect(MajikSignature.BatchV2).toBe(MajikSignatureBatchV2);
    expect(MajikSignature.Session).toBe(MajikSignatureSessionV3);
    expect(MajikSignature.SessionV3).toBe(MajikSignatureSessionV3);
    expect(MajikSignature.SessionV2).toBe(MajikSignatureSessionV2);
    expect(MajikSignature.v2.Envelope).toBe(MajikSignatureEnvelopeV2);
    expect(MajikSignature.v2.Signature).toBe(MajikSignatureRecordV2);
    expect("signFileV2" in MajikSignature).toBe(true);
    expect("verifyFileV2" in MajikSignature).toBe(true);
    expect("signFileV2" in MajikSignature.v2).toBe(false);
  });

  it("dispatches V3 and legacy V1/V2 commitment, digest, and MajikKey verification", async () => {
    const content = new TextEncoder().encode("root facade commitment dispatch");
    const modern = await MajikSignature.sign(content, key);
    const legacy = await MajikSignature.v1.sign({ content, key });
    const modernSigner = MajikSignature.expectedSignerFromKey(key);
    const legacyPublicKeys = MajikSignature.v1.publicKeysFromMajikKey(key);

    const modernCommitment = await MajikSignature.verifyCommitment(
      modern,
      modernSigner,
    );
    expect(modernCommitment.valid).toBe(true);

    const legacyCommitment = MajikSignature.verifyCommitment(
      legacy,
      legacyPublicKeys,
    );
    expect(legacyCommitment.valid).toBe(true);
    expect(legacyCommitment.commitmentOnly).toBe(true);

    const modernDigest = await MajikSignature.verifyDigest(
      modern.contentHash,
      modern,
      modernSigner,
    );
    expect(modernDigest.valid).toBe(true);
    expect(modernDigest.commitmentOnly).toBe(true);

    const legacyDigest = MajikSignature.verifyDigest(
      legacy.contentHash,
      legacy,
      legacyPublicKeys,
    );
    expect(legacyDigest.valid).toBe(true);
    expect(legacyDigest.commitmentOnly).toBe(true);

    const modernWithKey = await MajikSignature.verifyWithKey(
      content,
      modern,
      key,
    );
    expect(modernWithKey.valid).toBe(true);

    const legacyWithKey = MajikSignature.verifyWithKey(
      content,
      legacy,
      key,
    );
    expect(legacyWithKey.valid).toBe(true);

    const unsupported = { ...modern.toJSON(), version: 4 };
    expect(() =>
      MajikSignature.verifyCommitment(unsupported as never, modernSigner),
    ).toThrow(/unsupported signature schema version/i);
  });

  it("dispatches Base64 and CBOR deserialization for V1, V2, and V3 records", async () => {
    const content = new TextEncoder().encode("root parser version dispatch");
    const legacy = await MajikSignature.v1.sign({ content, key });
    const legacyV2 = await MajikSignature.v2.sign({ content, key });
    const modern = await MajikSignature.sign(content, key);

    expect(MajikSignature.Signature).toBe(MajikSignatureRecordV3);
    expect(MajikSignature.getProtocolVersion(legacy)).toBe(1);
    expect(MajikSignature.getProtocolVersion(legacy.toJSON())).toBe(1);
    expect(MajikSignature.getProtocolVersion(legacyV2)).toBe(2);
    expect(MajikSignature.getProtocolVersion(modern)).toBe(3);
    expect(MajikSignature.getProtocolVersion(modern.toJSON())).toBe(3);

    const legacyBase64 = MajikSignature.deserialize(legacy.serialize());
    const legacyV2Base64 = MajikSignature.deserialize(legacyV2.serialize());
    const modernBase64 = MajikSignature.deserialize(modern.serialize());
    expect(legacyBase64).toBeInstanceOf(MajikSignatureRecordV1);
    expect(legacyV2Base64).toBeInstanceOf(MajikSignatureRecordV2);
    expect(modernBase64).toBeInstanceOf(MajikSignatureRecordV3);
    expect(legacyBase64.toJSON()).toEqual(legacy.toJSON());
    expect(legacyV2Base64.toJSON()).toEqual(legacyV2.toJSON());
    expect(modernBase64.toJSON()).toEqual(modern.toJSON());

    const legacyCbor = MajikSignature.fromCBOR(legacy.toCBOR());
    const legacyV2Cbor = MajikSignature.fromCBOR(legacyV2.toCBOR());
    const modernCbor = MajikSignature.fromCBOR(modern.toCBOR());
    expect(legacyCbor).toBeInstanceOf(MajikSignatureRecordV1);
    expect(legacyV2Cbor).toBeInstanceOf(MajikSignatureRecordV2);
    expect(modernCbor).toBeInstanceOf(MajikSignatureRecordV3);
    expect(legacyCbor.toJSON()).toEqual(legacy.toJSON());
    expect(legacyV2Cbor.toJSON()).toEqual(legacyV2.toJSON());
    expect(modernCbor.toJSON()).toEqual(modern.toJSON());
  });

  it("rejects an unsupported declared schema instead of downgrading to v1", async () => {
    const content = new TextEncoder().encode("unknown schema dispatch");
    const signature = await MajikSignature.sign(content, key);
    const unsupported = { ...signature.toJSON(), version: 4 };
    expect(() => MajikSignature.fromJSON(unsupported)).toThrow(
      /unsupported signature schema version/i,
    );
    expect(() => MajikSignature.getProtocolVersion(unsupported)).toThrow(
      /unsupported signature schema version/i,
    );
    expect(() =>
      MajikSignature.deserialize(
        bytesToBase64(new TextEncoder().encode(JSON.stringify(unsupported))),
      ),
    ).toThrow(/unsupported signature schema version/i);
    expect(() => MajikSignature.fromCBOR(encodeCBOR(unsupported))).toThrow(
      /unsupported signature schema version/i,
    );
    expect(() =>
      MajikSignature.verify(
        content,
        unsupported as never,
        MajikSignature.expectedSignerFromKey(key),
      ),
    ).toThrow(/unsupported signature schema version/i);
  });

  it("creates and verifies the default hybrid profile with an agile content hash", async () => {
    const content = new TextEncoder().encode("Majik Signature v2 hash agility");
    const signature = await MajikSignatureRecordV2.sign(content, key, {
      hashAlgorithm: HASH_ALGORITHM_ID.SHA3_512,
    });

    expect(signature.version).toBe(2);
    expect(signature.payloadVersion).toBe(2);
    expect(signature.contentHash).toBeInstanceOf(MajikHash);
    expect(signature.contentHash.alg).toBe(HASH_ALGORITHM_ID.SHA3_512);
    expect(signature.contentHash.toHex()).toMatch(/^[0-9a-f]{128}$/);
    expect(signature.algorithms).toEqual([KeyId.ED25519, KeyId.ML_DSA_87]);

    const result = await MajikSignatureRecordV2.verify(
      content,
      signature,
      expectedSigner(key),
      { requiredAlgorithms: [KeyId.ED25519, KeyId.ML_DSA_87] },
    );
    expect(result.valid).toBe(true);
    expect(result.contentHash?.alg).toBe(HASH_ALGORITHM_ID.SHA3_512);
  });

  it("supports caller-selected signature algorithm sets without silent fallback", async () => {
    const content = new TextEncoder().encode("single algorithm profile");
    const signature = await MajikSignatureRecordV2.sign(content, key, {
      algorithms: [KeyId.ML_DSA_87],
    });

    expect(signature.algorithms).toEqual([KeyId.ML_DSA_87]);
    const result = await MajikSignatureRecordV2.verify(
      content,
      signature,
      expectedSigner(key, [KeyId.ML_DSA_87]),
      { requiredAlgorithms: [KeyId.ML_DSA_87] },
    );
    expect(result.valid).toBe(true);

    const policyMismatch = await MajikSignatureRecordV2.verify(
      content,
      signature,
      expectedSigner(key, [KeyId.ML_DSA_87]),
      { requiredAlgorithms: [KeyId.ED25519, KeyId.ML_DSA_87] },
    );
    expect(policyMismatch.valid).toBe(false);
  });

  it("round-trips compact v2 records only after resolving trusted public keys", async () => {
    const content = new TextEncoder().encode("compact v2 signature");
    const signature = await MajikSignatureRecordV2.sign(content, key, {
      hashAlgorithm: HASH_ALGORITHM_ID.SHA3_512,
    });
    const compact = signature.toCompact();

    expect(compact.v).toBe(2);
    expect("keys" in compact).toBe(false);
    expect(compact.signatures.map((entry) => entry.alg)).toEqual(
      signature.algorithms,
    );

    const hydrated = MajikSignatureRecordV2.fromCompact(
      compact,
      expectedSigner(key),
    );
    expect(hydrated.toJSON()).toEqual(signature.toJSON());
    expect(
      (
        await MajikSignatureRecordV2.verify(
          content,
          hydrated,
          expectedSigner(key),
        )
      ).valid,
    ).toBe(true);

    const facadeHydrated = MajikSignature.fromCompact(
      compact,
      expectedSigner(key),
    );
    expect(facadeHydrated).toBeInstanceOf(MajikSignatureRecordV2);
    expect(
      (
        await MajikSignature.verifyCompact(
          content,
          compact,
          expectedSigner(key),
        )
      ).valid,
    ).toBe(true);

    const deserialized = MajikSignatureRecordV2.deserialize(
      signature.serialize(),
    );
    expect(deserialized.toJSON()).toEqual(signature.toJSON());
    expect(deserialized.isValid()).toBe(true);
    expect(deserialized.isExpired(new Date("2026-12-08T00:00:00.000Z"))).toBe(
      false,
    );
  });

  it("rejects changed content and mismatched trusted public keys", async () => {
    const content = new TextEncoder().encode("content to protect");
    const signature = await MajikSignatureRecordV2.sign(content, key);
    const tampered = new TextEncoder().encode("content was changed");

    const contentResult = await MajikSignatureRecordV2.verify(
      tampered,
      signature,
      expectedSigner(key),
    );
    expect(contentResult.valid).toBe(false);
    expect(contentResult.reason).toMatch(/content hash/i);

    const mismatched = expectedSigner(key);
    mismatched.keys[0] = {
      ...mismatched.keys[0],
      publicKey: bytesToBase64(new Uint8Array(32)),
    };
    const keyResult = await MajikSignatureRecordV2.verify(
      content,
      signature,
      mismatched,
    );
    expect(keyResult.valid).toBe(false);
    expect(keyResult.reason).toMatch(/public keys/i);
  });

  it("round-trips canonical lowercase-hex JSON and byte-string CBOR", async () => {
    const content = new TextEncoder().encode("serialize v2");
    const signature = await MajikSignatureRecordV2.sign(content, key, {
      hashAlgorithm: HASH_ALGORITHM_ID.SHA3_512,
    });
    const json = signature.toJSON();

    expect(json.contentHash.hash).toBe(json.contentHash.hash.toLowerCase());
    expect(json.contentHash.hash).toMatch(/^[0-9a-f]{128}$/);

    const fromJSON = MajikSignatureRecordV2.fromJSON(json);
    expect(fromJSON.contentHash).toBeInstanceOf(MajikHash);
    expect(fromJSON.contentHash.equals(signature.contentHash)).toBe(true);

    const cbor = signature.toCBOR();
    const fromCBOR = MajikSignatureRecordV2.fromCBOR(cbor);
    expect(fromCBOR.contentHash).toBeInstanceOf(MajikHash);
    expect(fromCBOR.contentHash.equals(signature.contentHash)).toBe(true);
    expect(
      (
        await MajikSignatureRecordV2.verify(
          content,
          fromCBOR,
          expectedSigner(key),
        )
      ).valid,
    ).toBe(true);
  });

  it("migrates v1 records into v2 JSON without re-signing or changing v1 payload semantics", async () => {
    const content = new TextEncoder().encode("legacy signature migration");
    const legacy = await MajikSignature.v1.sign(content, key);
    const migrated = MajikSignatureRecordV2.fromLegacyJSON(legacy.toJSON());

    expect(migrated.version).toBe(2);
    expect(migrated.payloadVersion).toBe(1);
    expect(migrated.contentHash).toBeInstanceOf(MajikHash);
    expect(migrated.contentHash.alg).toBe(HASH_ALGORITHM_ID.SHA_256);
    expect(migrated.contentHash.toBase64()).toBe(legacy.contentHash);

    const result = await MajikSignatureRecordV2.verify(
      content,
      migrated,
      expectedSigner(key),
    );
    expect(result.valid).toBe(true);
  });

  it("does not allow a v2 record to drop an algorithm entry", async () => {
    const signature = await MajikSignatureRecordV2.sign(
      "algorithm set commitment",
      key,
    );
    const json = signature.toJSON();
    json.signatures.pop();
    expect(() => MajikSignatureRecordV2.fromJSON(json)).toThrow(
      /matching lengths/i,
    );
  });

  it("uses MajikHash for migrated commitment fields as well as contentHash", async () => {
    const content = new TextEncoder().encode("commitment values");
    const allowlistHash = MajikHash.digest("allowlist");
    const versionChainHash = MajikHash.digest("versions");
    const sessionContextHash = MajikHash.digest("session");
    const signature = await MajikSignatureRecordV2.sign(content, key, {
      allowlistHash,
      versionChainHash,
      sessionContextHash,
    });

    const migrated = MajikSignatureRecordV2.fromJSON(signature.toJSON());
    expect(migrated.allowlistHash).toBeInstanceOf(MajikHash);
    expect(migrated.versionChainHash).toBeInstanceOf(MajikHash);
    expect(migrated.sessionContextHash).toBeInstanceOf(MajikHash);
  });
});

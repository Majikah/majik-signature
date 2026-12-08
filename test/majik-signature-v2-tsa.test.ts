import { beforeAll, describe, expect, it } from "vitest";
import type { MajikKey } from "@majikah/majik-key";
import { getTestKey } from "./helpers/crypto.js";
import { KeyId } from "@majikah/majik-key";
import { MajikSignature } from "../src/majik-signature.js";
import { MajikSignatureRecordV2 } from "../src/protocol/v2/majik-signature-v2.js";
import { HASH_ALGORITHM_ID } from "../src/core/majik-hash.js";

const TSA_ID = "tsa.majikah.solutions";
const TIMESTAMP = "2026-12-07T16:00:00.000Z";

function expectedSigner(key: MajikKey) {
  return MajikSignature.expectedSignerFromKey(key, [
    KeyId.ED25519,
    KeyId.ML_DSA_87,
  ]);
}

describe("MajikSignature v2 TSA", () => {
  let subjectKey: MajikKey;
  let tsaKey: MajikKey;

  beforeAll(async () => {
    [subjectKey, tsaKey] = await Promise.all([getTestKey(), getTestKey()]);
  }, 120000);

  it("issues, attaches, verifies, and CBOR-round-trips an algorithm-tagged v2 TSA", async () => {
    const subject = await MajikSignatureRecordV2.sign(
      "v2 TSA content scope",
      subjectKey,
      { hashAlgorithm: HASH_ALGORITHM_ID.SHA3_512 },
    );
    const request = subject.buildTSARequestPayload("content");
    expect(request.digest.alg).toBe(HASH_ALGORITHM_ID.SHA3_512);
    expect(request.digest.scope).toBe("content");

    const timestamp = await MajikSignature.signTSAV2(
      request,
      tsaKey,
      {
        id: TSA_ID,
        signerFingerprint: tsaKey.fingerprint,
      },
      {
        timestamp: TIMESTAMP,
        nonce: "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=",
        id: "tsa-v2-content-1",
        hashAlgorithm: HASH_ALGORITHM_ID.SHA3_256,
      },
    );

    expect(timestamp.version).toBe(2);
    expect(timestamp.payloadVersion).toBe(2);
    expect(timestamp.payload.digest.alg).toBe(HASH_ALGORITHM_ID.SHA3_512);

    const stamped = await subject.withTSA(timestamp, expectedSigner(tsaKey));
    expect(stamped.hasTSA).toBe(true);

    const verified = await stamped.verifyTSA(expectedSigner(tsaKey));
    expect(verified.valid).toBe(true);
    expect(verified.trusted).toBe(true);
    expect(verified.tsaId).toBe(TSA_ID);

    const fromCBOR = MajikSignatureRecordV2.fromCBOR(stamped.toCBOR());
    const roundTrip = await fromCBOR.verifyTSA(expectedSigner(tsaKey));
    expect(roundTrip.valid).toBe(true);
    expect(roundTrip.trusted).toBe(true);
  });

  it("supports signature-scope timestamps with their own selected digest algorithm", async () => {
    const subject = await MajikSignatureRecordV2.sign("v2 TSA signature scope", subjectKey);
    const request = subject.buildTSARequestPayload(
      "signature",
      HASH_ALGORITHM_ID.SHA3_256,
    );
    expect(request.digest.alg).toBe(HASH_ALGORITHM_ID.SHA3_256);
    expect(request.digest.scope).toBe("signature");

    const timestamp = await MajikSignatureRecordV2.signTSA(
      request,
      tsaKey,
      { id: TSA_ID, signerFingerprint: tsaKey.fingerprint },
      { timestamp: TIMESTAMP },
    );
    const stamped = await subject.withTSA(timestamp);
    const result = await stamped.verifyTSA();
    expect(result.valid).toBe(true);
    expect(result.trusted).toBe(false);
  });

  it("rejects a TSA token when the signed record or digest is changed", async () => {
    const subject = await MajikSignatureRecordV2.sign("tamper TSA token", subjectKey);
    const timestamp = await MajikSignatureRecordV2.signTSA(
      subject.buildTSARequestPayload("content"),
      tsaKey,
      { id: TSA_ID, signerFingerprint: tsaKey.fingerprint },
      { timestamp: TIMESTAMP },
    );

    const tamperedDigest = {
      ...timestamp,
      payload: {
        ...timestamp.payload,
        digest: {
          ...timestamp.payload.digest,
          hash: "00".repeat(32),
        },
      },
    };
    const tamperedRecord = MajikSignatureRecordV2.fromJSON({
      ...subject.toJSON(),
      tsa: tamperedDigest,
    });
    const result = await tamperedRecord.verifyTSA();
    expect(result.valid).toBe(false);
    expect(result.reason).toMatch(/digest/i);

    await expect(
      subject.withTSA(timestamp, {
        signerId: subjectKey.fingerprint,
        keys: expectedSigner(subjectKey).keys,
      }),
    ).rejects.toThrow(/TSA signature verification failed|TSA token validation failed/i);
  });

  it("migrates a legacy v1 TSA token and verifies its original canonical bytes", async () => {
    const legacy = await MajikSignature.v1.sign("legacy TSA content", subjectKey);
    const request = legacy.buildTSARequestPayload("signature");
    const token = await MajikSignature.v1.signTSA(
      request,
      tsaKey,
      { id: TSA_ID, signerFingerprint: tsaKey.fingerprint },
      { timestamp: TIMESTAMP },
    );
    legacy.addTSA(token);

    const migrated = MajikSignature.migrateV1ToV2(legacy);
    expect(migrated.version).toBe(2);
    expect(migrated.payloadVersion).toBe(1);
    expect(migrated.tsa?.payloadVersion).toBe(1);

    const verified = await migrated.verifyTSA(expectedSigner(tsaKey));
    expect(verified.valid).toBe(true);
    expect(verified.trusted).toBe(true);

    const roundTrip = MajikSignatureRecordV2.fromCBOR(migrated.toCBOR());
    const roundTripResult = await roundTrip.verifyTSA(expectedSigner(tsaKey));
    expect(roundTripResult.valid).toBe(true);
    expect(roundTripResult.trusted).toBe(true);
  });
});

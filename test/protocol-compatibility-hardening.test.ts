import { beforeAll, describe, expect, it } from "vitest";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { KeyId, MajikKey, type MajikKey as MajikKeyType } from "@majikah/majik-key";
import { MajikSignature } from "../src/majik-signature.js";
import { MajikSignatureEnvelope } from "../src/protocol/v1/envelope.js";
import { MajikSignatureRecordV1 } from "../src/protocol/v1/signature.js";
import { MajikSignatureEnvelopeV2 } from "../src/protocol/v2/envelope.js";
import { MajikSignatureRecordV2 } from "../src/protocol/v2/signature.js";
import type { ExpectedSignerV2 } from "../src/protocol/v2/types.js";
import { bytesToBase64 } from "../src/core/hash/index.js";
import { getTestKey } from "./helpers/crypto.js";

const __dirname = dirname(fileURLToPath(import.meta.url));
const SIGNROOM_FIXTURES = join(
  __dirname,
  "fixtures",
  "sign-room",
);

const STAMP = "2026-12-08T12:00:00.000Z";
const TEST_PASSPHRASE = "test_passphrase";

function expectedSigner(
  key: MajikKeyType,
  algorithms: readonly KeyId[],
): ExpectedSignerV2 {
  return {
    signerId: key.fingerprint,
    keys: [...algorithms]
      .sort((a, b) => (a < b ? -1 : a > b ? 1 : 0))
      .map((id) => ({
        id,
        publicKey: bytesToBase64(key.getPublicKey(id)),
      })),
  };
}

async function getSlhTestKey(): Promise<MajikKey> {
  const mnemonic = await MajikKey.generateMnemonic();
  return MajikKey.create(mnemonic, TEST_PASSPHRASE, "SLH-DSA test key", {
    keys: [KeyId.SLH_DSA_SHAKE_128F],
  });
}

describe("V2 protocol compatibility and hardening", () => {
  let issuerKey: MajikKeyType;
  let participantKey: MajikKeyType;
  let slhKey: MajikKey;

  beforeAll(async () => {
    [issuerKey, participantKey, slhKey] = await Promise.all([
      getTestKey(),
      getTestKey(),
      getSlhTestKey(),
    ]);
  }, 180000);

  it("migrates a legacy V1 signature into V2 without changing its signed payload", async () => {
    const content = new TextEncoder().encode(
      "legacy signature migration must preserve the original attestation",
    );
    const legacy = await MajikSignature.v1.sign({
      content,
      key: issuerKey,
      options: { timestamp: STAMP },
    });

    const migrated = MajikSignature.migrateV1ToV2(legacy);
    const parsed = MajikSignature.fromJSON(migrated.toJSON());

    expect(migrated).toBeInstanceOf(MajikSignatureRecordV2);
    expect(parsed).toBeInstanceOf(MajikSignatureRecordV2);
    expect(migrated.version).toBe(2);
    expect(migrated.payloadVersion).toBe(1);
    expect(migrated.signerId).toBe(legacy.signerId);
    expect(migrated.contentHash.toHex()).toBe(
      legacy.contentHashValue.toHex(),
    );
    expect(migrated.algorithms).toEqual([KeyId.ED25519, KeyId.ML_DSA_87]);

    const verification = await MajikSignature.v2.verify({
      content,
      signature: parsed as MajikSignatureRecordV2,
      signer: expectedSigner(issuerKey, [
        KeyId.ED25519,
        KeyId.ML_DSA_87,
      ]),
    });
    expect(verification.valid).toBe(true);
  });

  it("allows new V2 signers to append after a legacy V1 signature is migrated", async () => {
    const content = new TextEncoder().encode(
      "legacy issuer followed by a new protocol signer",
    );
    const legacy = await MajikSignature.v1.sign({
      content,
      key: issuerKey,
      options: { timestamp: STAMP },
    });
    const migrated = MajikSignature.migrateV1ToV2(legacy);
    const initial = MajikSignatureEnvelopeV2.empty().withSignature(migrated);

    const nextSignature = await MajikSignature.v2.sign({
      content,
      key: participantKey,
      options: {
        algorithms: [KeyId.ML_DSA_87],
        timestamp: STAMP,
      },
    });
    const appended = initial.withSignature(nextSignature);

    expect(appended.signatures).toHaveLength(2);
    expect(
      appended.signatures.find((entry) => entry.signerId === issuerKey.fingerprint)
        ?.payloadVersion,
    ).toBe(1);
    expect(
      appended.signatures.find(
        (entry) => entry.signerId === participantKey.fingerprint,
      )?.payloadVersion,
    ).toBe(2);

    const issuerVerification = await MajikSignature.v2.verify({
      content,
      signature: appended.signatures.find(
        (entry) => entry.signerId === issuerKey.fingerprint,
      )!,
      signer: expectedSigner(issuerKey, [
        KeyId.ED25519,
        KeyId.ML_DSA_87,
      ]),
    });
    const participantVerification = await MajikSignature.v2.verify({
      content,
      signature: appended.signatures.find(
        (entry) => entry.signerId === participantKey.fingerprint,
      )!,
      signer: expectedSigner(participantKey, [KeyId.ML_DSA_87]),
    });

    expect(issuerVerification.valid).toBe(true);
    expect(participantVerification.valid).toBe(true);
    expect(appended.verifyPolicyIntegrity().valid).toBe(true);
  });

  it("pins every subsequent signer to the issuer's exact algorithm set", async () => {
    const content = new TextEncoder().encode("issuer exact algorithm policy");
    const unsigned = MajikSignatureEnvelopeV2.empty().withPolicy(
      {
        signers: { mode: "open" },
        algorithms: { mode: "issuer" },
      },
      issuerKey.fingerprint,
    );
    const policyHash = unsigned.createPolicyHash([KeyId.ED25519]);
    const issuer = await MajikSignature.v2.sign({
      content,
      key: issuerKey,
      options: {
        algorithms: [KeyId.ED25519],
        policyHash,
        timestamp: STAMP,
      },
    });
    const envelope = unsigned.withSignature(issuer);

    const sameProfile = await MajikSignature.v2.sign({
      content,
      key: participantKey,
      options: {
        algorithms: [KeyId.ED25519],
        timestamp: STAMP,
      },
    });
    const differentProfile = await MajikSignature.v2.sign({
      content,
      key: participantKey,
      options: {
        algorithms: [KeyId.ML_DSA_87],
        timestamp: STAMP,
      },
    });

    expect(() => envelope.withSignature(sameProfile)).not.toThrow();
    expect(() => envelope.withSignature(differentProfile)).toThrow(
      /exact algorithm set/i,
    );
    expect(envelope.verifyPolicyIntegrity().valid).toBe(true);
  });

  it("enforces an algorithm allowlist for both the issuer and later signers, including SLH-DSA", async () => {
    const content = new TextEncoder().encode("algorithm allowlist boundary");
    const allowedAlgorithms = [KeyId.ED25519, KeyId.ML_DSA_87] as const;
    const unsigned = MajikSignatureEnvelopeV2.empty().withPolicy(
      {
        signers: { mode: "open" },
        algorithms: {
          mode: "allowlist",
          allowedAlgorithms,
        },
      },
      issuerKey.fingerprint,
    );

    // The issuer is subject to the same allowlist as every later signer.
    expect(() =>
      unsigned.createPolicyHash([KeyId.SLH_DSA_SHAKE_128F]),
    ).toThrow(/outside policy\.algorithms\.allowedAlgorithms/i);

    // The issuer is subject to the same allowlist as every later signer.
    // Use an issuer-specific policy so the rejection reaches the algorithm check.
    const slhIssuerPolicy = MajikSignatureEnvelopeV2.empty().withPolicy(
      {
        signers: { mode: "open" },
        algorithms: {
          mode: "allowlist",
          allowedAlgorithms,
        },
      },
      slhKey.fingerprint,
    );
    const slhIssuerSignature = await MajikSignature.v2.sign({
      content,
      key: slhKey,
      options: {
        algorithms: [KeyId.SLH_DSA_SHAKE_128F],
        policyHash: slhIssuerPolicy.createPolicyHash([KeyId.ED25519]),
        timestamp: STAMP,
      },
    });
    expect(() => slhIssuerPolicy.withSignature(slhIssuerSignature)).toThrow(
      /outside policy\\.algorithms\\.allowedAlgorithms/i,
    );

    const policyHash = unsigned.createPolicyHash([KeyId.ED25519]);
    const issuer = await MajikSignature.v2.sign({
      content,
      key: issuerKey,
      options: {
        algorithms: [KeyId.ED25519],
        policyHash,
        timestamp: STAMP,
      },
    });
    const envelope = unsigned.withSignature(issuer);

    const slhSignature = await MajikSignature.v2.sign({
      content,
      key: slhKey,
      options: {
        algorithms: [KeyId.SLH_DSA_SHAKE_128F],
        timestamp: STAMP,
      },
    });

    expect(() => envelope.withSignature(slhSignature)).toThrow(
      /outside policy\.algorithms\.allowedAlgorithms/i,
    );
    expect(envelope.verifyPolicyIntegrity().valid).toBe(true);
  });

  it("rejects malformed V2 signature records instead of accepting ambiguous key/signature sets", async () => {
    const signature = await MajikSignature.v2.sign({
      content: "malformed record rejection",
      key: issuerKey,
      options: { timestamp: STAMP },
    });
    const json = signature.toJSON();

    expect(() =>
      MajikSignatureRecordV2.fromJSON({
        ...json,
        keys: [...json.keys, { ...json.keys[0] }],
        signatures: [
          ...json.signatures,
          { ...json.signatures[0] },
        ],
      }),
    ).toThrow(/unique|duplicate/i);

    expect(() =>
      MajikSignatureRecordV2.fromJSON({
        ...json,
        signatures: json.signatures.map((entry) => ({
          ...entry,
          signature: "!",
        })),
      }),
    ).toThrow();

    expect(() =>
      MajikSignatureRecordV2.fromJSON({
        ...json,
        contentHash: {
          alg: "hash:unknown",
          hash: "00",
        },
      }),
    ).toThrow();

    expect(() =>
      MajikSignatureRecordV2.fromJSON({
        ...json,
        timestamp: "not-a-timestamp",
      }),
    ).toThrow(/timestamp/i);
  });

  it("parses, verifies, and migrates the historical SignRoom detached PDF fixture", async () => {
    const pdfBytes = new Uint8Array(
      readFileSync(
        join(SIGNROOM_FIXTURES, "Signed_SignRoomFile_Test.pdf"),
      ),
    );
    const sidecarBytes = new Uint8Array(
      readFileSync(
        join(SIGNROOM_FIXTURES, "Signed_SignRoomFile_Test.mjksig"),
      ),
    );
    const file = new Blob([pdfBytes], { type: "application/pdf" });

    const legacyEnvelope =
      await MajikSignatureEnvelope.fromMJKSIG(sidecarBytes);
    expect(legacyEnvelope.version).toBe(1);
    expect(legacyEnvelope.signatures.length).toBeGreaterThan(0);

    const legacyVerification = await Promise.all(
      legacyEnvelope.signatures.map((entry) => {
        const record = MajikSignatureRecordV1.fromJSON(entry);
        return MajikSignature.v1.verifyFileDetached({
          file,
          envelope: legacyEnvelope,
          keyOrPublicKeys: record.extractPublicKeys(),
          options: { expectedSignerId: record.signerId },
        });
      }),
    );
    const legacyResults = legacyVerification.flat();
    expect(legacyResults.length).toBe(legacyEnvelope.signatures.length);
    expect(legacyResults.every((entry) => entry.valid)).toBe(true);

    const migratedEnvelope = MajikSignatureEnvelopeV2.fromLegacyJSON(
      legacyEnvelope.toJSON(),
    );
    expect(migratedEnvelope.version).toBe(2);
    expect(migratedEnvelope.signatures.length).toBe(
      legacyEnvelope.signatures.length,
    );
    expect(
      migratedEnvelope.signatures.every(
        (entry) => entry.payloadVersion === 1,
      ),
    ).toBe(true);

    const migratedVerification =
      await MajikSignature.v2.verifyFileDetached(
        file,
        migratedEnvelope,
      );
    expect(migratedVerification.valid).toBe(true);
    expect(
      migratedVerification.results.every((entry) => entry.valid),
    ).toBe(true);
  });
});

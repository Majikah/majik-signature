import { beforeAll, describe, expect, it } from "vitest";
import { readFileSync } from "node:fs";
import type { MajikKey } from "@majikah/majik-key";
import { KeyId } from "@majikah/majik-key";
import { getTestKey } from "./helpers/crypto.js";
import { MajikSignature } from "../src/majik-signature.js";
import { HASH_ALGORITHM_ID } from "../src/core/hash/index.js";
import type { ExpectedSignerV2 } from "../src/protocol/v2/types.js";

describe("MajikSignature v2 file workflows", () => {
  let key: MajikKey;
  let secondKey: MajikKey;

  beforeAll(async () => {
    [key, secondKey] = await Promise.all([getTestKey(), getTestKey()]);
  }, 120000);

  function expectedSigner(
    signerKey: MajikKey = key,
    algorithms: readonly KeyId[] = [KeyId.ED25519, KeyId.ML_DSA_87],
  ): ExpectedSignerV2 {
    return MajikSignature.v2.expectedSignerFromKey(signerKey, algorithms);
  }

  it("signs and embeds v2 signatures using the unified envelope policy", async () => {
    const content = new Blob(
      ["Majik Signature v2 embedded file workflow"],
      { type: "text/plain" },
    );
    const allowedSigners = [expectedSigner()];
    const signed = await MajikSignature.v2.signFile(content, key, {
      policy: {
        signers: { mode: "allowlist", allowedSigners },
        algorithms: { mode: "issuer" },
      },
      contentType: "text/plain",
      hashAlgorithm: HASH_ALGORITHM_ID.SHA3_512,
    });

    expect(signed.envelope.version).toBe(2);
    expect(signed.signature.contentHash.alg).toBe(HASH_ALGORITHM_ID.SHA3_512);
    expect(signed.envelope.fileVersions).toHaveLength(1);
    expect(signed.envelope.fileVersions[0].contentHash.alg)
      .toBe(HASH_ALGORITHM_ID.SHA3_512);
    expect(signed.envelope.policy?.version).toBe(1);
    expect(signed.envelope.policy?.algorithms).toEqual({ mode: "issuer" });

    const verified = await MajikSignature.v2.verifyFile(signed.blob, {
      expectedSigners: allowedSigners,
    });
    expect(verified.valid).toBe(true);
    expect(verified.cryptographicallyValid).toBe(true);
    expect(verified.trusted).toBe(true);
    expect(verified.results).toHaveLength(1);
    expect(verified.results[0].keySource).toBe("caller");
    expect(verified.policyIntegrity.valid).toBe(true);
    expect(verified.versionChainIntegrity.valid).toBe(true);
  });

  it("enforces issuer-committed required signers and quorum separately from cryptographic validity", async () => {
    const content = new Blob(["required signer and quorum verification"], { type: "text/plain" });
    const allowedSigners = [expectedSigner(), expectedSigner(secondKey)];
    const signedByIssuer = await MajikSignature.v2.signFile(content, key, {
      policy: {
        signers: { mode: "allowlist", allowedSigners },
        algorithms: { mode: "issuer" },
        requiredSigners: [key.fingerprint, secondKey.fingerprint],
        quorum: { minimumSigners: 2 },
      },
      contentType: "text/plain",
    });

    expect(signedByIssuer.envelope.policy?.version).toBe(2);
    const partial = await MajikSignature.v2.verifyFile(signedByIssuer.blob, {
      expectedSigners: allowedSigners,
    });
    expect(partial.cryptographicallyValid).toBe(true);
    expect(partial.valid).toBe(false);
    expect(partial.policyIntegrity.valid).toBe(true);
    expect(partial.policyEvaluation.satisfied).toBe(false);
    expect(partial.policyEvaluation.missingRequiredSigners).toEqual([secondKey.fingerprint]);
    expect(partial.policyEvaluation.quorumSatisfied).toBe(false);

    const completed = await MajikSignature.v2.signFile(signedByIssuer.blob, secondKey, {
      contentType: "text/plain",
    });
    const trusted = await MajikSignature.v2.verifyFile(completed.blob, {
      expectedSigners: allowedSigners,
      allowEmbeddedSigners: false,
    });
    expect(trusted.valid).toBe(true);
    expect(trusted.cryptographicallyValid).toBe(true);
    expect(trusted.trusted).toBe(true);
    expect(trusted.policyEvaluation.satisfied).toBe(true);
    expect(trusted.policyEvaluation.trustedSatisfied).toBe(true);
    expect(trusted.policyEvaluation.verifiedSignerCount).toBe(2);
    expect(trusted.policyEvaluation.trustedSignerCount).toBe(2);

    const embeddedOnly = await MajikSignature.v2.verifyFile(completed.blob);
    expect(embeddedOnly.cryptographicallyValid).toBe(true);
    expect(embeddedOnly.valid).toBe(true);
    expect(embeddedOnly.policyEvaluation.satisfied).toBe(true);
    expect(embeddedOnly.policyEvaluation.trustedSatisfied).toBe(false);

    const stricterCallerQuorum = await MajikSignature.v2.verifyFile(completed.blob, {
      expectedSigners: allowedSigners,
      quorum: { minimumSigners: 3 },
    });
    expect(stricterCallerQuorum.cryptographicallyValid).toBe(true);
    expect(stricterCallerQuorum.valid).toBe(false);
    expect(stricterCallerQuorum.policyEvaluation.satisfied).toBe(false);
    expect(stricterCallerQuorum.policyEvaluation.reason).toMatch(/quorum/i);
  });

  it("supports multiple signers with different algorithms under an explicit open algorithm rule", async () => {
    const content = new Blob(
      ["Majik Signature v2 multi-signer revision workflow"],
      { type: "text/plain" },
    );
    const allowedSigners = [expectedSigner(), expectedSigner(secondKey, [KeyId.ML_DSA_87])];

    const first = await MajikSignature.v2.signFile(content, key, {
      policy: {
        signers: { mode: "allowlist", allowedSigners },
        algorithms: { mode: "open" },
      },
      contentType: "text/plain",
    });
    const second = await MajikSignature.v2.signFile(first.blob, secondKey, {
      algorithms: [KeyId.ML_DSA_87],
      contentType: "text/plain",
    });

    expect(second.envelope.signatures).toHaveLength(2);
    expect(second.envelope.policy?.algorithms).toEqual({ mode: "open" });
    expect(second.envelope.alg).toEqual([KeyId.ED25519, KeyId.ML_DSA_87]);
    expect(second.envelope.fileVersions).toHaveLength(2);

    const verified = await MajikSignature.v2.verifyFile(second.blob, {
      expectedSigners: allowedSigners,
    });
    expect(verified.valid).toBe(true);
    expect(verified.results).toHaveLength(2);
    expect(verified.results.every((result) => result.valid)).toBe(true);
    expect(verified.versionChainIntegrity.valid).toBe(true);
    expect(verified.policyIntegrity.valid).toBe(true);
  });

  it("defaults to issuer-exact matching and permits subsets of an explicit algorithm allowlist", async () => {
    const content = new Blob(["issuer algorithm rules"], { type: "text/plain" });
    const first = await MajikSignature.v2.signFile(content, key, {
      contentType: "text/plain",
    });

    expect(first.envelope.policy?.algorithms).toEqual({ mode: "issuer" });
    await expect(MajikSignature.v2.signFile(first.blob, secondKey, {
      algorithms: [KeyId.ML_DSA_87],
      contentType: "text/plain",
    })).rejects.toThrow(/exact algorithm set/i);

    const allowedSigners = [
      expectedSigner(key, [KeyId.ML_DSA_87]),
      expectedSigner(secondKey, [KeyId.ML_DSA_87]),
    ];
    const allowlisted = await MajikSignature.v2.signFile(content, key, {
      algorithms: [KeyId.ML_DSA_87],
      policy: {
        signers: { mode: "allowlist", allowedSigners },
        algorithms: {
          mode: "allowlist",
          allowedAlgorithms: [KeyId.ML_DSA_87],
        },
      },
      contentType: "text/plain",
    });
    const appended = await MajikSignature.v2.signFile(allowlisted.blob, secondKey, {
      algorithms: [KeyId.ML_DSA_87],
      contentType: "text/plain",
    });
    expect(appended.envelope.signatures).toHaveLength(2);
    expect(appended.envelope.policy?.algorithms).toEqual({
      mode: "allowlist",
      allowedAlgorithms: [KeyId.ML_DSA_87],
    });

    const verified = await MajikSignature.v2.verifyFile(appended.blob, {
      expectedSigners: allowedSigners,
    });
    expect(verified.valid).toBe(true);
    expect(verified.policyIntegrity.valid).toBe(true);
  });

  it("reads a legacy embedded file and appends a v2 signer without re-signing v1", async () => {
    const content = new Blob(
      ["legacy embedded file migration"],
      { type: "text/plain" },
    );
    const legacy = await MajikSignature.v1.signFile(content, key, {
      contentType: "text/plain",
    });

    const migratedVerification = await MajikSignature.v2.verifyFile(legacy.blob, {
      expectedSigners: [expectedSigner()],
    });
    expect(migratedVerification.valid).toBe(true);
    expect(migratedVerification.envelope?.signatures[0].payloadVersion).toBe(1);

    const appended = await MajikSignature.v2.signFile(legacy.blob, secondKey, {
      algorithms: [KeyId.ML_DSA_87],
      contentType: "text/plain",
    });
    const payloadVersionsBySigner = new Map(
      appended.envelope.signatures.map((entry) => [entry.signerId, entry.payloadVersion]),
    );
    expect(payloadVersionsBySigner.get(legacy.envelope.signatures[0].signerId)).toBe(1);
    expect(payloadVersionsBySigner.get(secondKey.fingerprint)).toBe(2);

    const verified = await MajikSignature.v2.verifyFile(appended.blob, {
      expectedSigners: [
        expectedSigner(),
        expectedSigner(secondKey, [KeyId.ML_DSA_87]),
      ],
    });
    expect(verified.valid).toBe(true);
    expect(verified.results).toHaveLength(2);
  });

  it("signs detached v2 files, exports MJKSIG, and verifies with trusted keys", async () => {
    const content = new Blob(
      ["Majik Signature v2 detached workflow"],
      { type: "text/plain" },
    );
    const detached = await MajikSignature.v2.signFileDetached(content, key, {
      contentType: "text/plain",
    });

    expect(detached.mjksig.type).toBe("application/vnd.majikah.mjksig");
    const verified = await MajikSignature.v2.verifyFileDetached(
      detached.blob,
      detached.mjksig,
      { expectedSigners: [expectedSigner()] },
    );
    expect(verified.valid).toBe(true);
    expect(verified.results[0].keySource).toBe("caller");
  });

  it("does not treat self-asserted embedded keys as caller-trusted identities", async () => {
    const content = new Blob(
      ["Majik Signature v2 trust boundary"],
      { type: "text/plain" },
    );
    const signed = await MajikSignature.v2.signFile(content, key, {
      contentType: "text/plain",
    });

    const noTrustedSet = await MajikSignature.v2.verifyFile(signed.blob);
    expect(noTrustedSet.valid).toBe(true);
    expect(noTrustedSet.cryptographicallyValid).toBe(true);
    expect(noTrustedSet.trusted).toBe(false);
    expect(noTrustedSet.results[0].trusted).toBe(false);
    expect(noTrustedSet.results[0].keySource).toBe("embedded");

    const strictTrust = await MajikSignature.v2.verifyFile(signed.blob, {
      requireTrustedSigners: true,
    });
    expect(strictTrust.valid).toBe(false);
    expect(strictTrust.cryptographicallyValid).toBe(true);
    expect(strictTrust.trusted).toBe(false);
    expect(strictTrust.results[0].cryptographicallyValid).toBe(true);
    expect(strictTrust.results[0].trustReason).toMatch(/trusted public-key set/i);

    const missingTrust = await MajikSignature.v2.verifyFile(signed.blob, {
      expectedSigners: [],
    });
    expect(missingTrust.valid).toBe(false);
    expect(missingTrust.trusted).toBe(false);
    expect(missingTrust.cryptographicallyValid).toBe(true);
    expect(missingTrust.results[0].reason).toMatch(/trusted public-key set/i);
  });

  it("seals an embedded v2 file and detects later envelope tampering", async () => {
    const content = new Blob(
      ["Majik Signature v2 sealed file"],
      { type: "text/plain" },
    );
    const signed = await MajikSignature.v2.signFile(content, key, {
      contentType: "text/plain",
    });
    const sealed = await MajikSignature.v2.sealFile(
      signed.blob,
      key.fingerprint,
      { timestamp: "2026-12-07T12:00:00.000Z" },
    );
    const sealVerification = sealed.envelope.verifySeal();
    expect(sealVerification.valid).toBe(true);
    expect(sealVerification.authenticated).toBe(false);
    expect((await MajikSignature.v2.verifySeal(sealed.blob)).authenticated).toBe(false);
    expect((await MajikSignature.v2.getSealInfo(sealed.blob))?.authenticated).toBe(false);

    const verified = await MajikSignature.v2.verifyFile(sealed.blob, {
      expectedSigners: [expectedSigner()],
    });
    expect(verified.valid).toBe(true);
    expect(verified.sealIntegrity.valid).toBe(true);
  });

  it("supports direct v2 envelope extraction from a signed file", async () => {
    const content = new Blob(["extract v2 envelope"], { type: "text/plain" });
    const signed = await MajikSignature.v2.signFile(content, key);
    const extracted = await MajikSignature.v2.extractEnvelope(signed.blob);

    expect(extracted.envelope?.version).toBe(2);
    expect(extracted.envelope?.signatures).toHaveLength(1);
  });

  it.each([
    { filename: "Signed_sample.pdf", sealed: false },
    { filename: "Sealed_sample.pdf", sealed: true },
  ] as const)(
    "parses and verifies the historical V2 embedded PDF fixture $filename",
    async ({ filename, sealed }) => {
      const file = new Blob(
        [
          new Uint8Array(
            readFileSync(
              new URL(`./fixtures/v2-embedded/${filename}`, import.meta.url),
            ),
          ),
        ],
        { type: "application/pdf" },
      );

      const extracted = await MajikSignature.v2.extractEnvelope(file);
      expect(extracted.envelope).not.toBeNull();
      expect(extracted.envelope?.version).toBe(2);
      expect(extracted.envelope?.signatures.length).toBeGreaterThan(0);
      expect(extracted.envelope?.isSealed).toBe(sealed);

      const verification = await MajikSignature.v2.verifyFile(file);
      expect(verification.valid).toBe(true);
      expect(verification.cryptographicallyValid).toBe(true);
      expect(verification.results.length).toBeGreaterThan(0);
      expect(
        verification.results.every(
          (result) => result.valid && result.cryptographicallyValid,
        ),
      ).toBe(true);
      expect(verification.sealIntegrity.valid).toBe(true);

      // Embedded keys prove signature validity, not the signer's external identity.
      expect(verification.trusted).toBe(false);
      expect(
        verification.results.every(
          (result) => !result.trusted && result.keySource === "embedded",
        ),
      ).toBe(true);

      const sealVerification = await MajikSignature.v2.verifySeal(file);
      expect(sealVerification.valid).toBe(sealed);
      if (sealed) {
        expect(sealVerification.sealedBy).toBe(
          extracted.envelope?.toJSON().seal?.sealedBy,
        );
        expect(sealVerification.timestamp).toBe(
          extracted.envelope?.toJSON().seal?.timestamp,
        );
      } else {
        expect(sealVerification.reason).toMatch(/not sealed/i);
      }
    },
  );
});

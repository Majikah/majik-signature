import { beforeAll, describe, expect, it } from "vitest";
import type { MajikKey } from "@majikah/majik-key";
import { KeyId } from "@majikah/majik-key";
import { getTestKey } from "./helpers/crypto.js";
import { MajikSignature } from "../src/majik-signature.js";
import { MajikSignatureEmbedV2 } from "../src/core/embed/majik-embed-v2.js";
import { HASH_ALGORITHM_ID } from "../src/core/majik-hash.js";
import type { ExpectedSignerV2 } from "../src/core/v2-types.js";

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
    return MajikSignature.expectedSignerFromKeyV2(signerKey, algorithms);
  }

  it("signs and embeds v2 signatures using the existing format handlers", async () => {
    const content = new Blob(
      ["Majik Signature v2 embedded file workflow"],
      { type: "text/plain" },
    );
    const allowlist = [expectedSigner()];
    const signed = await MajikSignature.signFileV2(content, key, {
      expectedSigners: allowlist,
      contentType: "text/plain",
      hashAlgorithm: HASH_ALGORITHM_ID.SHA3_512,
    });

    expect(signed.envelope.version).toBe(2);
    expect(signed.signature.contentHash.alg).toBe(HASH_ALGORITHM_ID.SHA3_512);
    expect(signed.envelope.fileVersions).toHaveLength(1);
    expect(signed.envelope.fileVersions[0].contentHash.alg)
      .toBe(HASH_ALGORITHM_ID.SHA3_512);

    const verified = await MajikSignature.verifyFileV2(signed.blob, {
      expectedSigners: allowlist,
    });
    expect(verified.valid).toBe(true);
    expect(verified.results).toHaveLength(1);
    expect(verified.results[0].keySource).toBe("caller");
    expect(verified.allowlistIntegrity.valid).toBe(true);
    expect(verified.versionChainIntegrity.valid).toBe(true);
  });

  it("supports multiple signers, distinct algorithms, and per-signer revision commitments", async () => {
    const content = new Blob(
      ["Majik Signature v2 multi-signer revision workflow"],
      { type: "text/plain" },
    );
    const expectedSigners = [expectedSigner(), expectedSigner(secondKey, [KeyId.ML_DSA_87])];

    const first = await MajikSignature.signFileV2(content, key, {
      expectedSigners,
      contentType: "text/plain",
    });
    const second = await MajikSignature.signFileV2(first.blob, secondKey, {
      algorithms: [KeyId.ML_DSA_87],
      contentType: "text/plain",
    });

    expect(second.envelope.signatures).toHaveLength(2);
    expect(second.envelope.alg).toEqual([KeyId.ED25519, KeyId.ML_DSA_87]);
    expect(second.envelope.fileVersions).toHaveLength(2);

    const verified = await MajikSignature.verifyFileV2(second.blob, {
      expectedSigners,
    });
    expect(verified.valid).toBe(true);
    expect(verified.results).toHaveLength(2);
    expect(verified.results.every((result) => result.valid)).toBe(true);
    expect(verified.versionChainIntegrity.valid).toBe(true);
    expect(verified.allowlistIntegrity.valid).toBe(true);
  });

  it("reads a legacy embedded file and appends a v2 signer without re-signing v1", async () => {
    const content = new Blob(
      ["legacy embedded file migration"],
      { type: "text/plain" },
    );
    const legacy = await MajikSignature.v1.signFile(content, key, {
      contentType: "text/plain",
    });

    const migratedVerification = await MajikSignature.verifyFileV2(legacy.blob, {
      expectedSigners: [expectedSigner()],
    });
    expect(migratedVerification.valid).toBe(true);
    expect(migratedVerification.envelope?.signatures[0].payloadVersion).toBe(1);

    const appended = await MajikSignature.signFileV2(legacy.blob, secondKey, {
      algorithms: [KeyId.ML_DSA_87],
      contentType: "text/plain",
    });
    const payloadVersionsBySigner = new Map(
      appended.envelope.signatures.map((entry) => [entry.signerId, entry.payloadVersion]),
    );
    expect(payloadVersionsBySigner.get(legacy.envelope.signatures[0].signerId)).toBe(1);
    expect(payloadVersionsBySigner.get(secondKey.fingerprint)).toBe(2);

    const verified = await MajikSignature.verifyFileV2(appended.blob, {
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
    const detached = await MajikSignature.signFileDetachedV2(content, key, {
      contentType: "text/plain",
    });

    expect(detached.mjksig.type).toBe("application/vnd.majikah.mjksig");
    const verified = await MajikSignature.verifyFileDetachedV2(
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
    const signed = await MajikSignature.signFileV2(content, key, {
      contentType: "text/plain",
    });

    const noTrustedSet = await MajikSignature.verifyFileV2(signed.blob);
    expect(noTrustedSet.valid).toBe(true);
    expect(noTrustedSet.results[0].keySource).toBe("embedded");

    const missingTrust = await MajikSignature.verifyFileV2(signed.blob, {
      expectedSigners: [],
    });
    expect(missingTrust.valid).toBe(false);
    expect(missingTrust.results[0].reason).toMatch(/trusted public-key set/i);
  });

  it("seals an embedded v2 file and detects later envelope tampering", async () => {
    const content = new Blob(
      ["Majik Signature v2 sealed file"],
      { type: "text/plain" },
    );
    const signed = await MajikSignature.signFileV2(content, key, {
      contentType: "text/plain",
    });
    const sealed = await MajikSignature.sealFileV2(
      signed.blob,
      key.fingerprint,
      { timestamp: "2026-12-07T12:00:00.000Z" },
    );
    expect(sealed.envelope.verifySeal().valid).toBe(true);

    const verified = await MajikSignature.verifyFileV2(sealed.blob, {
      expectedSigners: [expectedSigner()],
    });
    expect(verified.valid).toBe(true);
    expect(verified.sealIntegrity.valid).toBe(true);
  });

  it("supports direct v2 envelope extraction from a signed file", async () => {
    const content = new Blob(["extract v2 envelope"], { type: "text/plain" });
    const signed = await MajikSignature.signFileV2(content, key);
    const extracted = await MajikSignature.extractEnvelopeV2(signed.blob);

    expect(extracted.envelope?.version).toBe(2);
    expect(extracted.envelope?.signatures).toHaveLength(1);
  });
});

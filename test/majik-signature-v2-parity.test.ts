import { beforeAll, describe, expect, it } from "vitest";
import type { MajikKey } from "@majikah/majik-key";
import { KeyId } from "@majikah/majik-key";
import { getTestKey } from "./helpers/crypto.js";
import { MajikSignature } from "../src/majik-signature.js";
import { MajikSignatureRecordV2 } from "../src/protocol/v2/signature.js";
import { HASH_ALGORITHM_ID, MajikHash } from "../src/core/hash/index.js";
import type { ExpectedSignerV2 } from "../src/protocol/v2/types.js";

describe("Majik Signature V2 V1-parity and revision-aware verification", () => {
  let key: MajikKey;
  let secondKey: MajikKey;

  beforeAll(async () => {
    [key, secondKey] = await Promise.all([getTestKey(), getTestKey()]);
  }, 120000);

  function expectedSigner(signerKey: MajikKey = key): ExpectedSignerV2 {
    return MajikSignature.expectedSignerFromKey(signerKey, [
      KeyId.ED25519,
      KeyId.ML_DSA_87,
    ]);
  }

  it("verifies historical signers as commitments through the ordinary embedded-file API", async () => {
    const first = await MajikSignature.signFile(
      new Blob(["V2 parity revision one"], { type: "text/plain" }),
      key,
      {
        timestamp: "2026-08-02T10:00:00.000Z",
        hashAlgorithm: HASH_ALGORITHM_ID.SHA3_512,
        contentType: "text/plain",
      },
    );
    const second = await MajikSignature.signFile(
      new Blob(["V2 parity revision two"], { type: "text/plain" }),
      secondKey,
      {
        existingEnvelope: first.envelope,
        timestamp: "2026-08-02T10:05:00.000Z",
        contentType: "text/plain",
      },
    );

    const verification = await MajikSignature.verifyFile(second.blob, {
      expectedSigners: [expectedSigner(), expectedSigner(secondKey)],
    });

    expect(verification.valid).toBe(true);
    expect(verification.revisionAware).toBe(true);
    expect(verification.fileContentValid).toBe(true);
    expect(verification.versionChainIntegrity.valid).toBe(true);
    expect(verification.results).toHaveLength(2);
    expect(verification.results[0]).toMatchObject({
      valid: true,
      commitmentOnly: true,
      revisionVersion: 1,
      keySource: "caller",
    });
    expect(verification.results[1]).toMatchObject({
      valid: true,
      revisionVersion: 2,
      keySource: "caller",
    });
    expect(verification.results[1].commitmentOnly).toBeUndefined();

    const tierOne = await MajikSignature.verifyFileChain(second.blob, {
      expectedSigners: [expectedSigner(), expectedSigner(secondKey)],
    });
    expect(tierOne.chainValid).toBe(true);
    expect(tierOne.latest.valid).toBe(true);
    expect(tierOne.history).toHaveLength(1);
    expect(tierOne.history[0]).toMatchObject({
      valid: true,
      commitmentOnly: true,
      revisionVersion: 1,
    });
  });

  it("applies the same revision-aware semantics to detached V2 verification", async () => {
    const first = await MajikSignature.signFileDetached(
      new Blob(["detached V2 revision one"], { type: "text/plain" }),
      key,
      { timestamp: "2026-08-02T11:00:00.000Z", contentType: "text/plain" },
    );
    const second = await MajikSignature.signFileDetached(
      new Blob(["detached V2 revision two"], { type: "text/plain" }),
      secondKey,
      {
        existingEnvelope: first.envelope,
        timestamp: "2026-08-02T11:05:00.000Z",
        contentType: "text/plain",
      },
    );
    const trusted = {
      expectedSigners: [expectedSigner(), expectedSigner(secondKey)],
    };

    const verification = await MajikSignature.verifyFileDetached(
      second.blob,
      second.mjksig,
      trusted,
    );
    expect(verification.valid).toBe(true);
    expect(verification.results[0].commitmentOnly).toBe(true);
    expect(verification.results[1].commitmentOnly).toBeUndefined();

    const detachedAlias = await MajikSignature.verifyFileDetachedChain(
      second.blob,
      second.mjksig,
      trusted,
    );
    expect(detachedAlias.chainValid).toBe(true);
    expect(detachedAlias.history).toHaveLength(1);

    const tierOne = await MajikSignature.verifyDetachedChain(
      second.blob,
      second.mjksig,
      trusted,
    );
    expect(tierOne.chainValid).toBe(true);
    expect(tierOne.history).toHaveLength(1);
    expect(tierOne.latest.valid).toBe(true);

    const tampered = await MajikSignature.verifyFileDetached(
      new Blob(["tampered detached V2 revision"], { type: "text/plain" }),
      second.mjksig,
      trusted,
    );
    expect(tampered.valid).toBe(false);
    expect(tampered.fileContentValid).toBe(false);

    const embedded = await MajikSignature.signFile(
      new Blob(["embedded file must not be accepted as detached input"], { type: "text/plain" }),
      key,
      { contentType: "text/plain" },
    );
    await expect(
      MajikSignature.verifyFileDetached(embedded.blob, second.mjksig, trusted),
    ).rejects.toThrow(/clean file bytes without an embedded signature envelope/i);
  });

  it("provides V1-parity signer inspection, preflight, sealing, and anchor helpers", async () => {
    const signer = expectedSigner();
    const signed = await MajikSignature.signFile(
      new Blob(["V2 envelope inspection"], { type: "text/plain" }),
      key,
      {
        contentType: "text/plain",
        policy: {
          signers: { mode: "allowlist", allowedSigners: [signer, expectedSigner(secondKey)] },
          algorithms: { mode: "issuer" },
        },
      },
    );

    expect(await MajikSignature.isSigned(signed.blob)).toBe(true);
    expect(await MajikSignature.hasSignature(signed.blob)).toBe(true);
    expect(await MajikSignature.extractFrom(signed.blob)).toHaveLength(1);
    expect((await MajikSignature.stripFrom(signed.blob)).size).toBeGreaterThan(0);
    expect(await MajikSignature.isMultiSig(signed.blob)).toBe(true);
    expect(await MajikSignature.getAllowlist(signed.blob)).toHaveLength(2);
    expect(await MajikSignature.getIssuer(signed.blob)).toMatchObject({
      signerId: key.fingerprint,
      hasSigned: true,
    });
    expect(await MajikSignature.getSignatories(signed.blob)).toMatchObject({
      signed: [{ signerId: key.fingerprint, hasSigned: true }],
      pending: [{ signerId: secondKey.fingerprint, hasSigned: false }],
    });
    expect(await MajikSignature.canSign(signed.blob, expectedSigner(secondKey))).toEqual({
      permitted: true,
    });

    const sealed = await MajikSignature.seal(signed.blob, key, {
      timestamp: "2026-08-02T12:00:00.000Z",
    });
    expect(sealed.sealInfo.sealedBy).toBe(key.fingerprint);
    expect(await MajikSignature.verifySeal(sealed.blob)).toMatchObject({ valid: true });
    expect(await MajikSignature.getSealInfo(sealed.blob)).toEqual(sealed.sealInfo);
    expect(await MajikSignature.isSealed(sealed.blob)).toBe(true);
    expect((await MajikSignature.getEnvelopeInfo(sealed.blob))?.isSealed).toBe(true);
    expect(await MajikSignature.canSign(sealed.blob, expectedSigner(secondKey))).toMatchObject({
      permitted: false,
    });
    expect(await MajikSignature.canAnchor(sealed.blob)).toEqual({ permitted: true });
    expect(MajikSignature.buildChainAnchorMemo(sealed.sealInfo.hash)).toMatch(
      /^majik-notary-v-1:/,
    );

    const anchor = {
      version: 2 as const,
      id: "notary:test-transaction-1",
      chain: "solana",
      network: "devnet",
      digest: sealed.sealInfo.hash,
      memo: "majik-notary-v2:test",
      txSignature: "test-transaction-signature",
      slot: 123,
      blockTime: 1_765_000_000,
      confirmedAt: "2026-08-02T12:01:00.000Z",
      status: "confirmed" as const,
    };
    const anchored = await MajikSignature.registerChainAnchor(sealed.blob, anchor);
    expect(await MajikSignature.getChainAnchors(anchored.blob)).toEqual([anchor]);
  });

  it("verifies revision-aware envelopes in buffered and streaming MJKSMAP workflows", async () => {
    const first = await MajikSignature.signFile(
      new Blob(["batch historical revision one"], { type: "text/plain" }),
      key,
      {
        timestamp: "2026-08-02T16:00:00.000Z",
        hashAlgorithm: HASH_ALGORITHM_ID.SHA3_512,
        contentType: "text/plain",
      },
    );
    const latestContent = new Blob(["batch historical revision two"], {
      type: "text/plain",
    });
    const second = await MajikSignature.signFile(latestContent, secondKey, {
      existingEnvelope: first.envelope,
      timestamp: "2026-08-02T16:05:00.000Z",
      contentType: "text/plain",
    });
    const map = MajikSignature.Map.empty().withEntry({
      path: "revisioned/document.txt",
      contentHash: second.signature.contentHash.toJSON(),
      envelope: second.envelope.toJSON(),
    });
    const trusted = {
      expectedSigners: [expectedSigner(), expectedSigner(secondKey)],
      allowEmbeddedSigners: false,
    };

    const buffered = await MajikSignature.verifyFilesFromMjksMap(
      map,
      [{ path: "revisioned/document.txt", blob: second.blob }],
      trusted,
    );
    expect(buffered[0].status).toBe("verified");
    expect(buffered[0].verification?.valid).toBe(true);
    expect(buffered[0].verification?.revisionAware).toBe(true);
    expect(buffered[0].verification?.fileContentValid).toBe(true);
    expect(buffered[0].verification?.results[0]).toMatchObject({
      valid: true,
      commitmentOnly: true,
      revisionVersion: 1,
    });
    expect(buffered[0].verification?.results[1]).toMatchObject({
      valid: true,
      revisionVersion: 2,
    });

    const streamed = await MajikSignature.verifyFilesFromMjksMapStream(
      map,
      [{ path: "revisioned/document.txt", source: latestContent }],
      trusted,
    );
    expect(streamed[0].status).toBe("verified");
    expect(streamed[0].verification?.valid).toBe(true);
    expect(streamed[0].verification?.results[0].commitmentOnly).toBe(true);
    expect(streamed[0].verification?.results[1].commitmentOnly).toBeUndefined();
  });

  it("normalizes mixed keys and supports digest-only and key-based verification", async () => {
    const mixed = MajikSignature.normalizeExpectedOrder([
      key,
      expectedSigner(secondKey),
    ]);
    expect(mixed.map((entry) => entry.signerId)).toEqual([
      key.fingerprint,
      secondKey.fingerprint,
    ]);

    const content = new TextEncoder().encode("V2 digest-only parity");
    const digest = MajikHash.digest(content, HASH_ALGORITHM_ID.SHA3_512);
    const signature = await MajikSignatureRecordV2.signHash(digest, key, {
      timestamp: "2026-08-02T13:00:00.000Z",
    });
    const expected = expectedSigner(key);
    const digestResult = await MajikSignature.verifyDigest(digest, signature, expected);
    expect(digestResult.valid).toBe(true);
    expect(digestResult.commitmentOnly).toBe(true);

    const keyResult = await MajikSignature.verifyWithKey(
      content,
      signature,
      key,
    );
    expect(keyResult.valid).toBe(true);
    expect(MajikSignature.listHandlers().length).toBeGreaterThan(0);
  });
});

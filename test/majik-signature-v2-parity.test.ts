import { beforeAll, describe, expect, it } from "vitest";
import { readFileSync } from "node:fs";
import { zipSync, strToU8 } from "fflate";
import { toZippable } from "../src/core/embed/utils.js";
import type { MajikKey } from "@majikah/majik-key";
import { KeyId } from "@majikah/majik-key";
import { getTestKey } from "./helpers/crypto.js";
import { MajikSignature } from "../src/majik-signature.js";
import { OfficeHandler } from "../src/core/embed/handlers/office.js";
import { MajikSignatureEnvelopeV2 } from "../src/protocol/v2/envelope.js";
import { MajikSignatureRecordV2 } from "../src/protocol/v2/signature.js";
import { HASH_ALGORITHM_ID, MajikHash } from "../src/core/hash/index.js";
import type { ExpectedSignerV2 } from "../src/protocol/v2/types.js";

async function withTimezone<T>(timezone: string, action: () => Promise<T>): Promise<T> {
  const previousTimezone = process.env.TZ;
  try {
    process.env.TZ = timezone;
    return await action();
  } finally {
    if (previousTimezone === undefined) {
      delete process.env.TZ;
    } else {
      process.env.TZ = previousTimezone;
    }
  }
}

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

  it("verifies detached ODT signatures over the exact original ZIP bytes", async () => {
    const mimeType = "application/vnd.oasis.opendocument.text";
    const odtBytes = zipSync(
      toZippable({
        mimetype: strToU8(mimeType),
        "content.xml": strToU8("<office:document-content/>"),
        "META-INF/manifest.xml": strToU8("<manifest:manifest/>"),
      }),
      { level: 0 },
    );
    const document = new Blob([odtBytes], { type: mimeType });
    const signed = await MajikSignature.signFileDetached(document, key, {
      contentType: mimeType,
    });

    expect(signed.signature.contentHash.equals(MajikHash.digest(odtBytes))).toBe(true);

    const verification = await MajikSignature.verifyFileDetached(
      document,
      signed.mjksig,
      { expectedSigners: [expectedSigner()] },
    );
    expect(verification.valid).toBe(true);
    expect(verification.fileContentValid).toBe(true);
  });

  it("verifies the Rust LibreOffice ODT fixture against its original detached sidecar", async () => {
    const mimeType = "application/vnd.oasis.opendocument.text";
    const documentBytes = new Uint8Array(
      readFileSync(
        new URL("./fixtures/rust-detached/Signed_test%20sign.odt", import.meta.url),
      ),
    );
    const sidecarBytes = new Uint8Array(
      readFileSync(
        new URL("./fixtures/rust-detached/Signed_test%20sign.odt.mjksig", import.meta.url),
      ),
    );
    const document = new Blob([documentBytes], { type: mimeType });

    // The historical webapp fixture was canonicalized in the Manila browser
    // environment. fflate 0.8.4 writes ZIP DOS timestamps using local Date
    // getters, while CANONICAL_MTIME is a UTC instant. Reproduce the original
    // signing timezone for every legacy-canonicalization API exercised below.
    const legacyCanonicalBytes = await withTimezone(
      "Asia/Manila",
      () => new OfficeHandler().strip(documentBytes),
    );
    expect(
      MajikHash.digest(legacyCanonicalBytes, activeContentHash.alg).equals(activeContentHash),
      JSON.stringify({
        expected: activeContentHash.toJSON(),
        actual: MajikHash.digest(legacyCanonicalBytes, activeContentHash.alg).toJSON(),
        canonicalSize: legacyCanonicalBytes.length,
        timezone: "Asia/Manila",
      }, null, 2),
    ).toBe(true);

    const verification = await withTimezone(
      "Asia/Manila",
      () => MajikSignature.verifyFileDetached(document, sidecarBytes),
    );

    expect(verification.handler).toBe("Office (DOCX/XLSX/PPTX/ODF)");
    expect(verification.valid).toBe(true);
    expect(verification.fileContentValid).toBe(true);
    expect(verification.results).toHaveLength(1);
    expect(verification.results[0]?.valid).toBe(true);

    const signature = verification.envelope?.signatures[0];
    if (!signature) throw new Error("Rust fixture contains no signature record");
    expect(
      signature.contentHash.equals(
        MajikHash.digest(documentBytes, signature.contentHash.alg),
      ),
    ).toBe(true);
  });

  it("retries the canonicalized ZIP representation for legacy detached ODT signatures", async () => {
    const mimeType = "application/vnd.oasis.opendocument.text";
    const zippable = toZippable({
      mimetype: strToU8(mimeType),
      "content.xml": strToU8("<office:document-content/>"),
      "META-INF/manifest.xml": strToU8("<manifest:manifest/>"),
    });
    // toZippable() assigns an explicit timestamp to every entry, so override
    // the entry itself; a top-level zipSync() mtime does not replace it.
    zippable.mimetype = [
      zippable.mimetype[0],
      { mtime: new Date("2000-01-01T00:00:00.000Z") },
    ];
    const originalBytes = zipSync(zippable, { level: 0 });
    const document = new Blob([originalBytes], { type: mimeType });
    const canonicalBytes = await new OfficeHandler().strip(originalBytes);
    const rawHash = MajikHash.digest(originalBytes);
    const canonicalHash = MajikHash.digest(canonicalBytes);
    expect(canonicalHash.equals(rawHash)).toBe(false);

    // Simulate an older TypeScript detached signature that committed to the
    // canonical ZIP bytes produced by OfficeHandler.strip(), not the original
    // ZIP package bytes.
    const legacySignature = await MajikSignatureRecordV2.sign(
      canonicalBytes,
      key,
      { contentType: mimeType },
    );
    const legacyEnvelope = MajikSignatureEnvelopeV2.empty().withSignature(
      legacySignature,
    );

    const verification = await MajikSignature.verifyFileDetached(
      document,
      legacyEnvelope.toMJKSIGBytes(),
      { expectedSigners: [expectedSigner()] },
    );
    expect(verification.valid).toBe(true);
    expect(verification.fileContentValid).toBe(true);
    expect(verification.results).toHaveLength(1);
    expect(verification.results[0]?.valid).toBe(true);

    const path = "legacy-canonical/test.odt";
    const map = MajikSignature.Map.empty().withEntry({
      path,
      contentHash: legacySignature.contentHash.toJSON(),
      size: originalBytes.byteLength,
      mimeType,
      envelope: legacyEnvelope.toJSON(),
    });
    const batchVerification = await withTimezone(
      "Asia/Manila",
      () => MajikSignature.verifyFilesFromMjksMap(
        map,
        [{ path, blob: document }],
      ),
    );
    expect(batchVerification).toHaveLength(1);
    expect(batchVerification[0]?.status).toBe("verified");
    expect(batchVerification[0]?.verification?.valid).toBe(true);
  });

  it("verifies the TypeScript webapp ODT fixture against its active content commitment", async () => {
    const mimeType = "application/vnd.oasis.opendocument.text";
    const documentBytes = new Uint8Array(
      readFileSync(
        new URL("./fixtures/v2-detached/test%20sign.odt", import.meta.url),
      ),
    );
    const sidecarBytes = new Uint8Array(
      readFileSync(
        new URL("./fixtures/v2-detached/test%20sign.odt.mjksig", import.meta.url),
      ),
    );
    const document = new Blob([documentBytes], { type: mimeType });
    const fixtureEnvelope = await MajikSignatureEnvelopeV2.fromMJKSIG(sidecarBytes);
    const fixtureSignature = fixtureEnvelope.signatures[0];
    if (!fixtureSignature) throw new Error("TypeScript fixture contains no signature record");

    // A revision-aware envelope's first signature may refer to an older
    // revision. The current file must be compared with the latest fileVersions
    // commitment; ordinary envelopes use the signer's contentHash.
    const activeContentHash =
      fixtureEnvelope.fileVersions.at(-1)?.contentHash ??
      fixtureSignature.contentHash;
    const rawMatches = activeContentHash.equals(
      MajikHash.digest(documentBytes, activeContentHash.alg),
    );
    // This is a historical canonicalized-ZIP signature, not a raw-byte one.
    // Do not independently assert that the current source-tree OfficeHandler
    // reproduces the published legacy package's ZIP output here. The actual
    // detached verifier below must exercise its compatibility fallback.
    expect(
      rawMatches,
      JSON.stringify({
        revisionAware: fixtureEnvelope.fileVersions.length > 0,
        activeContentHash: activeContentHash.toJSON(),
        rawDigest: MajikHash.digest(documentBytes, activeContentHash.alg).toJSON(),
      }, null, 2),
    ).toBe(false);

    const verification = await MajikSignature.verifyFileDetached(
      document,
      sidecarBytes,
    );

    expect(verification.handler).toBe("Office (DOCX/XLSX/PPTX/ODF)");
    expect(
      verification.valid,
      JSON.stringify({
        reason: verification.reason,
        fileContentValid: verification.fileContentValid,
        results: verification.results,
        policyIntegrity: verification.policyIntegrity,
        versionChainIntegrity: verification.versionChainIntegrity,
        sealIntegrity: verification.sealIntegrity,
      }, null, 2),
    ).toBe(true);
    expect(verification.fileContentValid).toBe(true);
    expect(verification.results).toHaveLength(1);
    expect(verification.results[0]?.valid).toBe(true);

    const envelope = verification.envelope;
    if (!envelope) throw new Error("Detached verification did not return its envelope");
    const signature = envelope.signatures[0];
    if (!signature) throw new Error("TypeScript fixture contains no signature record");

    const path = "legacy/test sign.odt";
    const map = MajikSignature.Map.empty().withEntry({
      path,
      contentHash: activeContentHash.toJSON(),
      size: documentBytes.byteLength,
      mimeType,
      envelope: envelope.toJSON(),
    });
    const batchVerification = await MajikSignature.verifyFilesFromMjksMap(
      map,
      [{ path, blob: document }],
    );
    expect(batchVerification).toHaveLength(1);
    expect(batchVerification[0]?.status).toBe("verified");
    expect(batchVerification[0]?.verification?.valid).toBe(true);

    const fixtureSigners: ExpectedSignerV2[] = envelope.signatures.map((entry) => ({
      signerId: entry.signerId,
      keys: entry.keys.map((key) => ({
        id: key.id,
        publicKey: key.publicKey,
      })),
    }));
    const expectedOrder = [...envelope.signatures]
      .sort((left, right) => left.timestamp.localeCompare(right.timestamp))
      .map((entry) => entry.signerId);
    const orderSigners = expectedOrder.map((signerId) =>
      fixtureSigners.find((entry) => entry.signerId === signerId)!,
    );
    const orderVerification = await withTimezone(
      "Asia/Manila",
      () => MajikSignature.verifyDetachedOrder(
        document,
        envelope,
        orderSigners,
      ),
    );
    expect(orderVerification.valid).toBe(true);
    expect(orderVerification.fileContentValid).toBe(true);

    // A one-version chain can be fully checked with only the final file.
    // Longer chains require their historical source files, which this fixture
    // pair intentionally does not bundle.
    if (envelope.fileVersions.length === 1) {
      const revisionVerification = await withTimezone(
        "Asia/Manila",
        () => MajikSignature.verifyDetachedRevisions(
          document,
          [],
          envelope,
        ),
      );
      expect(revisionVerification.allValid).toBe(true);
    }
  });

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
    const historicalResult = verification.results.find(
      (result) => result.revisionVersion === 1,
    );
    const latestResult = verification.results.find(
      (result) => result.revisionVersion === 2,
    );
    expect(historicalResult).toMatchObject({
      valid: true,
      commitmentOnly: true,
      revisionVersion: 1,
      keySource: "caller",
    });
    expect(latestResult).toMatchObject({
      valid: true,
      revisionVersion: 2,
      keySource: "caller",
    });
    expect(latestResult?.commitmentOnly).toBeUndefined();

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
    expect(verification.results.find((result) => result.revisionVersion === 1)?.commitmentOnly).toBe(true);
    expect(verification.results.find((result) => result.revisionVersion === 2)?.commitmentOnly).toBeUndefined();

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

    // V1 accepts an accidentally embedded envelope on detached verification:
    // it validates/strips that envelope before hashing the detached content.
    const embedded = await MajikSignature.signFile(
      new Blob(["detached V2 revision two"], { type: "text/plain" }),
      key,
      { contentType: "text/plain" },
    );
    const embeddedInput = await MajikSignature.verifyFileDetached(
      embedded.blob,
      second.mjksig,
      trusted,
    );
    expect(embeddedInput.valid).toBe(true);
    expect(embeddedInput.fileContentValid).toBe(true);

    const orderAlias = await MajikSignature.verifyDetachedOrder(
      second.blob,
      second.envelope,
      [expectedSigner(), expectedSigner(secondKey)],
    );
    expect(orderAlias.valid).toBe(true);

    const revisionsAlias = await MajikSignature.verifyDetachedRevisions(
      embedded.blob,
      [first.blob],
      second.envelope,
      trusted,
    );
    expect(revisionsAlias.allValid).toBe(true);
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
    expect(await MajikSignature.Map.isMJKSMAP(map.toMJKSMAPBytes())).toBe(true);
    expect(map.isValid()).toBe(true);
    expect(map.getEntry("revisioned/document.txt")?.path).toBe("revisioned/document.txt");
    expect(map.hasEntry("revisioned/document.txt")).toBe(true);
    expect(map.getEnvelope("revisioned/document.txt")?.signatures).toHaveLength(2);
    expect(map.getAllEnvelopes()).toHaveLength(1);
    await expect(map.findEntry("revisioned/document.txt", latestContent)).resolves.toMatchObject({
      found: true,
      hashMatches: true,
    });
    await expect(map.findEntriesByHash(latestContent)).resolves.toHaveLength(1);
    await expect(map.resolveEntry("renamed/document.txt", latestContent)).resolves.toMatchObject({
      status: "relocated",
      originalPath: "revisioned/document.txt",
    });
    expect(map.withoutEntry("revisioned/document.txt").hasEntry("revisioned/document.txt")).toBe(false);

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
    const bufferedResults = buffered[0].verification?.results ?? [];
    expect(bufferedResults.find((result) => result.revisionVersion === 1)).toMatchObject({
      valid: true,
      commitmentOnly: true,
      revisionVersion: 1,
    });
    expect(bufferedResults.find((result) => result.revisionVersion === 2)).toMatchObject({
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
    expect(streamed[0].verification?.results.find((result) => result.revisionVersion === 1)?.commitmentOnly).toBe(true);
    expect(streamed[0].verification?.results.find((result) => result.revisionVersion === 2)?.commitmentOnly).toBeUndefined();
  });

  it("preserves V1 envelope predicates and allowlist-only checks with strict V2 issuer policy", async () => {
    const empty = MajikSignature.Envelope.empty();
    expect(empty.isFirstSigner()).toBe(true);
    expect(empty.hasAllowlist()).toBe(false);
    expect(empty.isMultiSig()).toBe(false);
    expect(empty.hasMultipleSignatories()).toBe(false);
    expect(empty.getEnvelopeInfo().isMultiSig).toBe(false);
    expect(empty.isValid()).toBe(true);

    const restricted = empty.withPolicy(
      {
        signers: {
          mode: "allowlist",
          allowedSigners: [expectedSigner(key), expectedSigner(secondKey)],
        },
        algorithms: { mode: "issuer" },
      },
      key.fingerprint,
    );

    // checkAllowlist remains a pure membership check. V2's stronger policy
    // invariant requires the issuer to be explicitly included in the allowlist.
    expect(restricted.isFirstSigner()).toBe(true);
    expect(restricted.hasAllowlist()).toBe(true);
    expect(restricted.isMultiSig()).toBe(true);
    expect(restricted.hasMultipleSignatories()).toBe(false);
    expect(restricted.isIssuer(key)).toBe(true);
    expect(restricted.isIssuer(key.fingerprint)).toBe(true);
    expect(restricted.checkAllowlist(expectedSigner(key))).toMatchObject({
      permitted: true,
      entry: { signerId: key.fingerprint },
    });
    const mismatchedKeys: ExpectedSignerV2 = {
      signerId: key.fingerprint,
      keys: expectedSigner(key).keys.map((entry) => ({
        id: entry.id,
        publicKey: "AA==",
      })),
    };
    expect(restricted.checkAllowlist(mismatchedKeys)).toMatchObject({
      permitted: false,
      entry: null,
    });
    expect(restricted.assertCanSign(expectedSigner(key))).toBeUndefined();
    expect(restricted.canSign(expectedSigner(key))).toMatchObject({ permitted: true });
    expect(restricted.getEnvelopeInfo().isMultiSig).toBe(true);

    const algorithmRestricted = empty.withPolicy(
      {
        signers: {
          mode: "allowlist",
          allowedSigners: [expectedSigner(key), expectedSigner(secondKey)],
        },
        algorithms: {
          mode: "allowlist",
          allowedAlgorithms: [KeyId.ED25519],
        },
      },
      key.fingerprint,
    );
    // The algorithm policy applies to the issuer as well as every other signer.
    expect(algorithmRestricted.canSign(expectedSigner(key)).permitted).toBe(false);

    const issuerSigned = await MajikSignature.signFile(
      new Blob(["issuer is allowlisted"], { type: "text/plain" }),
      key,
      {
        existingEnvelope: restricted,
        contentType: "text/plain",
      },
    );
    expect(issuerSigned.envelope.isFirstSigner()).toBe(false);
    expect(issuerSigned.envelope.hasMultipleSignatories()).toBe(false);
    expect(issuerSigned.envelope.isValid()).toBe(true);

    const secondSigned = await MajikSignature.signFile(
      issuerSigned.blob,
      secondKey,
      { contentType: "text/plain" },
    );
    expect(secondSigned.envelope.hasMultipleSignatories()).toBe(true);
    expect(secondSigned.envelope.isValid()).toBe(true);
  });

  it("supports V1-style MajikKey file verification and fixed-key compatibility projection", async () => {
    const signed = await MajikSignature.signFile(
      new Blob(["verify V2 file using MajikKey"], { type: "text/plain" }),
      key,
      { contentType: "text/plain" },
    );
    const embedded = await MajikSignature.verifyFileWithKey(signed.blob, key);
    expect(embedded.valid).toBe(true);
    expect(embedded.results).toHaveLength(1);
    expect(embedded.results[0].keySource).toBe("caller");

    const detached = await MajikSignature.signFileDetached(
      new Blob(["verify detached V2 file using MajikKey"], { type: "text/plain" }),
      key,
      { contentType: "text/plain" },
    );
    const detachedVerification = await MajikSignature.verifyFileDetachedWithKey(
      detached.blob,
      detached.envelope,
      key,
    );
    expect(detachedVerification.valid).toBe(true);
    expect(detachedVerification.results).toHaveLength(1);
    expect(detachedVerification.results[0].keySource).toBe("caller");

    const recordExpected = MajikSignatureRecordV2.expectedSignerFromKey(key);
    expect(recordExpected.signerId).toBe(key.fingerprint);
    expect(recordExpected.keys.map((entry) => entry.id)).toEqual([
      KeyId.ED25519,
      KeyId.ML_DSA_87,
    ]);

    const legacyKeys = MajikSignature.publicKeysFromMajikKey(key);
    expect(legacyKeys.signerId).toBe(key.fingerprint);
    expect(legacyKeys.edPublicKey).toBeInstanceOf(Uint8Array);
    expect(legacyKeys.mlDsaPublicKey).toBeInstanceOf(Uint8Array);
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

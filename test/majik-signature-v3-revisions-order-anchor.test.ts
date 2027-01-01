import { beforeAll, describe, expect, it } from "vitest";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { KeyId, type MajikKey } from "@majikah/majik-key";
import { HASH_ALGORITHM_ID, MajikHash } from "../src/core/hash/index.js";
import { MajikSignature } from "../src/majik-signature.js";
import { MajikSignatureRecordV3 } from "../src/protocol/v3/signature.js";
import { MajikSignatureEnvelopeV3 } from "../src/protocol/v3/envelope.js";
import { buildRevisionChainHashV3, buildRevisionChainPayloadV3, verifyRevisionChainV3, type RevisionChainEntryV3 } from "../src/protocol/v3/revisions.js";
import { buildSigningOrderPayloadV3, MajikSignatureOrderV3 } from "../src/protocol/v3/order.js";
import {
  buildChainAnchorPayloadV3,
  createChainAnchorRequestV3,
  verifyChainAnchorV3,
  type ChainAnchorEvidenceV3,
} from "../src/protocol/v3/anchor.js";
import type { ExpectedSignerV3 } from "../src/protocol/v3/types.js";
import { getTestKey } from "./helpers/crypto.js";

const STAMP = "2026-12-31T12:00:00.000Z";
const ALGORITHMS = [KeyId.ED25519, KeyId.ML_DSA_87] as const;
const FIXTURES_DIR = join(dirname(fileURLToPath(import.meta.url)), "fixtures");

function loadPdfFixture(): Uint8Array {
  return new Uint8Array(readFileSync(join(FIXTURES_DIR, "sample.pdf")));
}

function expectedSigner(key: MajikKey): ExpectedSignerV3 {
  return MajikSignatureRecordV3.expectedSignerFromKey(key, ALGORITHMS);
}

function toHex(bytes: Uint8Array): string {
  return Array.from(bytes, (byte) => byte.toString(16).padStart(2, "0")).join("");
}

describe("Majik Signature V3 revisions, signing order, and external anchors", () => {

  it("matches independently computed deterministic V3 protocol vectors", () => {
    const revisionInput = {
      version: 3 as const,
      fileId: "vector-file",
      revision: 1,
      contentHash: MajikHash.digest("sample-content", HASH_ALGORITHM_ID.SHA_256).toJSON(),
      signerId: "signer-1",
      signedAt: "2026-01-01T00:00:00.000Z",
    };
    const revisionPayload = buildRevisionChainPayloadV3(revisionInput);
    expect(toHex(revisionPayload)).toBe(
      "6d616a696b61682d7265766973696f6e2d636861696e2d76333aa66666696c6549646b766563746f722d66696c656776657273696f6e03687265766973696f6e01687369676e656441747818323032362d30312d30315430303a30303a30302e3030305a687369676e65724964687369676e65722d316b636f6e74656e7448617368a263616c676c686173683a7368612d3235366468617368582034a274f3b5b71d0b5d218b85da6d33bd622e75de61342941885bbd8eabcc8fb5",
    );
    expect(buildRevisionChainHashV3(revisionInput).toJSON()).toEqual({
      alg: "hash:sha3-512",
      hash: "b7cf727fd2478d6a55706765fee39995b7b7d98f42be099544058f022f736a8f57d35288e77c39e3ca679dabdf4550f0774fd0439be26d0633343789fd4da520",
    });

    const policyHash = MajikHash.fromBytes(
      Uint8Array.from({ length: 64 }, (_, index) => index),
      HASH_ALGORITHM_ID.SHA3_512,
    ).toJSON();
    const orderPayload = buildSigningOrderPayloadV3({
      version: 3,
      id: "order-1",
      envelopePolicyHash: policyHash,
      orderedSignerIds: ["issuer-1", "signer-2"],
      createdAt: "2026-01-01T00:00:00.000Z",
    });
    expect(toHex(orderPayload)).toBe(
      "6d616a696b61682d7369676e696e672d6f726465722d76333aa5626964676f726465722d316776657273696f6e03696372656174656441747818323032362d30312d30315430303a30303a30302e3030305a706f7264657265645369676e657249647382686973737565722d31687369676e65722d3272656e76656c6f7065506f6c69637948617368a263616c676d686173683a736861332d35313264686173685840000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f",
    );
    expect(MajikHash.digest(orderPayload, HASH_ALGORITHM_ID.SHA3_512).toJSON()).toEqual({
      alg: "hash:sha3-512",
      hash: "ca00869935db736962e72aa294bf7a5ca3b94b528052ee44594c3f89d959a003bf502480a6db1157b8e66a3e655faf8190b9fd8ae4d0363e07aa5bf8ff4245c7",
    });

    const sealHash = MajikHash.digest("seal-snapshot", HASH_ALGORITHM_ID.SHA3_256).toJSON();
    const anchorPayload = buildChainAnchorPayloadV3({
      version: 3,
      anchorId: "anchor-1",
      chain: "test-chain",
      network: "testnet",
      sealHash,
      createdAt: "2026-01-01T00:00:00.000Z",
    });
    expect(toHex(anchorPayload)).toBe(
      "6d616a696b61682d636861696e2d616e63686f722d76333aa665636861696e6a746573742d636861696e676e6574776f726b67746573746e65746776657273696f6e0368616e63686f72496468616e63686f722d31687365616c48617368a263616c676d686173683a736861332d323536646861736858207b77b9620f9f7d34a9c6e095a38422aca2c9337a60ad6edfee479e8d68e47638696372656174656441747818323032362d30312d30315430303a30303a30302e3030305a",
    );
    expect(MajikHash.digest(anchorPayload, HASH_ALGORITHM_ID.SHA3_512).toJSON()).toEqual({
      alg: "hash:sha3-512",
      hash: "fb1c4077ccbc61922bba34fd06c49577d6fa18b7b7e81fdc62165317f73266cbba4ee925a71f18207cee830df6ae9e4039bf5fa590e1b5209effa4eb18e4b371",
    });
  });
  let issuer: MajikKey;
  let signer: MajikKey;
  let expectedIssuer: ExpectedSignerV3;
  let expectedSignerDescriptor: ExpectedSignerV3;

  beforeAll(async () => {
    [issuer, signer] = await Promise.all([getTestKey(), getTestKey()]);
    expectedIssuer = expectedSigner(issuer);
    expectedSignerDescriptor = expectedSigner(signer);
  }, 120000);

  it("builds and verifies an authenticated sequential V3 revision chain", async () => {
    const fileId = "document-001";
    const firstBytes = new TextEncoder().encode("revision one");
    const firstContentHash = MajikHash.digest(firstBytes, HASH_ALGORITHM_ID.SHA3_256);
    const firstDescriptor = {
      version: 3 as const,
      fileId,
      revision: 1,
      contentHash: firstContentHash.toJSON(),
      signerId: issuer.fingerprint,
      signedAt: STAMP,
    };
    const firstHash = buildRevisionChainHashV3(firstDescriptor);
    const firstSignature = await MajikSignatureRecordV3.sign(firstBytes, issuer, {
      algorithms: ALGORITHMS,
      hashAlgorithm: HASH_ALGORITHM_ID.SHA3_256,
      policyHash: MajikHash.digest("revision policy"),
      versionChainHash: firstHash,
      timestamp: STAMP,
    });
    const secondBytes = new TextEncoder().encode("revision two");
    const secondContentHash = MajikHash.digest(secondBytes, HASH_ALGORITHM_ID.SHA3_256);
    const secondDescriptor = {
      version: 3 as const,
      fileId,
      revision: 2,
      contentHash: secondContentHash.toJSON(),
      signerId: signer.fingerprint,
      signedAt: STAMP,
      previousRevisionHash: firstHash.toJSON(),
    };
    const secondHash = buildRevisionChainHashV3(secondDescriptor);
    const secondSignature = await MajikSignatureRecordV3.sign(secondBytes, signer, {
      algorithms: ALGORITHMS,
      hashAlgorithm: HASH_ALGORITHM_ID.SHA3_256,
      policyHash: MajikHash.digest("revision policy"),
      versionChainHash: secondHash,
      timestamp: STAMP,
    });
    const chain: RevisionChainEntryV3[] = [
      { descriptor: firstDescriptor, revisionHash: firstHash.toJSON(), signature: firstSignature.toJSON() },
      { descriptor: secondDescriptor, revisionHash: secondHash.toJSON(), signature: secondSignature.toJSON() },
    ];
    const result = await verifyRevisionChainV3(chain, [expectedIssuer, expectedSignerDescriptor], {
      now: new Date(STAMP),
    });
    expect(result.valid).toBe(true);
    expect(result.chainIntegrity).toBe(true);
    expect(result.signaturesValid).toBe(true);
    expect(result.verifiedCount).toBe(2);
    expect(result.headHash).toEqual(secondHash.toJSON());
  });

  it("rejects reordered and tampered V3 revision-chain links", async () => {
    const bytes = new TextEncoder().encode("only revision");
    const hash = MajikHash.digest(bytes);
    const descriptor = {
      version: 3 as const,
      fileId: "document-tamper",
      revision: 1,
      contentHash: hash.toJSON(),
      signerId: issuer.fingerprint,
      signedAt: STAMP,
    };
    const chainHash = buildRevisionChainHashV3(descriptor);
    const signature = await MajikSignatureRecordV3.sign(bytes, issuer, {
      algorithms: ALGORITHMS,
      policyHash: MajikHash.digest("tamper policy"),
      versionChainHash: chainHash,
      timestamp: STAMP,
    });
    const entry: RevisionChainEntryV3 = {
      descriptor,
      revisionHash: chainHash.toJSON(),
      signature: signature.toJSON(),
    };
    const tampered = {
      ...entry,
      descriptor: { ...descriptor, revision: 2 },
    };
    const result = await verifyRevisionChainV3([tampered], [expectedIssuer], { now: new Date(STAMP) });
    expect(result.valid).toBe(false);
    expect(result.chainIntegrity).toBe(false);
    expect(result.failedRevisions).toContain(1);
  });

  it("verifies a separately signed V3 signing-order attestation against the actual envelope order", async () => {
    const envelope = await MajikSignature.v3.createEnvelope("ordered contract", issuer, {
      signers: { mode: "allowlist", allowedSigners: [expectedIssuer, expectedSignerDescriptor] },
      algorithms: { mode: "issuer" },
      requiredSigners: [issuer.fingerprint, signer.fingerprint],
      quorum: { minimumSigners: 2 },
      timestamp: STAMP,
    });
    const completed = await MajikSignature.v3.coSign("ordered contract", envelope, signer, { timestamp: STAMP });
    const order = await MajikSignatureOrderV3.create(
      completed,
      [issuer.fingerprint, signer.fingerprint],
      issuer,
      { createdAt: STAMP, id: "order-001" },
    );
    const result = await order.verify(completed, expectedIssuer, {
      content: "ordered contract",
      expectedSigners: [expectedSignerDescriptor],
      now: new Date(STAMP),
    });
    expect(result.valid).toBe(true);
    expect(result.cryptographicallyValid).toBe(true);
    expect(result.orderMatches).toBe(true);
    const identityUntrusted = await order.verify(completed, expectedIssuer, {
      content: "ordered contract",
      now: new Date(STAMP),
    });
    expect(identityUntrusted.cryptographicallyValid).toBe(true);
    expect(identityUntrusted.identityTrusted).toBe(false);
    expect(identityUntrusted.valid).toBe(false);

    const wrongOrder = await MajikSignatureOrderV3.create(
      completed,
      [signer.fingerprint, issuer.fingerprint],
      issuer,
      { createdAt: STAMP, id: "order-002" },
    );
    const wrongOrderResult = await wrongOrder.verify(completed, expectedIssuer, {
      content: "ordered contract",
      expectedSigners: [expectedSignerDescriptor],
      now: new Date(STAMP),
    });
    expect(wrongOrderResult.valid).toBe(false);
    expect(wrongOrderResult.orderMatches).toBe(false);
    expect(wrongOrderResult.chainValid).toBe(true);

    const swapped = MajikSignatureEnvelopeV3.fromJSON({
      ...completed.toJSON(),
      signatures: [...completed.toJSON().signatures].reverse(),
    });
    const mismatch = await order.verify(swapped, expectedIssuer, {
      content: "ordered contract",
      expectedSigners: [expectedSignerDescriptor],
      now: new Date(STAMP),
    });
    expect(mismatch.valid).toBe(false);
    expect(mismatch.chainValid).toBe(false);
    expect(mismatch.envelopeSignatureHashMatches).toBe(false);
  });

  it("rejects an out-of-order A-C-B history even if an attacker reorders the array to claim A-B-C", async () => {
    const third = await getTestKey();
    const fourth = await getTestKey();
    const expectedThird = expectedSigner(third);
    const expectedFourth = expectedSigner(fourth);
    const content = "sequence A C B";
    const first = await MajikSignature.v3.createEnvelope(content, issuer, {
      signers: { mode: "allowlist", allowedSigners: [expectedIssuer, expectedThird, expectedSignerDescriptor, expectedFourth] },
      algorithms: { mode: "issuer" },
      timestamp: STAMP,
    });
    const signedAC = await MajikSignature.v3.coSign(content, first, third, { timestamp: STAMP });
    const signedACB = await MajikSignature.v3.coSign(content, signedAC, signer, { timestamp: STAMP });
    expect(signedACB.signatures.map((entry) => entry.signerId)).toEqual([
      issuer.fingerprint, third.fingerprint, signer.fingerprint,
    ]);
    expect(signedACB.hasAuthenticatedSigningOrder).toBe(true);

    const ordinaryValid = await signedACB.verify({
      content,
      expectedSigners: [expectedIssuer, expectedThird, expectedSignerDescriptor],
      now: new Date(STAMP),
    });
    expect(ordinaryValid.valid).toBe(true);
    expect(ordinaryValid.signingOrderIntegrity).toBe(true);

    // The issuer's required policy order is A-B-C, but the authenticated
    // signing chain proves that the observed sequence was A-C-B.
    const requiredABC = [issuer.fingerprint, signer.fingerprint, third.fingerprint];
    const orderABC = await MajikSignatureOrderV3.create(
      signedACB,
      requiredABC,
      issuer,
      { createdAt: STAMP, id: "order-abc" },
    );
    const outOfOrder = await orderABC.verify(signedACB, expectedIssuer, {
      content,
      expectedSigners: [expectedSignerDescriptor, expectedThird],
      now: new Date(STAMP),
    });
    expect(outOfOrder.valid).toBe(false);
    expect(outOfOrder.orderMatches).toBe(false);
    expect(outOfOrder.chainValid).toBe(true);
    expect(outOfOrder.envelopeSignatureHashMatches).toBe(true);
    expect(outOfOrder.signaturesVerified).toBe(true);
    expect(outOfOrder.contentVerified).toBe(true);

    // An attacker can change the mutable array positions to look like A-B-C,
    // but cannot alter the signers' predecessor commitments or the exact
    // sequence hash already authenticated by the issuer attestation.
    const claimedABC = MajikSignatureEnvelopeV3.fromJSON({
      ...signedACB.toJSON(),
      signatures: [
        signedACB.signatures[0]!.toJSON(),
        signedACB.signatures[2]!.toJSON(),
        signedACB.signatures[1]!.toJSON(),
      ],
    });
    const bypassAttempt = await orderABC.verify(claimedABC, expectedIssuer, {
      content,
      expectedSigners: [expectedSignerDescriptor, expectedThird],
      now: new Date(STAMP),
    });
    expect(bypassAttempt.valid).toBe(false);
    expect(bypassAttempt.orderMatches).toBe(true);
    expect(bypassAttempt.chainValid).toBe(false);
    expect(bypassAttempt.envelopeSignatureHashMatches).toBe(false);
    expect(bypassAttempt.signaturesVerified).toBe(true);
    expect(bypassAttempt.contentVerified).toBe(true);

    // The policy issuer must remain the first envelope participant. Moving
    // it inside an otherwise intact record set invalidates policy integrity.
    const issuerMoved = MajikSignatureEnvelopeV3.fromJSON({
      ...signedACB.toJSON(),
      signatures: [
        signedACB.signatures[1]!.toJSON(),
        signedACB.signatures[0]!.toJSON(),
        signedACB.signatures[2]!.toJSON(),
      ],
    });
    const issuerMovedProof = await orderABC.verify(issuerMoved, expectedIssuer, {
      content,
      expectedSigners: [expectedSignerDescriptor, expectedThird],
      now: new Date(STAMP),
    });
    expect(issuerMovedProof.valid).toBe(false);
    expect(issuerMovedProof.chainValid).toBe(false);

    // The ordinary envelope verifier must also reject the tampered chain,
    // even when the caller does not separately invoke the order attestation.
    const ordinaryVerification = await claimedABC.verify({
      content,
      expectedSigners: [expectedIssuer, expectedSignerDescriptor, expectedThird],
      now: new Date(STAMP),
    });
    expect(ordinaryVerification.valid).toBe(false);
    expect(ordinaryVerification.signingOrderIntegrity).toBe(false);
    expect(ordinaryVerification.cryptographicallyValid).toBe(false);

    // Old V3 multi-signer envelopes remain parseable but have no
    // signer-authenticated predecessor chain and cannot be used as order proof.
    const legacyUnchained = MajikSignatureEnvelopeV3.fromJSON({
      ...signedACB.toJSON(),
      signatures: signedACB.signatures.map((record) => {
        const json = record.toJSON();
        delete json.previousSignatureHash;
        return json;
      }),
    });
    expect(legacyUnchained.hasAuthenticatedSigningOrder).toBe(false);
    await expect(MajikSignatureOrderV3.create(
      legacyUnchained,
      requiredABC,
      issuer,
      { createdAt: STAMP, id: "order-legacy" },
    )).rejects.toThrow(/predecessor chain/i);

    // The immutable envelope API must enforce the same boundary as coSign().
    // An authorized new signer cannot extend a historical multi-signer V3
    // envelope whose existing records were never linked to their predecessors.
    const legacyExtensionSignature = await MajikSignatureRecordV3.sign(content, fourth, {
      algorithms: ALGORITHMS,
      policyHash: legacyUnchained.signatures[0]!.policyHash,
      previousSignatureHash: MajikSignatureRecordV3.hashForChain(
        legacyUnchained.signatures[legacyUnchained.signatures.length - 1]!,
      ),
      timestamp: STAMP,
    });
    expect(() => legacyUnchained.withSignature(legacyExtensionSignature)).toThrow(
      /legacy V3 envelope.*authenticated predecessor chain/i,
    );

    // A separate attestation for the actual A-C-B sequence is valid.
    const actualOrder = await MajikSignatureOrderV3.create(
      signedACB,
      [issuer.fingerprint, third.fingerprint, signer.fingerprint],
      issuer,
      { createdAt: STAMP, id: "order-acb" },
    );
    const actualOrderResult = await actualOrder.verify(signedACB, expectedIssuer, {
      content,
      expectedSigners: [expectedThird, expectedSignerDescriptor],
      now: new Date(STAMP),
    });
    expect(actualOrderResult.valid).toBe(true);
    expect(actualOrderResult.sequenceAuthenticated).toBe(true);
  });

  it("accepts only the first append when multiple V3 PDF co-signers submit against the same issuer snapshot", async () => {
    const pdfBytes = loadPdfFixture();
    const signerC = await getTestKey();
    const signerD = await getTestKey();
    const expectedSignerC = expectedSigner(signerC);
    const expectedSignerD = expectedSigner(signerD);
    const expectedParticipants = [
      expectedIssuer,
      expectedSignerDescriptor,
      expectedSignerC,
      expectedSignerD,
    ];
    const issuerEnvelope = await MajikSignature.v3.createEnvelope(pdfBytes, issuer, {
      signers: { mode: "allowlist", allowedSigners: expectedParticipants },
      algorithms: { mode: "issuer" },
      requiredSigners: expectedParticipants.map((entry) => entry.signerId),
      quorum: { minimumSigners: expectedParticipants.length },
      contentType: "application/pdf",
      timestamp: STAMP,
    });

    // All three co-signers prepare against the same immutable issuer-only
    // snapshot. Their signatures therefore all commit to the issuer record.
    const concurrentSubmissions = await Promise.all([
      { key: signer, expected: expectedSignerDescriptor },
      { key: signerC, expected: expectedSignerC },
      { key: signerD, expected: expectedSignerD },
    ].map(async ({ key }) => {
      const candidate = await MajikSignature.v3.coSign(pdfBytes, issuerEnvelope, key, {
        contentType: "application/pdf",
        timestamp: STAMP,
      });
      return {
        signerId: key.fingerprint,
        signature: candidate.signatures[1]!,
      };
    }));

    const issuerRecordHash = MajikSignatureRecordV3.hashForChain(issuerEnvelope.signatures[0]!);
    expect(concurrentSubmissions.every(({ signature }) =>
      signature.previousSignatureHash?.equals(issuerRecordHash),
    )).toBe(true);

    // The server atomically commits B as the first accepted submission.
    // C and D's already-prepared signatures are stale because they still
    // reference the issuer rather than B as their immediate predecessor.
    let currentEnvelope = issuerEnvelope.withSignature(concurrentSubmissions[0]!.signature);
    expect(currentEnvelope.signatures.map((entry) => entry.signerId)).toEqual([
      issuer.fingerprint,
      signer.fingerprint,
    ]);
    expect(currentEnvelope.hasAuthenticatedSigningOrder).toBe(true);

    for (const staleSubmission of concurrentSubmissions.slice(1)) {
      expect(() => currentEnvelope.withSignature(staleSubmission.signature)).toThrow(
        /immediately preceding signature record/i,
      );
    }

    // Rejected participants fetch the latest envelope and sign that state.
    const afterC = await MajikSignature.v3.coSign(pdfBytes, currentEnvelope, signerC, {
      contentType: "application/pdf",
      timestamp: STAMP,
    });
    const completed = await MajikSignature.v3.coSign(pdfBytes, afterC, signerD, {
      contentType: "application/pdf",
      timestamp: STAMP,
    });

    expect(completed.signatures.map((entry) => entry.signerId)).toEqual([
      issuer.fingerprint,
      signer.fingerprint,
      signerC.fingerprint,
      signerD.fingerprint,
    ]);
    expect(completed.hasAuthenticatedSigningOrder).toBe(true);

    const verified = await completed.verify({
      content: pdfBytes,
      expectedSigners: expectedParticipants,
      now: new Date(STAMP),
    });
    expect(verified.valid).toBe(true);
    expect(verified.signingOrderIntegrity).toBe(true);
    expect(verified.policyEvaluation.satisfied).toBe(true);
  });

  it("round-trips signing-order attestations and rejects tampered order payloads", async () => {
    const envelope = await MajikSignature.v3.createEnvelope("serializable ordered contract", issuer, {
      signers: { mode: "allowlist", allowedSigners: [expectedIssuer, expectedSignerDescriptor] },
      algorithms: { mode: "issuer" },
      timestamp: STAMP,
    });
    const completed = await MajikSignature.v3.coSign("serializable ordered contract", envelope, signer, { timestamp: STAMP });
    const order = await MajikSignatureOrderV3.create(
      completed,
      [issuer.fingerprint, signer.fingerprint],
      issuer,
      { createdAt: STAMP, id: "order-roundtrip" },
    );
    const roundTrip = MajikSignatureOrderV3.fromCBOR(order.toCBOR());
    expect(roundTrip.toJSON()).toEqual(order.toJSON());
    expect((await roundTrip.verify(completed, expectedIssuer, {
      content: "serializable ordered contract",
      expectedSigners: [expectedSignerDescriptor],
      now: new Date(STAMP),
    })).valid).toBe(true);

    const tampered = {
      ...order.toJSON(),
      orderedSignerIds: [signer.fingerprint, issuer.fingerprint],
    };
    const malformed = MajikSignatureOrderV3.fromJSON(tampered);
    const checked = await malformed.verify(completed, expectedIssuer, {
      content: "serializable ordered contract",
      expectedSigners: [expectedSignerDescriptor],
      now: new Date(STAMP),
    });
    expect(checked.valid).toBe(false);
    expect(checked.cryptographicallyValid).toBe(false);
  });

  it("binds an external V3 anchor request to the authenticated envelope seal", async () => {
    const envelope = await MajikSignature.v3.createEnvelope("anchored agreement", issuer, {
      signers: { mode: "open" },
      algorithms: { mode: "issuer" },
      timestamp: STAMP,
    });
    const completed = await envelope.withSeal(issuer, { timestamp: STAMP });
    const request = createChainAnchorRequestV3(completed, "test-chain", "test-network", {
      anchorId: "anchor-001",
      createdAt: STAMP,
    });
    const evidence: ChainAnchorEvidenceV3 = {
      version: 3,
      anchorId: request.anchorId,
      chain: request.chain,
      network: request.network,
      sealHash: request.sealHash,
      requestHash: request.requestHash,
      transactionId: "tx-123456",
      status: "finalized",
      blockHeight: 100,
      blockTime: STAMP,
      confirmations: 32,
      observedAt: STAMP,
    };
    const provider = {
      verifyEvidence: async () => ({
        valid: true,
        status: "finalized" as const,
        confirmations: 32,
        finalized: true,
        sourceId: "test-chain-verifier",
      }),
    };
    const result = await verifyChainAnchorV3(completed, request, evidence, provider, {
      minimumConfirmations: 12,
      requireFinalized: true,
    });
    expect(result.valid).toBe(true);
    expect(result.sealMatched).toBe(true);
    expect(result.requestMatched).toBe(true);
    expect(result.externallyVerified).toBe(true);
    expect(result.finalized).toBe(true);
  });

  it("rejects mismatched or insufficiently confirmed external anchor evidence", async () => {
    const envelope = await MajikSignature.v3.createEnvelope("anchor failure cases", issuer, {
      signers: { mode: "open" },
      algorithms: { mode: "issuer" },
      timestamp: STAMP,
    });
    const sealed = await envelope.withSeal(issuer, { timestamp: STAMP });
    const request = createChainAnchorRequestV3(sealed, "test-chain", "test-network", {
      anchorId: "anchor-failure",
      createdAt: STAMP,
    });
    const provider = {
      verifyEvidence: async () => ({
        valid: true,
        status: "confirmed" as const,
        confirmations: 2,
        finalized: false,
        sourceId: "test-provider",
      }),
    };
    const evidence: ChainAnchorEvidenceV3 = {
      version: 3,
      anchorId: request.anchorId,
      chain: request.chain,
      network: request.network,
      sealHash: request.sealHash,
      requestHash: request.requestHash,
      transactionId: "tx-confirmed",
      status: "confirmed",
      confirmations: 2,
      observedAt: STAMP,
    };
    const insufficient = await verifyChainAnchorV3(sealed, request, evidence, provider, {
      minimumConfirmations: 10,
      requireFinalized: true,
    });
    expect(insufficient.valid).toBe(false);
    expect(insufficient.externallyVerified).toBe(true);
    expect(insufficient.finalized).toBe(false);

    const tamperedEvidence = {
      ...evidence,
      sealHash: MajikHash.digest("different seal").toJSON(),
    };
    const mismatch = await verifyChainAnchorV3(sealed, request, tamperedEvidence, provider);
    expect(mismatch.valid).toBe(false);
    expect(mismatch.requestMatched).toBe(false);
    expect(mismatch.externallyVerified).toBe(false);
  });

  it("fails closed when an external anchor provider returns malformed verification data", async () => {
    const envelope = await MajikSignature.v3.createEnvelope("invalid provider response", issuer, {
      signers: { mode: "open" },
      algorithms: { mode: "issuer" },
      timestamp: STAMP,
    });
    const sealed = await envelope.withSeal(issuer, { timestamp: STAMP });
    const request = createChainAnchorRequestV3(sealed, "test-chain", "test-network", {
      anchorId: "anchor-invalid-provider",
      createdAt: STAMP,
    });
    const evidence: ChainAnchorEvidenceV3 = {
      version: 3,
      anchorId: request.anchorId,
      chain: request.chain,
      network: request.network,
      sealHash: request.sealHash,
      requestHash: request.requestHash,
      transactionId: "tx-invalid-provider",
      status: "confirmed",
      confirmations: 2,
      observedAt: STAMP,
    };
    const invalidProvider = {
      verifyEvidence: async () => ({
        valid: true,
        status: "confirmed",
        confirmations: Number.NaN,
        finalized: false,
        sourceId: "test-provider",
      }),
    };

    const result = await verifyChainAnchorV3(
      sealed,
      request,
      evidence,
      invalidProvider as never,
    );
    expect(result.valid).toBe(false);
    expect(result.externallyVerified).toBe(false);
    expect(result.status).toBe("failed");
    expect(result.reason).toMatch(/invalid verification result/i);
  });
});

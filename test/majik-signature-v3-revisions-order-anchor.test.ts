import { beforeAll, describe, expect, it } from "vitest";
import { KeyId, type MajikKey } from "@majikah/majik-key";
import { HASH_ALGORITHM_ID, MajikHash } from "../src/core/hash/index.js";
import { MajikSignature } from "../src/majik-signature.js";
import { MajikSignatureRecordV3 } from "../src/protocol/v3/signature.js";
import { buildRevisionChainHashV3, verifyRevisionChainV3, type RevisionChainEntryV3 } from "../src/protocol/v3/revisions.js";
import { MajikSignatureOrderV3 } from "../src/protocol/v3/order.js";
import {
  createChainAnchorRequestV3,
  verifyChainAnchorV3,
  type ChainAnchorEvidenceV3,
} from "../src/protocol/v3/anchor.js";
import type { ExpectedSignerV3 } from "../src/protocol/v3/types.js";
import { getTestKey } from "./helpers/crypto.js";

const STAMP = "2026-12-31T12:00:00.000Z";
const ALGORITHMS = [KeyId.ED25519, KeyId.ML_DSA_87] as const;

function expectedSigner(key: MajikKey): ExpectedSignerV3 {
  return MajikSignatureRecordV3.expectedSignerFromKey(key, ALGORITHMS);
}

describe("Majik Signature V3 revisions, signing order, and external anchors", () => {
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
    const result = await order.verify(completed, expectedIssuer, { now: new Date(STAMP) });
    expect(result.valid).toBe(true);
    expect(result.cryptographicallyValid).toBe(true);
    expect(result.orderMatches).toBe(true);

    const wrongOrder = await MajikSignatureOrderV3.create(
      completed,
      [signer.fingerprint, issuer.fingerprint],
      issuer,
      { createdAt: STAMP, id: "order-002" },
    );
    const mismatch = await wrongOrder.verify(completed, expectedIssuer, { now: new Date(STAMP) });
    expect(mismatch.valid).toBe(false);
    expect(mismatch.orderMatches).toBe(false);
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
    expect((await roundTrip.verify(completed, expectedIssuer, { now: new Date(STAMP) })).valid).toBe(true);

    const tampered = {
      ...order.toJSON(),
      orderedSignerIds: [signer.fingerprint, issuer.fingerprint],
    };
    const malformed = MajikSignatureOrderV3.fromJSON(tampered);
    const checked = await malformed.verify(completed, expectedIssuer, { now: new Date(STAMP) });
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
});

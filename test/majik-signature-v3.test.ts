import { beforeAll, describe, expect, it } from "vitest";
import type { MajikKey } from "@majikah/majik-key";
import { KeyId } from "@majikah/majik-key";
import { getTestKey } from "./helpers/crypto.js";
import {
  decodeDeterministicCBOR,
  encodeDeterministicCBOR,
} from "../src/core/cbor/deterministic.js";
import {
  HASH_ALGORITHM_ID,
  MajikHash,
  bytesToBase64,
} from "../src/core/hash/index.js";
import { buildSigningPayloadV3 } from "../src/core/payload-v3.js";
import { signBytes } from "../src/core/signature/primitive.js";
import { MajikSignatureRecordV3 } from "../src/protocol/v3/signature.js";
import { MajikSignatureEnvelopeV3 } from "../src/protocol/v3/envelope.js";
import { MajikSignature } from "../src/majik-signature.js";
import {
  preserveLegacyArtifactForV3,
  verifyLegacyArtifactEvidenceV3,
} from "../src/protocol/v3/migration.js";
import type { ExpectedSignerV3 } from "../src/protocol/v3/types.js";
import type { TrustProvider, TrustProviderRequest } from "../src/core/trust/types.js";

const STAMP = "2026-12-31T12:00:00.000Z";
const ALGORITHMS = [KeyId.ED25519, KeyId.ML_DSA_87] as const;

function expectedSigner(key: MajikKey): ExpectedSignerV3 {
  return MajikSignatureRecordV3.expectedSignerFromKey(key, ALGORITHMS);
}

describe("V3 deterministic serialization", () => {
  it("encodes maps identically regardless of insertion order", () => {
    const left = encodeDeterministicCBOR({ longer: 2, a: 1, bytes: new Uint8Array([1, 2]) });
    const right = encodeDeterministicCBOR({ bytes: new Uint8Array([1, 2]), a: 1, longer: 2 });
    expect(left).toEqual(right);
    expect(decodeDeterministicCBOR(left)).toEqual({
      a: 1,
      bytes: new Uint8Array([1, 2]),
      longer: 2,
    });
  });

  it("uses shortest integer encodings and rejects non-deterministic alternatives", () => {
    expect(encodeDeterministicCBOR(23)).toEqual(Uint8Array.of(0x17));
    expect(encodeDeterministicCBOR(24)).toEqual(Uint8Array.of(0x18, 0x18));
    expect(() => decodeDeterministicCBOR(Uint8Array.of(0x18, 0x17))).toThrow(/deterministic/i);
  });

  it("rejects floats, sparse arrays, accessors, custom objects, and trailing documents", () => {
    expect(() => encodeDeterministicCBOR(1.5)).toThrow(/safe integers/i);
    expect(() => encodeDeterministicCBOR(new Array(2))).toThrow(/dense/i);
    const accessor = Object.defineProperty({}, "value", {
      enumerable: true,
      get: () => 1,
    });
    expect(() => encodeDeterministicCBOR(accessor)).toThrow(/Unsupported/i);
    expect(() => encodeDeterministicCBOR(new Date())).toThrow(/Unsupported/i);
    expect(() => decodeDeterministicCBOR(Uint8Array.of(0x01, 0x02))).toThrow();
  });
});

describe("Majik Signature V3", () => {
  let issuer: MajikKey;
  let coSigner: MajikKey;

  beforeAll(async () => {
    [issuer, coSigner] = await Promise.all([getTestKey(), getTestKey()]);
  }, 120000);

  it("rejects a cryptographically valid V3 impersonation unless embedded-key acceptance is explicit", async () => {
    const content = "V3 signer identity impersonation regression";
    const policy = MajikSignatureEnvelopeV3.empty({
      signers: { mode: "open" },
      algorithms: { mode: "issuer" },
    }, issuer.fingerprint, [KeyId.ED25519]);
    const policyHash = policy.createPolicyHash();
    const expectedIssuerEd25519 = MajikSignatureRecordV3.expectedSignerFromKey(issuer, [KeyId.ED25519]);
    const attackerSigner = MajikSignatureRecordV3.expectedSignerFromKey(coSigner, [KeyId.ED25519]);
    const contentHash = MajikHash.digest(content, HASH_ALGORITHM_ID.SHA_256);
    const payload = buildSigningPayloadV3({
      signerId: issuer.fingerprint,
      algorithms: [KeyId.ED25519],
      keys: attackerSigner.keys,
      timestamp: STAMP,
      contentHash: contentHash.toJSON(),
      contentType: "text/plain",
      policyHash: policyHash.toJSON(),
    });
    // The attacker signs a payload that claims Alice's identity but carries
    // the attacker's own public key. The envelope parser accepts the wire
    // structure; verification must not turn that embedded key into Alice.
    const forgedSignature = await signBytes(payload, coSigner, { keyId: KeyId.ED25519 });
    const forgedRecord = {
      version: 3 as const,
      payloadVersion: 3 as const,
      signerId: issuer.fingerprint,
      keys: attackerSigner.keys,
      contentHash: contentHash.toJSON(),
      contentType: "text/plain",
      timestamp: STAMP,
      signatures: [{ alg: KeyId.ED25519, signature: bytesToBase64(forgedSignature) }],
      policyHash: policyHash.toJSON(),
    };
    const forged = MajikSignatureEnvelopeV3.fromJSON({
      version: 3,
      alg: [KeyId.ED25519],
      policy: policy.policy,
      signatures: [forgedRecord],
    });

    const unpinned = await forged.verify({ content });
    expect(unpinned.cryptographicallyValid).toBe(true);
    expect(unpinned.results[0]?.verification.valid).toBe(true);
    expect(unpinned.results[0]?.trusted).toBe(false);
    expect(unpinned.valid).toBe(false);

    const expectedOnly = await forged.verify({
      content,
      expectedSigners: [expectedIssuerEd25519],
    });
    expect(expectedOnly.cryptographicallyValid).toBe(true);
    expect(expectedOnly.valid).toBe(false);

    const requiredOnly = await forged.verify({
      content,
      requiredSigners: [issuer.fingerprint],
    });
    expect(requiredOnly.cryptographicallyValid).toBe(true);
    expect(requiredOnly.policyEvaluation.missingTrustedRequiredSigners).toEqual([issuer.fingerprint]);
    expect(requiredOnly.valid).toBe(false);

    const expectedAndRequired = await forged.verify({
      content,
      expectedSigners: [expectedIssuerEd25519],
      requiredSigners: [issuer.fingerprint],
    });
    expect(expectedAndRequired.valid).toBe(false);

    const embeddedKeyQuorum = await forged.verify({
      content,
      quorum: { minimumSigners: 1 },
    });
    expect(embeddedKeyQuorum.policyEvaluation.quorumSatisfied).toBe(true);
    expect(embeddedKeyQuorum.policyEvaluation.trustedQuorumSatisfied).toBe(false);
    expect(embeddedKeyQuorum.valid).toBe(false);

    const explicitlyEmbedded = await forged.verify({
      content,
      allowEmbeddedSigners: true,
    });
    expect(explicitlyEmbedded.cryptographicallyValid).toBe(true);
    expect(explicitlyEmbedded.trusted).toBe(false);
    expect(explicitlyEmbedded.results[0]?.keySource).toBe("embedded");
    expect(explicitlyEmbedded.valid).toBe(true);

    const strict = await forged.verify({
      content,
      expectedSigners: [expectedIssuerEd25519],
      requireTrustedSigners: true,
    });
    expect(strict.valid).toBe(false);

    const pinnedRootHelper = await MajikSignature.verifyFileDetachedWithKey(
      new Blob([content], { type: "text/plain" }),
      forged,
      issuer,
      { mimeType: "text/plain", now: new Date(STAMP) },
    );
    expect(pinnedRootHelper.cryptographicallyValid).toBe(true);
    expect(pinnedRootHelper.trusted).toBe(false);
    expect(pinnedRootHelper.valid).toBe(false);
  });

  it("creates and verifies an individual V3 record with mandatory policy binding", async () => {
    const policyHash = MajikHash.digest("v3 test policy", HASH_ALGORITHM_ID.SHA_384);
    const record = await MajikSignatureRecordV3.sign("V3 standalone record", issuer, {
      algorithms: ALGORITHMS,
      hashAlgorithm: HASH_ALGORITHM_ID.SHA3_256,
      policyHash,
      timestamp: STAMP,
    });
    const result = await MajikSignature.verify(
      "V3 standalone record",
      record,
      expectedSigner(issuer),
    );
    expect(record.version).toBe(3);
    expect(record.payloadVersion).toBe(3);
    expect(record.policyHash.equals(policyHash)).toBe(true);
    expect(result.valid).toBe(true);
    expect(MajikSignature.getProtocolVersion(record)).toBe(3);
    expect(MajikSignature.fromCBOR(record.toCBOR()).toJSON()).toEqual(record.toJSON());
  });

  it("requires every co-signer to authenticate one shared issuer policy and enforces quorum", async () => {
    const trusted = [expectedSigner(issuer), expectedSigner(coSigner)];
    const content = "same immutable contract bytes";
    const partial = await MajikSignature.v3.createEnvelope(content, issuer, {
      signers: { mode: "allowlist", allowedSigners: trusted },
      algorithms: { mode: "issuer" },
      hashAlgorithm: HASH_ALGORITHM_ID.SHA_384,
      requiredSigners: [issuer.fingerprint, coSigner.fingerprint],
      quorum: { minimumSigners: 2 },
      timestamp: STAMP,
    });

    const incomplete = await partial.verify({
      expectedSigners: trusted,
      requireTrustedSigners: true,
      now: new Date(STAMP),
    });
    expect(incomplete.cryptographicallyValid).toBe(true);
    expect(incomplete.valid).toBe(false);
    expect(incomplete.policyEvaluation.missingRequiredSigners).toEqual([coSigner.fingerprint]);
    expect(incomplete.policyEvaluation.quorumSatisfied).toBe(false);

    const complete = await MajikSignature.v3.coSign(content, partial, coSigner, {
      timestamp: STAMP,
    });
    expect(complete.signatures).toHaveLength(2);
    expect(complete.signatures[0].policyHash.equals(complete.signatures[1].policyHash)).toBe(true);
    expect(complete.signatures[0].policyHash.alg).toBe(HASH_ALGORITHM_ID.SHA_384);
    // The co-signer keeps the policy's hash algorithm even though its own
    // content digest defaults independently to SHA-256.
    expect(complete.signatures[1].contentHash.alg).toBe(HASH_ALGORITHM_ID.SHA_256);

    const verified = await complete.verify({
      expectedSigners: trusted,
      requireTrustedSigners: true,
      now: new Date(STAMP),
    });
    expect(verified.valid).toBe(true);
    expect(verified.cryptographicallyValid).toBe(true);
    expect(verified.contentVerified).toBe(false);
    expect(verified.verificationMode).toBe("commitment");
    expect(verified.policyIntegrity.valid).toBe(true);
    expect(verified.policyEvaluation.satisfied).toBe(true);
    expect(verified.policyEvaluation.trustedSatisfied).toBe(true);
    expect(verified.policyEvaluation.verifiedSignerCount).toBe(2);
  });

  it("rejects a modified policy after the issuer's commitment", async () => {
    const trusted = [expectedSigner(issuer), expectedSigner(coSigner)];
    const envelope = await MajikSignature.v3.createEnvelope("committed policy", issuer, {
      signers: { mode: "allowlist", allowedSigners: trusted },
      algorithms: { mode: "issuer" },
      requiredSigners: [coSigner.fingerprint],
      quorum: { minimumSigners: 2 },
      timestamp: STAMP,
    });
    const tampered = {
      ...envelope.toJSON(),
      policy: {
        ...envelope.policy,
        requiredSigners: [issuer.fingerprint],
      },
    };
    expect(() => MajikSignatureEnvelopeV3.fromJSON(tampered)).toThrow(/policy hash|commitment/i);
  });

  it("adds a signer-authenticated envelope seal and verifies integrity separately from trust", async () => {
    const trusted = [expectedSigner(issuer), expectedSigner(coSigner)];
    const content = "content to seal after all signatures";
    const first = await MajikSignature.v3.createEnvelope(content, issuer, {
      signers: { mode: "allowlist", allowedSigners: trusted },
      algorithms: { mode: "issuer" },
      timestamp: STAMP,
    });
    const completed = await MajikSignature.v3.coSign(content, first, coSigner, { timestamp: STAMP });
    const sealed = await completed.withSeal(issuer, { timestamp: STAMP });

    const sealWithoutTrust = await sealed.verifySeal();
    expect(sealWithoutTrust.cryptographicallyValid).toBe(true);
    expect(sealWithoutTrust.trusted).toBe(false);
    expect(sealWithoutTrust.valid).toBe(true);

    const sealTrusted = await sealed.verifySeal(expectedSigner(issuer));
    expect(sealTrusted.cryptographicallyValid).toBe(true);
    expect(sealTrusted.trusted).toBe(true);
    expect(sealTrusted.valid).toBe(true);

    const envelopeResult = await sealed.verify({
      expectedSigners: trusted,
      expectedSealer: expectedSigner(issuer),
      requireTrustedSigners: true,
      requireTrustedSealer: true,
      now: new Date(STAMP),
    });
    expect(envelopeResult.valid).toBe(true);
    expect(envelopeResult.contentVerified).toBe(false);
    expect(envelopeResult.verificationMode).toBe("commitment");
    expect(envelopeResult.sealIntegrity.valid).toBe(true);

    const roundTrip = MajikSignatureEnvelopeV3.fromCBOR(sealed.toCBOR());
    expect(roundTrip.toJSON()).toEqual(sealed.toJSON());
    expect((await roundTrip.verifySeal(expectedSigner(issuer))).valid).toBe(true);
  });


  it("requires requested seals and pins verification to a caller-expected policy hash", async () => {
    const content = "seal and policy requirements";
    const envelope = await MajikSignature.v3.createEnvelope(content, issuer, {
      signers: { mode: "open" },
      algorithms: { mode: "issuer" },
      timestamp: STAMP,
    });
    const policyHash = envelope.createPolicyHash().toJSON();

    const unsealedRequired = await envelope.verify({
      content,
      expectedSigners: [expectedSigner(issuer)],
      requireSealed: true,
      now: new Date(STAMP),
    });
    expect(unsealedRequired.valid).toBe(false);
    expect(unsealedRequired.sealIntegrity.valid).toBe(false);

    const wrongPolicy = await envelope.verify({
      content,
      expectedSigners: [expectedSigner(issuer)],
      expectedPolicyHash: MajikHash.digest("different policy").toJSON(),
      now: new Date(STAMP),
    });
    expect(wrongPolicy.valid).toBe(false);
    expect(wrongPolicy.expectedPolicyHashMatches).toBe(false);

    const pinned = await envelope.verify({
      content,
      expectedSigners: [expectedSigner(issuer)],
      expectedPolicyHash: policyHash,
      now: new Date(STAMP),
    });
    expect(pinned.valid).toBe(true);
    expect(pinned.expectedPolicyHashMatches).toBe(true);

    const sealed = await envelope.withSeal(issuer, { timestamp: STAMP });
    const trustedSealed = await sealed.verify({
      content,
      expectedSigners: [expectedSigner(issuer)],
      expectedSealer: expectedSigner(issuer),
      requireSealed: true,
      requireTrustedSealer: true,
      expectedPolicyHash: policyHash,
      now: new Date(STAMP),
    });
    expect(trustedSealed.valid).toBe(true);
    expect(trustedSealed.sealIntegrity.trusted).toBe(true);
  });

  it("uses an explicit trust provider for signer and sealer identity, authorization, and key status", async () => {
    const content = "provider-backed trust";
    const envelope = await MajikSignature.v3.createEnvelope(content, issuer, {
      signers: { mode: "allowlist", allowedSigners: [expectedSigner(issuer)] },
      algorithms: { mode: "issuer" },
      timestamp: STAMP,
    });
    const sealed = await envelope.withSeal(issuer, { timestamp: STAMP });
    const requests: Array<{ purpose: string; signerId: string }> = [];
    const provider: TrustProvider = {
      resolveSigner: async (request: TrustProviderRequest) => {
        requests.push({ purpose: request.purpose, signerId: request.signerId });
        const expected = expectedSigner(issuer);
        return {
          signerId: expected.signerId,
          identityStatus: "trusted" as const,
          authorizedPurposes: [request.purpose],
          keys: expected.keys.map((entry) => ({ ...entry, status: "active" as const })),
          sourceId: "test-trust-store",
        };
      },
    };

    const trusted = await sealed.verify({
      trustProvider: provider,
      requireTrustedSigners: true,
      requireTrustedSealer: true,
      now: new Date(STAMP),
    });
    expect(trusted.valid).toBe(true);
    expect(trusted.cryptographicallyValid).toBe(true);
    expect(trusted.results[0]?.trustEvaluation.status).toBe("trusted");
    expect(trusted.results[0]?.trustEvaluation.sourceId).toBe("test-trust-store");
    expect(trusted.sealIntegrity.trustEvaluation?.status).toBe("trusted");
    expect(requests.map((entry) => entry.purpose)).toEqual(["signer", "sealer"]);

    const revokedProvider: TrustProvider = {
      resolveSigner: async (request: TrustProviderRequest) => {
        const expected = expectedSigner(issuer);
        return {
          signerId: expected.signerId,
          identityStatus: "trusted" as const,
          authorizedPurposes: [request.purpose],
          keys: expected.keys.map((entry) => ({ ...entry, status: "revoked" as const })),
          sourceId: "revocation-test",
        };
      },
    };
    const revoked = await sealed.verify({
      trustProvider: revokedProvider,
      requireTrustedSigners: true,
      requireTrustedSealer: true,
      now: new Date(STAMP),
    });
    expect(revoked.cryptographicallyValid).toBe(true);
    expect(revoked.valid).toBe(false);
    expect(revoked.results[0]?.trustEvaluation.status).toBe("untrusted");
    expect(revoked.results[0]?.trustEvaluation.reasonCodes).toContain("key-revoked");
    expect(revoked.sealIntegrity.trustEvaluation?.status).toBe("untrusted");
  });

  it("passes asserted signing and verification times to the trust provider", async () => {
    const historicalStamp = "2026-06-01T00:00:00.000Z";
    const verificationTime = "2026-12-31T00:00:00.000Z";
    const content = "time-aware provider integration";
    const envelope = await MajikSignature.v3.createEnvelope(content, issuer, {
      signers: { mode: "allowlist", allowedSigners: [expectedSigner(issuer)] },
      algorithms: { mode: "issuer" },
      timestamp: historicalStamp,
    });
    const sealed = await envelope.withSeal(issuer, { timestamp: historicalStamp });
    const requests: TrustProviderRequest[] = [];
    const provider: TrustProvider = {
      resolveSigner: (request) => {
        requests.push(request);
        const expected = expectedSigner(issuer);
        return {
          signerId: expected.signerId,
          identityStatus: "trusted",
          authorizedPurposes: [request.purpose],
          keys: expected.keys.map((entry) => ({
            ...entry,
            status: "retired" as const,
            retiredAt: "2026-07-01T00:00:00.000Z",
          })),
          sourceId: "historical-trust-store",
        };
      },
    };

    const result = await sealed.verify({
      trustProvider: provider,
      requireTrustedSigners: true,
      requireTrustedSealer: true,
      now: new Date(verificationTime),
    });

    expect(result.valid).toBe(false);
    expect(result.cryptographicallyValid).toBe(true);
    expect(result.trusted).toBe(false);
    expect(result.results[0]?.trustEvaluation.status).toBe("unknown");
    expect(result.results[0]?.trustEvaluation.timeEvidenceRequired).toBe(true);
    expect(result.results[0]?.trustEvaluation.reasonCodes).toContain("signing-time-not-attested");
    expect(result.results[0]?.trustEvaluation.keyStatuses[0]?.status).toBe("retired");
    expect(result.results[0]?.trustEvaluation.keyStatuses[0]?.validAtSigning).toBe("valid");
    expect(requests).toHaveLength(2);
    expect(requests.map((request) => request.purpose)).toEqual(["signer", "sealer"]);
    expect(requests.every((request) => request.signedAt === historicalStamp)).toBe(true);
    expect(requests.every((request) => request.verificationTime === verificationTime)).toBe(true);
  });

  it("fails verification for an unsigned V3 envelope", async () => {
    const envelope = MajikSignatureEnvelopeV3.empty({
      signers: { mode: "open" },
      algorithms: { mode: "issuer" },
    }, issuer.fingerprint, ALGORITHMS);
    const result = await envelope.verify();
    expect(result.cryptographicallyValid).toBe(false);
    expect(result.valid).toBe(false);
    expect(result.reason).toMatch(/no signatures/i);
  });

  it("dispatches V3 digest, commitment, and MajikKey convenience verification", async () => {
    const policyHash = MajikHash.digest("root dispatch policy");
    const record = await MajikSignatureRecordV3.sign("root dispatch", issuer, {
      algorithms: ALGORITHMS,
      policyHash,
      timestamp: STAMP,
    });
    const signer = expectedSigner(issuer);
    expect((await MajikSignature.verifyCommitment(record, signer)).valid).toBe(true);
    expect((await MajikSignature.verifyDigest(record.contentHash, record, signer)).valid).toBe(true);
    expect((await MajikSignature.verifyWithKey("root dispatch", record, issuer)).valid).toBe(true);
  });

  it("preserves legacy bytes without claiming to migrate or reissue their signatures", () => {
    const legacyJson = '{"version":2,"alg":[],"signatures":[]}';
    const evidence = preserveLegacyArtifactForV3(legacyJson, {
      sourceVersion: 2,
      sourceEncoding: "json",
      importedAt: STAMP,
    });
    expect(evidence.requiresLegacyVerification).toBe(true);
    expect(evidence.legacySignaturesReissued).toBe(false);
    expect(verifyLegacyArtifactEvidenceV3(evidence).valid).toBe(true);
    const changed = { ...evidence, sourceBytes: btoa("altered") };
    expect(verifyLegacyArtifactEvidenceV3(changed).valid).toBe(false);
  });
});

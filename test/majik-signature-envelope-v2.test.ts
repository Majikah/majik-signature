import { beforeAll, describe, expect, it } from "vitest";
import type { MajikKey } from "@majikah/majik-key";
import { KeyId } from "@majikah/majik-key";
import { getTestKey } from "./helpers/crypto.js";
import { MajikSignature } from "../src/majik-signature.js";

import { MajikSignatureRecordV2 } from "../src/protocol/v2/signature.js";
import { MajikSignatureEnvelopeV2 } from "../src/protocol/v2/envelope.js";

import {
  bytesToBase64,
  HASH_ALGORITHM_ID,
  MajikHash,
} from "../src/core/hash/index.js";
import type {
  ExpectedSignerV2,
  MultiSigEnvelopeV2JSON,
} from "../src/protocol/v2/types.js";
import { MajikSignatureEnvelope } from "../src/protocol/v1/index.js";

const STAMP = "2026-12-07T12:00:00.000Z";

function expectedSigner(
  key: MajikKey,
  ids: readonly KeyId[] = [KeyId.ED25519, KeyId.ML_DSA_87],
): ExpectedSignerV2 {
  return {
    signerId: key.fingerprint,
    keys: [...ids]
      .sort((a, b) => (a < b ? -1 : a > b ? 1 : 0))
      .map((id) => ({ id, publicKey: bytesToBase64(key.getPublicKey(id)) })),
  };
}

describe("MajikSignatureEnvelopeV2", () => {
  let key: MajikKey;
  let secondKey: MajikKey;

  beforeAll(async () => {
    [key, secondKey] = await Promise.all([getTestKey(), getTestKey()]);
  }, 120000);

  it("uses caller-selected hash algorithms for allowlist, revision, and seal commitments", async () => {
    const allowlist = MajikSignatureEnvelopeV2.hashAllowlist(
      [expectedSigner(key)],
      HASH_ALGORITHM_ID.SHA_384,
    );
    expect(allowlist.alg).toBe(HASH_ALGORITHM_ID.SHA_384);

    const revision = {
      hashVersion: 2 as const,
      version: 1,
      timestamp: STAMP,
      contentHash: MajikHash.digest(
        "revision bytes",
        HASH_ALGORITHM_ID.SHA_384,
      ).toJSON(),
    };
    const revisionHash = MajikSignatureEnvelopeV2.hashFileVersionEntry(
      revision,
      HASH_ALGORITHM_ID.SHA_512,
    );
    expect(revisionHash.alg).toBe(HASH_ALGORITHM_ID.SHA_512);
    const chainHash = MajikSignatureEnvelopeV2.hashFileVersionChain(
      [revision],
      HASH_ALGORITHM_ID.SHA3_256,
    );
    expect(chainHash.alg).toBe(HASH_ALGORITHM_ID.SHA3_256);

    const signature = await MajikSignatureRecordV2.sign(
      "configurable seal",
      key,
      {
        hashAlgorithm: HASH_ALGORITHM_ID.SHA_384,
      },
    );
    const sealed = MajikSignatureEnvelopeV2.empty()
      .withSignature(signature)
      .withSeal(key.fingerprint, STAMP, HASH_ALGORITHM_ID.SHA_512);
    expect(sealed.seal?.hash.alg).toBe(HASH_ALGORITHM_ID.SHA_512);
    expect(sealed.verifySeal().valid).toBe(true);
  });

  it("derives the envelope alg set from all contained signatures", async () => {
    const hybrid = await MajikSignatureRecordV2.sign("hybrid signer", key);
    const pqOnly = await MajikSignatureRecordV2.sign(
      "pq-only signer",
      secondKey,
      {
        algorithms: [KeyId.ML_DSA_87],
      },
    );

    const envelope = MajikSignatureEnvelopeV2.empty()
      .withSignature(hybrid)
      .withSignature(pqOnly);

    expect(envelope.alg).toEqual([KeyId.ED25519, KeyId.ML_DSA_87]);
    expect(envelope.toJSON().alg).toEqual([KeyId.ED25519, KeyId.ML_DSA_87]);
  });

  it("commits to one versioned envelope policy and defaults to issuer-exact algorithms", async () => {
    const content = "issuer-pinned algorithm profile";
    const unsigned = MajikSignatureEnvelopeV2.empty().withPolicy(
      {
        signers: { mode: "open" },
        algorithms: { mode: "issuer" },
      },
      key.fingerprint,
    );
    const policyHash = unsigned.createPolicyHash([
      KeyId.ED25519,
      KeyId.ML_DSA_87,
    ]);
    const issuer = await MajikSignatureRecordV2.sign(content, key, {
      policyHash,
    });
    const envelope = unsigned.withSignature(issuer);

    expect(envelope.policy).toEqual({
      version: 1,
      issuerSignerId: key.fingerprint,
      signers: { mode: "open" },
      algorithms: { mode: "issuer" },
    });
    expect(envelope.verifyPolicyIntegrity().valid).toBe(true);

    const matchingSigner = await MajikSignatureRecordV2.sign(
      content,
      secondKey,
    );
    expect(() => envelope.withSignature(matchingSigner)).not.toThrow();

    const differentProfile = await MajikSignatureRecordV2.sign(
      content,
      secondKey,
      {
        algorithms: [KeyId.ML_DSA_87],
      },
    );
    expect(() => envelope.withSignature(differentProfile)).toThrow(
      /exact algorithm set/i,
    );

    const roundTrip = MajikSignatureEnvelopeV2.fromCBOR(envelope.toCBOR());
    expect(roundTrip.policy).toEqual(envelope.policy);
    expect(roundTrip.verifyPolicyIntegrity().valid).toBe(true);

    const tampered = envelope.toJSON();
    tampered.policy = {
      ...tampered.policy!,
      algorithms: { mode: "open" },
    } as typeof tampered.policy;
    expect(() => MajikSignatureEnvelopeV2.fromJSON(tampered)).toThrow(
      /policy/i,
    );
  });

  it("commits required signers and quorum in policy schema v2 without changing policy v1", async () => {
    const algorithms = [KeyId.ED25519, KeyId.ML_DSA_87];
    const allowedSigners = [expectedSigner(key), expectedSigner(secondKey)];
    const unsigned = MajikSignatureEnvelopeV2.empty().withPolicy(
      {
        signers: { mode: "allowlist", allowedSigners },
        algorithms: { mode: "issuer" },
        requiredSigners: [secondKey.fingerprint, key.fingerprint],
        quorum: { minimumSigners: 2 },
      },
      key.fingerprint,
    );

    expect(unsigned.policy?.version).toBe(2);
    expect(unsigned.policy?.requiredSigners).toEqual(
      [key.fingerprint, secondKey.fingerprint].sort(),
    );
    expect(unsigned.getEnvelopeInfo().policyRequirements).toMatchObject({
      requiredSigners: [key.fingerprint, secondKey.fingerprint].sort(),
      missingRequiredSigners: [key.fingerprint, secondKey.fingerprint].sort(),
      observedSignerCount: 0,
      quorumCurrentlyMet: false,
      quorum: { minimumSigners: 2 },
    });

    const policyHash = unsigned.createPolicyHash(algorithms);
    const issuer = await MajikSignatureRecordV2.sign(
      "schema-v2 required signer policy",
      key,
      { algorithms, policyHash },
    );
    const envelope = unsigned.withSignature(issuer);

    expect(envelope.verifyPolicyIntegrity()).toMatchObject({
      valid: true,
      policyVersion: 2,
      issuerSignerId: key.fingerprint,
    });

    const jsonRoundTrip = MajikSignatureEnvelopeV2.fromJSON(envelope.toJSON());
    expect(jsonRoundTrip.policy).toEqual(envelope.policy);
    expect(jsonRoundTrip.verifyPolicyIntegrity().valid).toBe(true);

    const cborRoundTrip = MajikSignatureEnvelopeV2.fromCBOR(envelope.toCBOR());
    expect(cborRoundTrip.policy).toEqual(envelope.policy);
    expect(cborRoundTrip.verifyPolicyIntegrity().valid).toBe(true);

    const partial = cborRoundTrip.evaluatePolicyRequirements(
      [key.fingerprint],
      [key.fingerprint],
    );
    expect(partial.satisfied).toBe(false);
    expect(partial.trustedSatisfied).toBe(false);
    expect(partial.missingRequiredSigners).toEqual([secondKey.fingerprint]);
    expect(partial.missingTrustedRequiredSigners).toEqual([secondKey.fingerprint]);
    expect(partial.quorumSatisfied).toBe(false);
    expect(partial.trustedQuorumSatisfied).toBe(false);

    const duplicateRevisionIdentity = cborRoundTrip.evaluatePolicyRequirements(
      [key.fingerprint, key.fingerprint],
      [key.fingerprint, key.fingerprint],
    );
    expect(duplicateRevisionIdentity.verifiedSignerCount).toBe(1);
    expect(duplicateRevisionIdentity.trustedSignerCount).toBe(1);
    expect(duplicateRevisionIdentity.quorumSatisfied).toBe(false);

    const complete = cborRoundTrip.evaluatePolicyRequirements(
      [key.fingerprint, secondKey.fingerprint],
      [key.fingerprint, secondKey.fingerprint],
    );
    expect(complete.satisfied).toBe(true);
    expect(complete.trustedSatisfied).toBe(true);
    expect(complete.quorumSatisfied).toBe(true);
    expect(complete.trustedQuorumSatisfied).toBe(true);

    const unknownField = envelope.toJSON();
    unknownField.policy = {
      ...unknownField.policy!,
      unexpected: true,
    } as typeof unknownField.policy;
    expect(() => MajikSignatureEnvelopeV2.fromJSON(unknownField)).toThrow(/unknown|unexpected|policy/i);
    expect(() => unsigned.evaluatePolicyRequirements(
      [key.fingerprint],
      [secondKey.fingerprint],
    )).toThrow(/subset/i);
  });

  it("rejects policy v2 requirements that are unbound or exceed the signer allowlist", () => {
    const allowedSigners = [expectedSigner(key), expectedSigner(secondKey)];
    const unbound = bytesToBase64(new Uint8Array(32).fill(7));
    expect(() => MajikSignatureEnvelopeV2.empty().withPolicy(
      {
        signers: { mode: "allowlist", allowedSigners },
        algorithms: { mode: "issuer" },
        requiredSigners: [unbound],
      },
      key.fingerprint,
    )).toThrow(/must appear in.*allowedSigners/i);

    expect(() => MajikSignatureEnvelopeV2.empty().withPolicy(
      {
        signers: { mode: "allowlist", allowedSigners },
        algorithms: { mode: "issuer" },
        quorum: { minimumSigners: 3 },
      },
      key.fingerprint,
    )).toThrow(/cannot exceed/i);
  });

  it("allows any configured algorithm subset and rejects algorithms outside the policy allowlist", async () => {
    const content = "issuer allowlisted algorithm profile";
    const unsigned = MajikSignatureEnvelopeV2.empty().withPolicy(
      {
        signers: { mode: "open" },
        algorithms: {
          mode: "allowlist",
          allowedAlgorithms: [KeyId.ED25519, KeyId.ML_DSA_87],
        },
      },
      key.fingerprint,
    );
    const policyHash = unsigned.createPolicyHash([KeyId.ED25519]);
    const issuer = await MajikSignatureRecordV2.sign(content, key, {
      algorithms: [KeyId.ED25519],
      policyHash,
    });
    const envelope = unsigned.withSignature(issuer);

    const permitted = await MajikSignatureRecordV2.sign(content, secondKey, {
      algorithms: [KeyId.ML_DSA_87],
    });
    expect(() => envelope.withSignature(permitted)).not.toThrow();
    expect(envelope.verifyPolicyIntegrity().valid).toBe(true);

    expect(() =>
      envelope.assertPolicyAllows(
        secondKey.fingerprint,
        [],
        [KeyId.SLH_DSA_SHA2_128S],
      ),
    ).toThrow(/outside policy\.algorithms\.allowedAlgorithms/i);
  });

  it("rejects undeclared fields in a versioned policy and its nested rules", () => {
    const envelope = MajikSignatureEnvelopeV2.empty().withPolicy(
      {
        signers: { mode: "open" },
        algorithms: { mode: "issuer" },
      },
      key.fingerprint,
    );
    const json = envelope.toJSON();

    const unknownPolicy = {
      ...json,
      policy: { ...json.policy!, futureRule: { mode: "open" } },
    } as MultiSigEnvelopeV2JSON;
    expect(() => MajikSignatureEnvelopeV2.fromJSON(unknownPolicy)).toThrow(
      /policy contains unsupported field/i,
    );

    const unknownSignerRule = {
      ...json,
      policy: {
        ...json.policy!,
        signers: { mode: "open", allowedSigners: [] },
      },
    } as unknown as MultiSigEnvelopeV2JSON;
    expect(() => MajikSignatureEnvelopeV2.fromJSON(unknownSignerRule)).toThrow(
      /policy\.signers contains unsupported field/i,
    );

    const allowed = MajikSignatureEnvelopeV2.empty().withPolicy(
      {
        signers: {
          mode: "allowlist",
          allowedSigners: [expectedSigner(key)],
        },
        algorithms: { mode: "issuer" },
      },
      key.fingerprint,
    );
    const allowedJSON = allowed.toJSON();
    const allowedPolicy = allowedJSON.policy;
    if (
      !allowedPolicy ||
      allowedPolicy.version !== 1 ||
      allowedPolicy.signers.mode !== "allowlist"
    ) {
      throw new Error("Test setup did not produce the expected signer policy");
    }
    const allowedSigner = allowedPolicy.signers.allowedSigners[0];
    const unknownSignerKey = {
      ...allowedJSON,
      policy: {
        ...allowedPolicy,
        signers: {
          mode: "allowlist",
          allowedSigners: [
            {
              ...allowedSigner,
              keys: [
                {
                  ...allowedSigner.keys[0],
                  futureKeyField: true,
                },
              ],
            },
          ],
        },
      },
    } as unknown as MultiSigEnvelopeV2JSON;
    expect(() => MajikSignatureEnvelopeV2.fromJSON(unknownSignerKey)).toThrow(
      /allowedSigners\[\]\.keys\[\] contains unsupported field/i,
    );
  });

  it("rejects a unified signer policy that omits its recorded issuer", () => {
    const envelope = MajikSignatureEnvelopeV2.empty().withPolicy(
      {
        signers: {
          mode: "allowlist",
          allowedSigners: [expectedSigner(key)],
        },
        algorithms: { mode: "issuer" },
      },
      key.fingerprint,
    );
    const tampered = envelope.toJSON();
    tampered.policy = {
      ...tampered.policy!,
      signers: {
        mode: "allowlist",
        allowedSigners: [expectedSigner(secondKey)],
      },
    };
    expect(tampered.policy?.issuerSignerId).toBe(key.fingerprint);
    expect(tampered.policy?.signers.mode).toBe("allowlist");
    expect(() => MajikSignatureEnvelopeV2.fromJSON(tampered)).toThrow(
      /policy signer allowlist must include its issuer/i,
    );
  });

  it("seals the complete signer records and content hashes using MajikHash", async () => {
    const signature = await MajikSignatureRecordV2.sign(
      "content covered by seal",
      key,
    );
    const secondSignature = await MajikSignatureRecordV2.sign(
      "content covered by seal",
      secondKey,
    );
    const envelope = MajikSignatureEnvelopeV2.empty()
      .withSignature(signature)
      .withSignature(secondSignature);
    const sealed = envelope.withSeal(key.fingerprint, STAMP);

    expect(sealed.seal?.hash).toBeInstanceOf(MajikHash);
    expect(sealed.seal?.hash.alg).toBe(HASH_ALGORITHM_ID.SHA3_512);
    expect(sealed.verifySeal().valid).toBe(true);

    const tampered = sealed.toJSON();
    tampered.signatures[0].contentHash.hash =
      MajikHash.digest("different content").toHex();
    const parsedTampered = MajikSignatureEnvelopeV2.fromJSON(tampered);
    expect(parsedTampered.verifySeal().valid).toBe(false);

    const changedSealer = sealed.toJSON();
    changedSealer.seal!.sealedBy = secondKey.fingerprint;
    const parsedChangedSealer =
      MajikSignatureEnvelopeV2.fromJSON(changedSealer);
    expect(parsedChangedSealer.verifySeal().valid).toBe(false);
  });

  it("retains the original V2 allowlist seal preimage through policy-v0 normalization", async () => {
    const content = "legacy v2 allowlist seal compatibility";
    const allowedSigners = [expectedSigner(key)];
    const allowlistHash =
      MajikSignatureEnvelopeV2.hashAllowlist(allowedSigners);
    const signature = await MajikSignatureRecordV2.sign(content, key, {
      allowlistHash,
    });
    const envelope = MajikSignatureEnvelopeV2.empty()
      .withAllowlist(allowedSigners, key.fingerprint)
      .withSignature(signature);
    const sealed = envelope.withSeal(key.fingerprint, STAMP);

    expect(sealed.policy?.version).toBe(0);
    expect(sealed.verifyPolicyIntegrity().valid).toBe(true);
    expect(sealed.verifySeal().valid).toBe(true);

    const fromJSON = MajikSignatureEnvelopeV2.fromJSON(sealed.toJSON());
    expect(fromJSON.policy?.version).toBe(0);
    expect(fromJSON.verifySeal().valid).toBe(true);

    const fromCBOR = MajikSignatureEnvelopeV2.fromCBOR(sealed.toCBOR());
    expect(fromCBOR.policy?.version).toBe(0);
    expect(fromCBOR.verifyPolicyIntegrity().valid).toBe(true);
    expect(fromCBOR.verifySeal().valid).toBe(true);
  });

  it("produces different seals when the signed content changes", async () => {
    const first = await MajikSignatureRecordV2.sign("first content", key);
    const second = await MajikSignatureRecordV2.sign("second content", key);

    const firstSeal = MajikSignatureEnvelopeV2.empty()
      .withSignature(first)
      .withSeal(key.fingerprint, STAMP);
    const secondSeal = MajikSignatureEnvelopeV2.empty()
      .withSignature(second)
      .withSeal(key.fingerprint, STAMP);

    expect(firstSeal.seal?.hash.equals(secondSeal.seal?.hash)).toBe(false);
  });

  it("hash-links revisions using MajikHash and supports mixed revision versions", () => {
    const first = {
      version: 1,
      timestamp: STAMP,
      contentHash: MajikHash.digest("revision one").toJSON(),
    };
    const previous = MajikSignatureEnvelopeV2.hashFileVersionEntry(first);
    const second = {
      version: 2,
      timestamp: "2026-12-07T12:05:00.000Z",
      contentHash: MajikHash.digest("revision two").toJSON(),
      previousVersionHash: previous.toJSON(),
    };

    const envelope = MajikSignatureEnvelopeV2.empty()
      .withFileVersion(first)
      .withFileVersion(second);

    expect(envelope.fileVersions[0].contentHash).toBeInstanceOf(MajikHash);
    expect(envelope.fileVersions[1].previousVersionHash).toBeInstanceOf(
      MajikHash,
    );
    expect(envelope.verifyVersionChainIntegrity().valid).toBe(true);
  });

  it("round-trips hashes as hex JSON and native CBOR byte strings", async () => {
    const signature = await MajikSignatureRecordV2.sign(
      "CBOR envelope content",
      key,
      {
        hashAlgorithm: HASH_ALGORITHM_ID.SHA3_512,
      },
    );
    const sealed = MajikSignatureEnvelopeV2.empty()
      .withSignature(signature)
      .withSeal(key.fingerprint, STAMP);

    const json = sealed.toJSON();
    expect(json.signatures[0].contentHash.hash).toMatch(/^[0-9a-f]{128}$/);
    expect(json.seal?.hash.hash).toMatch(/^[0-9a-f]{128}$/);

    const fromJSON = MajikSignatureEnvelopeV2.fromJSON(json);
    expect(fromJSON.seal?.hash).toBeInstanceOf(MajikHash);
    expect(fromJSON.signatures[0].contentHash).toBeInstanceOf(MajikHash);

    const fromCBOR = MajikSignatureEnvelopeV2.fromCBOR(sealed.toCBOR());
    expect(fromCBOR.seal?.hash.equals(sealed.seal?.hash)).toBe(true);
    expect(fromCBOR.verifySeal().valid).toBe(true);
  });

  it("retains legacy v1 seal verification and legacy revision links", async () => {
    const content = new TextEncoder().encode("legacy envelope content");
    const legacySignature = await MajikSignature.v1.sign(content, key);
    const legacyVersion = {
      version: 1,
      timestamp: STAMP,
      contentHash: bytesToBase64(MajikHash.digest("legacy revision").toBytes()),
    };
    const legacyEnvelope = MajikSignatureEnvelope.empty()
      .withFileVersion(legacyVersion)
      .withSignature(legacySignature.toJSON())
      .withSeal(key.fingerprint, STAMP);

    const migrated = MajikSignatureEnvelopeV2.fromLegacyJSON(
      legacyEnvelope.toJSON(),
    );

    expect(migrated.signatures[0].payloadVersion).toBe(1);
    expect(migrated.seal?.payloadVersion).toBe(1);
    expect(migrated.fileVersions[0].contentHash).toBeInstanceOf(MajikHash);
    expect(migrated.verifyVersionChainIntegrity().valid).toBe(true);
    expect(migrated.verifySeal().valid).toBe(true);
  });

  it("emits and reads the v2 MJKSIG container while retaining v1-container migration", async () => {
    const signature = await MajikSignatureRecordV2.sign(
      "MJKSIG v2 container",
      key,
      {
        hashAlgorithm: HASH_ALGORITHM_ID.SHA3_512,
      },
    );
    const envelope = MajikSignatureEnvelopeV2.empty()
      .withSignature(signature)
      .withSeal(key.fingerprint, STAMP);

    const bytes = envelope.toMJKSIGBytes();
    expect(bytes[6]).toBe(2);
    const parsed = await MajikSignatureEnvelopeV2.fromMJKSIG(bytes);
    expect(parsed.verifySeal().valid).toBe(true);
    expect(parsed.signatures[0].contentHash.alg).toBe(
      HASH_ALGORITHM_ID.SHA3_512,
    );

    const blobParsed = await MajikSignatureEnvelopeV2.fromMJKSIG(
      envelope.toMJKSIG(),
    );
    expect(blobParsed.verifySeal().valid).toBe(true);

    const legacy = await MajikSignature.v1.sign(
      "legacy MJKSIG CBOR schema",
      key,
    );
    const legacyEnvelope = MajikSignatureEnvelope.empty()
      .withSignature(legacy.toJSON())
      .withSeal(key.fingerprint, STAMP);
    const migrated = await MajikSignatureEnvelopeV2.fromMJKSIG(
      legacyEnvelope.toMJKSIGBytes(),
    );
    expect(migrated.signatures[0].payloadVersion).toBe(1);
    expect(migrated.seal?.payloadVersion).toBe(1);
    expect(migrated.verifySeal().valid).toBe(true);
  });

  it("anchors only a matching seal digest", async () => {
    const signature = await MajikSignatureRecordV2.sign("anchor target", key);
    const sealed = MajikSignatureEnvelopeV2.empty()
      .withSignature(signature)
      .withSeal(key.fingerprint, STAMP);
    const anchor = {
      version: 2 as const,
      id: "anchor-1",
      chain: "solana",
      network: "devnet",
      digest: sealed.seal!.hash,
      memo: `majik-notary-v-1:${sealed.seal!.hash.toHex()}`,
      txSignature: "5HueCGU8rMjxEXxiPuD5BDku4MkFqeZyd4f1zLh2m7xJ",
      slot: 42,
      blockTime: 1_796_700_000,
      confirmedAt: STAMP,
      status: "confirmed" as const,
    };

    const anchored = sealed.withChainAnchor(anchor);
    expect(anchored.chainAnchors[0].digest).toBeInstanceOf(MajikHash);
    expect(() =>
      sealed.withChainAnchor({
        ...anchor,
        digest: MajikHash.digest("not the seal"),
      }),
    ).toThrow(/does not match/i);
  });
});

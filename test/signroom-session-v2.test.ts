import { beforeAll, describe, expect, it } from "vitest";
import type { MajikKey } from "@majikah/majik-key";
import { KeyId } from "@majikah/majik-key";
import { MajikSignature } from "../src/majik-signature.js";

import { MajikSignatureEnvelopeV2 } from "../src/protocol/v2/envelope.js";
import { buildSessionContextHashV2 } from "../src/core/session-context.js";
import {
  bytesToBase64,
  hashContent,
  MajikHash,
  HASH_ALGORITHM_ID,
} from "../src/core/hash/index.js";
import { getTestKey } from "./helpers/crypto.js";

const TSA_ID = "tsa.majikah.solutions";
const TSA_TIME = "2026-12-07T16:30:00.000Z";
const TSA_NONCE = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=";

function context(sessionId: string, challengeId: string, policy: string) {
  return {
    sessionId,
    challengeId,
    policyHash: bytesToBase64(hashContent(policy)),
  };
}

describe("SignRoom v2 session-bound file workflows", () => {
  it("supports caller-selected hash algorithms for session context commitments", () => {
    const value = context(
      "session-hash-agility",
      "challenge-hash-agility",
      "policy-hash-agility",
    );
    const hash = buildSessionContextHashV2(value, HASH_ALGORITHM_ID.SHA3_512);
    expect(hash.alg).toBe(HASH_ALGORITHM_ID.SHA3_512);
    expect(hash).toBeInstanceOf(MajikHash);
  });

  let issuerKey: MajikKey;
  let participantKey: MajikKey;
  let tsaKey: MajikKey;

  beforeAll(async () => {
    [issuerKey, participantKey, tsaKey] = await Promise.all([
      getTestKey(),
      getTestKey(),
      getTestKey(),
    ]);
  }, 120000);

  it("builds a deterministic, namespaced v2 session context commitment", () => {
    const signedContext = context(
      "session-v2-context",
      "challenge-v2-1",
      "policy-v2",
    );
    const digest = buildSessionContextHashV2(signedContext);
    expect(digest).toBeInstanceOf(MajikHash);
    expect(digest.alg).toBe(HASH_ALGORITHM_ID.SHA_256);
    expect(digest.equals(buildSessionContextHashV2(signedContext))).toBe(true);
    expect(
      digest.equals(
        buildSessionContextHashV2({
          ...signedContext,
          challengeId: "challenge-v2-2",
        }),
      ),
    ).toBe(false);
  });

  it("signs and verifies a multi-participant v2 session with a distinct algorithm profile per signer", async () => {
    const file = new Blob(["v2 SignRoom shared document"], {
      type: "text/plain",
    });
    const issuerContext = context(
      "session-v2-multi",
      "challenge-v2-issuer",
      "shared-policy",
    );
    const participantContext = context(
      "session-v2-multi",
      "challenge-v2-participant",
      "shared-policy",
    );
    const issuerProfile = [KeyId.ED25519, KeyId.ML_DSA_87] as const;
    const participantProfile = [KeyId.ML_DSA_87] as const;
    const issuerSigner = MajikSignature.v2.expectedSignerFromKey(
      issuerKey,
      issuerProfile,
    );
    const participantSigner = MajikSignature.v2.expectedSignerFromKey(
      participantKey,
      participantProfile,
    );

    const issuer = await MajikSignature.signSessionFileV2(file, issuerKey, {
      sessionContext: issuerContext,
      contentType: "text/plain",
      policy: {
        signers: {
          mode: "allowlist",
          allowedSigners: [issuerSigner, participantSigner],
        },
        algorithms: {
          mode: "allowlist",
          allowedAlgorithms: [
            ...new Set([...issuerProfile, ...participantProfile]),
          ],
        },
        requiredSigners: [participantKey.fingerprint],
        quorum: { minimumSigners: 2 },
      },
    });
    const participant = await MajikSignature.signSessionFileV2(
      issuer.blob,
      participantKey,
      {
        sessionContext: participantContext,
        contentType: "text/plain",
        existingEnvelope: issuer.envelope,
        algorithms: participantProfile,
      },
    );

    expect(
      issuer.signature.sessionContextHash?.equals(
        buildSessionContextHashV2(issuerContext),
      ),
    ).toBe(true);
    expect(participant.envelope.version).toBe(2);
    expect(participant.envelope.signatures).toHaveLength(2);
    expect(participant.envelope.fileVersions).toHaveLength(2);
    expect(participant.envelope.alg).toEqual([KeyId.ED25519, KeyId.ML_DSA_87]);

    const verified = await MajikSignature.verifySessionFileV2(
      participant.blob,
      participant.mjksig,
      {
        expectedSessionContexts: {
          [issuerKey.fingerprint]: issuerContext,
          [participantKey.fingerprint]: participantContext,
        },
        expectedSignerPublicKeys: {
          [issuerKey.fingerprint]: issuerSigner,
          [participantKey.fingerprint]: participantSigner,
        },
      },
    );

    expect(verified.valid).toBe(true);
    expect(verified.results).toHaveLength(2);
    expect(verified.results.every((entry) => entry.valid)).toBe(true);
    expect(verified.versionChainIntegrity.valid).toBe(true);
    expect(verified.policyIntegrity.valid).toBe(true);
    expect(verified.policyEvaluation.satisfied).toBe(true);
    expect(verified.policyEvaluation.trustedSatisfied).toBe(true);

    const insufficientQuorum = await MajikSignature.verifySessionFileV2(
      participant.blob,
      participant.mjksig,
      {
        expectedSessionContexts: {
          [issuerKey.fingerprint]: issuerContext,
          [participantKey.fingerprint]: participantContext,
        },
        expectedSignerPublicKeys: {
          [issuerKey.fingerprint]: issuerSigner,
          [participantKey.fingerprint]: participantSigner,
        },
        quorum: { minimumSigners: 3 },
      },
    );
    expect(insufficientQuorum.valid).toBe(false);
    expect(insufficientQuorum.policyEvaluation.satisfied).toBe(false);
    expect(insufficientQuorum.policyEvaluation.trustedSatisfied).toBe(false);
    expect(insufficientQuorum.policyEvaluation.reason).toMatch(/quorum/i);
  });

  it("rejects a latest v2 FileVersion that has no matching signer record", async () => {
    const file = new Blob(["v2 unsigned revision"], { type: "text/plain" });
    const sessionContext = context(
      "session-v2-unsigned-revision",
      "challenge-v2-signed",
      "unsigned-revision-policy",
    );
    const signed = await MajikSignature.signSessionFileV2(file, issuerKey, {
      sessionContext,
      contentType: "text/plain",
    });

    const previous = signed.envelope.fileVersions[0];
    const previousHash = MajikSignatureEnvelopeV2.hashFileVersionEntry({
      hashVersion: previous.hashVersion,
      version: previous.version,
      timestamp: previous.timestamp,
      contentHash: previous.contentHash.toJSON(),
      ...(previous.previousVersionHash
        ? { previousVersionHash: previous.previousVersionHash.toJSON() }
        : {}),
      ...(previous.createdBy !== undefined
        ? { createdBy: previous.createdBy }
        : {}),
      ...(previous.message !== undefined ? { message: previous.message } : {}),
    });
    const unsignedEnvelope = signed.envelope.withFileVersion({
      version: 2,
      timestamp: "2026-12-07T16:32:00.000Z",
      contentHash: signed.signature.contentHash.toJSON(),
      previousVersionHash: previousHash.toJSON(),
      createdBy: participantKey.fingerprint,
      message: "Unsigned append must not be accepted",
    });

    const verification = await MajikSignature.verifySessionFileV2(
      signed.blob,
      unsignedEnvelope,
      {
        expectedSessionContexts: {
          [issuerKey.fingerprint]: sessionContext,
        },
        expectedSignerPublicKeys: {
          [issuerKey.fingerprint]:
            MajikSignature.v2.expectedSignerFromKey(issuerKey),
        },
      },
    );

    expect(verification.valid).toBe(false);
    expect(verification.reason).toMatch(/latest v2 FileVersion is not signed/i);
  });

  it("commits an explicit v2 FileVersion and verifies the latest bytes plus historical commitments", async () => {
    const original = new Blob(["v2 revision source"], { type: "text/plain" });
    const issuerContext = context(
      "session-v2-revision",
      "challenge-v2-r1",
      "revision-policy",
    );
    const first = await MajikSignature.signSessionFileV2(original, issuerKey, {
      sessionContext: issuerContext,
      contentType: "text/plain",
    });

    const revisedBytes = new TextEncoder().encode(
      "v2 revision source\nvisual stamp",
    );
    const previous = first.envelope.fileVersions[0];
    const previousHash = MajikSignatureEnvelopeV2.hashFileVersionEntry({
      hashVersion: previous.hashVersion,
      version: previous.version,
      timestamp: previous.timestamp,
      contentHash: previous.contentHash.toJSON(),
      ...(previous.previousVersionHash
        ? { previousVersionHash: previous.previousVersionHash.toJSON() }
        : {}),
      ...(previous.createdBy !== undefined
        ? { createdBy: previous.createdBy }
        : {}),
      ...(previous.message !== undefined ? { message: previous.message } : {}),
    });
    const suppliedVersion = {
      version: 2,
      timestamp: "2026-12-07T16:35:00.000Z",
      contentHash: MajikHash.digest(revisedBytes).toJSON(),
      previousVersionHash: previousHash.toJSON(),
      createdBy: participantKey.fingerprint,
      message: "Participant added a visual stamp",
    };
    const participantContext = context(
      "session-v2-revision",
      "challenge-v2-r2",
      "revision-policy",
    );
    const second = await MajikSignature.signSessionFileV2(
      new Blob([revisedBytes], { type: "text/plain" }),
      participantKey,
      {
        sessionContext: participantContext,
        existingEnvelope: first.envelope,
        fileVersion: suppliedVersion,
      },
    );

    expect(second.envelope.fileVersions).toHaveLength(2);
    expect(
      second.envelope.fileVersions[1].contentHash.equals(
        MajikHash.fromJSON(suppliedVersion.contentHash),
      ),
    ).toBe(true);

    const verified = await MajikSignature.verifySessionFileV2(
      second.blob,
      second.mjksig,
      {
        expectedSessionContexts: {
          [issuerKey.fingerprint]: issuerContext,
          [participantKey.fingerprint]: participantContext,
        },
        expectedSignerPublicKeys: {
          [issuerKey.fingerprint]:
            MajikSignature.v2.expectedSignerFromKey(issuerKey),
          [participantKey.fingerprint]:
            MajikSignature.v2.expectedSignerFromKey(participantKey),
        },
      },
    );

    expect(verified.valid).toBe(true);
    expect(verified.results).toHaveLength(2);
    expect(verified.versionChainIntegrity.valid).toBe(true);
  });

  it("rejects reused one-time challenges and mismatched authoritative contexts", async () => {
    const file = new Blob(["v2 challenge isolation"], { type: "text/plain" });
    const firstContext = context(
      "session-v2-isolation",
      "challenge-reused",
      "policy-v2",
    );
    const secondContext = context(
      "session-v2-isolation",
      "challenge-reused",
      "policy-v2",
    );
    const issuerSigner = MajikSignature.v2.expectedSignerFromKey(issuerKey);
    const participantSigner =
      MajikSignature.v2.expectedSignerFromKey(participantKey);

    const issuer = await MajikSignature.signSessionFileV2(file, issuerKey, {
      sessionContext: firstContext,
      expectedSigners: [issuerSigner, participantSigner],
    });
    const participant = await MajikSignature.signSessionFileV2(
      issuer.blob,
      participantKey,
      {
        sessionContext: secondContext,
        existingEnvelope: issuer.envelope,
      },
    );

    const reused = await MajikSignature.verifySessionFileV2(
      participant.blob,
      participant.mjksig,
      {
        expectedSessionContexts: {
          [issuerKey.fingerprint]: firstContext,
          [participantKey.fingerprint]: secondContext,
        },
        expectedSignerPublicKeys: {
          [issuerKey.fingerprint]: issuerSigner,
          [participantKey.fingerprint]: participantSigner,
        },
      },
    );
    expect(reused.valid).toBe(false);
    expect(reused.reason).toMatch(/distinct one-time challenge/i);

    const wrongSession = await MajikSignature.verifySessionFileV2(
      participant.blob,
      participant.mjksig,
      {
        expectedSessionContexts: {
          [issuerKey.fingerprint]: firstContext,
          [participantKey.fingerprint]: context(
            "different-session",
            "different-challenge",
            "policy-v2",
          ),
        },
        expectedSignerPublicKeys: {
          [issuerKey.fingerprint]: issuerSigner,
          [participantKey.fingerprint]: participantSigner,
        },
      },
    );
    expect(wrongSession.valid).toBe(false);
  });

  it("attaches and verifies a v2 signature-scoped TSA token under a pinned TSA identity", async () => {
    const file = new Blob(["v2 SignRoom with a trusted timestamp"], {
      type: "text/plain",
    });
    const sessionContext = context(
      "session-v2-tsa",
      "challenge-v2-tsa",
      "tsa-policy",
    );
    const signed = await MajikSignature.signSessionFileV2(file, issuerKey, {
      sessionContext,
      contentType: "text/plain",
    });
    const tsaSigner = MajikSignature.v2.expectedSignerFromKey(tsaKey);
    const timestamp = await MajikSignature.signTSAV2(
      signed.signature.buildTSARequestPayload("signature"),
      tsaKey,
      {
        id: TSA_ID,
        signerFingerprint: tsaKey.fingerprint,
      },
      {
        timestamp: TSA_TIME,
        nonce: TSA_NONCE,
        id: "v2-session-tsa-token",
      },
    );
    const timestampedSignature = await signed.signature.withTSA(
      timestamp,
      tsaSigner,
    );
    const timestampedEnvelope =
      signed.envelope.withSignature(timestampedSignature);

    const verified = await MajikSignature.verifySessionFileV2(
      signed.blob,
      timestampedEnvelope,
      {
        expectedSessionContexts: {
          [issuerKey.fingerprint]: sessionContext,
        },
        expectedSignerPublicKeys: {
          [issuerKey.fingerprint]:
            MajikSignature.v2.expectedSignerFromKey(issuerKey),
        },
        trustedTsaPublicKeys: tsaSigner,
        requireTSA: true,
        requireTrustedTSA: true,
      },
    );

    expect(verified.valid).toBe(true);
    expect(verified.tsaResults).toEqual([
      {
        signerId: issuerKey.fingerprint,
        present: true,
        valid: true,
        trusted: true,
      },
    ]);
  });
});

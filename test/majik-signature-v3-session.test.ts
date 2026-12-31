import { beforeAll, describe, expect, it } from "vitest";
import { KeyId, type MajikKey } from "@majikah/majik-key";
import { HASH_ALGORITHM_ID, MajikHash } from "../src/core/hash/index.js";
import { MajikSignatureRecordV3 } from "../src/protocol/v3/signature.js";
import { MajikSignature } from "../src/majik-signature.js";
import { MajikSignatureSessionV3 } from "../src/protocol/v3/session.js";
import type { ExpectedSignerV3, MajikSessionSigningContextV3 } from "../src/protocol/v3/types.js";
import { getTestKey } from "./helpers/crypto.js";

const STAMP = "2026-12-31T12:00:00.000Z";
const ALGORITHMS = [KeyId.ED25519, KeyId.ML_DSA_87] as const;

function expectedSigner(key: MajikKey): ExpectedSignerV3 {
  return MajikSignatureRecordV3.expectedSignerFromKey(key, ALGORITHMS);
}

describe("Majik Signature V3 SignRoom", () => {
  let issuer: MajikKey;
  let participant: MajikKey;
  let expectedIssuer: ExpectedSignerV3;
  let expectedParticipant: ExpectedSignerV3;
  let policyHash: MajikHash;

  beforeAll(async () => {
    [issuer, participant] = await Promise.all([getTestKey(), getTestKey()]);
    expectedIssuer = expectedSigner(issuer);
    expectedParticipant = expectedSigner(participant);
    policyHash = MajikHash.digest("immutable SignRoom policy", HASH_ALGORITHM_ID.SHA3_384);
  }, 120000);

  function context(challengeId: string, sessionId = "session-2026-12-31"): MajikSessionSigningContextV3 {
    return {
      version: 3,
      sessionId,
      challengeId,
      policyHash: policyHash.toJSON(),
    };
  }

  async function createCompletedSession(contextOverrides: {
    issuer?: MajikSessionSigningContextV3;
    participant?: MajikSessionSigningContextV3;
  } = {}) {
    const issuerContext = contextOverrides.issuer ?? context("challenge-issuer");
    const participantContext = contextOverrides.participant ?? context("challenge-participant");
    const content = "V3 SignRoom signed agreement";
    const first = await MajikSignatureSessionV3.createEnvelope(content, issuer, issuerContext, {
      signers: {
        mode: "allowlist",
        allowedSigners: [expectedIssuer, expectedParticipant],
      },
      algorithms: { mode: "issuer" },
      requiredSigners: [issuer.fingerprint, participant.fingerprint],
      quorum: { minimumSigners: 2 },
      timestamp: STAMP,
    });
    const complete = await MajikSignatureSessionV3.coSign(
      content,
      first,
      participant,
      participantContext,
      { timestamp: STAMP },
    );
    return {
      content,
      envelope: complete,
      issuerContext,
      participantContext,
    };
  }

  it("commits distinct participant contexts into V3 signer preimages and verifies the session", async () => {
    const session = await createCompletedSession();
    expect(session.envelope.signatures).toHaveLength(2);
    expect(session.envelope.signatures.every((signature) => signature.sessionContextHash !== undefined)).toBe(true);

    const result = await MajikSignatureSessionV3.verifyEnvelope(
      session.content,
      session.envelope,
      {
        expectedSessionContexts: {
          [issuer.fingerprint]: session.issuerContext,
          [participant.fingerprint]: session.participantContext,
        },
        expectedSigners: [expectedIssuer, expectedParticipant],
        requireTrustedSigners: true,
        now: new Date(STAMP),
      },
    );
    expect(result.contextValid).toBe(true);
    expect(result.valid).toBe(true);
    expect(result.sessionId).toBe("session-2026-12-31");
    expect(result.policyHash).toEqual(policyHash.toJSON());
    expect(result.envelope.policyEvaluation.satisfied).toBe(true);
  });

  it("rejects a participant context from another session or policy", async () => {
    const session = await createCompletedSession();
    const mismatched = {
      [issuer.fingerprint]: session.issuerContext,
      [participant.fingerprint]: context("challenge-participant", "different-session"),
    };
    const result = await MajikSignatureSessionV3.verifyEnvelope(
      session.content,
      session.envelope,
      {
        expectedSessionContexts: mismatched,
        expectedSigners: [expectedIssuer, expectedParticipant],
        now: new Date(STAMP),
      },
    );
    expect(result.contextValid).toBe(false);
    expect(result.valid).toBe(false);
    expect(result.reason).toMatch(/same session/i);
  });

  it("rejects repeated challenge IDs and missing authoritative contexts", async () => {
    const duplicate = await createCompletedSession({
      issuer: context("same-challenge"),
      participant: context("same-challenge"),
    });
    const duplicateResult = await MajikSignatureSessionV3.verifyEnvelope(
      duplicate.content,
      duplicate.envelope,
      {
        expectedSessionContexts: {
          [issuer.fingerprint]: duplicate.issuerContext,
          [participant.fingerprint]: duplicate.participantContext,
        },
        expectedSigners: [expectedIssuer, expectedParticipant],
        now: new Date(STAMP),
      },
    );
    expect(duplicateResult.contextValid).toBe(false);
    expect(duplicateResult.reason).toMatch(/distinct one-time challenges/i);

    const missing = await MajikSignatureSessionV3.verifyEnvelope(
      duplicate.content,
      duplicate.envelope,
      {
        expectedSessionContexts: {
          [issuer.fingerprint]: duplicate.issuerContext,
        },
        expectedSigners: [expectedIssuer, expectedParticipant],
        now: new Date(STAMP),
      },
    );
    expect(missing.contextValid).toBe(false);
    expect(missing.reason).toMatch(/exactly/i);
  });

  it("rejects modified context commitments without changing the envelope signatures", async () => {
    const session = await createCompletedSession();
    const altered = {
      ...session.participantContext,
      challengeId: "attacker-substituted-challenge",
    };
    const result = await MajikSignatureSessionV3.verifyEnvelope(
      session.content,
      session.envelope,
      {
        expectedSessionContexts: {
          [issuer.fingerprint]: session.issuerContext,
          [participant.fingerprint]: altered,
        },
        expectedSigners: [expectedIssuer, expectedParticipant],
        now: new Date(STAMP),
      },
    );
    expect(result.contextValid).toBe(false);
    expect(result.valid).toBe(false);
    expect(result.reason).toMatch(/does not match/i);
  });

  it("uses V3 by default through the root session-file methods", async () => {
    const file = new Blob(["root SignRoom V3 file bytes"], { type: "text/plain" });
    const participantContext = context("root-file-challenge");
    const signed = await MajikSignature.signSessionFile(file, issuer, {
      context: participantContext,
      timestamp: STAMP,
      contentType: "text/plain",
    });
    expect(signed.envelope.version).toBe(3);
    expect(signed.signature.version).toBe(3);
    expect(signed.sessionContextHash).toEqual(signed.signature.sessionContextHash?.toJSON());

    const verified = await MajikSignature.verifySessionFile(
      file,
      signed.envelope,
      {
        expectedSessionContexts: { [issuer.fingerprint]: participantContext },
        expectedSigners: [expectedIssuer],
        requireTrustedSigners: true,
        now: new Date(STAMP),
      },
    );
    expect(verified.valid).toBe(true);
    expect(verified.contextValid).toBe(true);
    expect(verified.envelope.cryptographicallyValid).toBe(true);
  });

  it("provides a root V3 embedded SignRoom signing method", async () => {
    const file = new Blob(["root embedded SignRoom bytes"], { type: "text/plain" });
    const participantContext = context("root-embedded-challenge");
    const signed = await MajikSignature.signSessionFileEmbedded(file, issuer, {
      context: participantContext,
      timestamp: STAMP,
      contentType: "text/plain",
    });
    expect(signed.envelope.version).toBe(3);
    expect(signed.blob).toBeInstanceOf(Blob);
  });
});

import { describe, expect, it } from "vitest";
import { KeyId, type MajikKeyFingerprint } from "@majikah/majik-key";
import { evaluateSignerTrust } from "../src/core/trust/evaluate.js";
import type {
  TrustEvaluationContext,
  TrustSubject,
  TrustedSignerResolution,
} from "../src/core/trust/types.js";

const SIGNER_ID = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=" as MajikKeyFingerprint;
const PUBLIC_KEY = "AQIDBA==";
const SIGNED_AT = "2026-06-01T00:00:00.000Z";
const VERIFIED_AT = "2026-12-31T00:00:00.000Z";

const subject: TrustSubject = {
  signerId: SIGNER_ID,
  keys: [{ id: KeyId.ED25519, publicKey: PUBLIC_KEY }],
};

const context: TrustEvaluationContext = {
  signedAt: SIGNED_AT,
  verificationTime: VERIFIED_AT,
};

function trustedResolution(
  overrides: Partial<TrustedSignerResolution> = {},
): TrustedSignerResolution {
  return {
    signerId: SIGNER_ID,
    identityStatus: "trusted",
    authorizedPurposes: ["signer"],
    keys: [{ id: KeyId.ED25519, publicKey: PUBLIC_KEY, status: "active" }],
    sourceId: "trust-evaluation-test",
    ...overrides,
  };
}

describe("time-aware signer trust evaluation", () => {
  it("records the asserted signing time and verification time separately", () => {
    const evaluation = evaluateSignerTrust(subject, trustedResolution(), "signer", context);

    expect(evaluation.status).toBe("trusted");
    expect(evaluation.signedAt).toBe(SIGNED_AT);
    expect(evaluation.evaluatedAt).toBe(VERIFIED_AT);
    expect(evaluation.keyStatuses).toEqual([
      { id: KeyId.ED25519, status: "active", validAtSigning: "valid" },
    ]);
  });

  it("enforces key validity windows at the asserted signing time", () => {
    const notYetValid = evaluateSignerTrust(
      subject,
      trustedResolution({
        keys: [{
          id: KeyId.ED25519,
          publicKey: PUBLIC_KEY,
          status: "active",
          validFrom: "2026-07-01T00:00:00.000Z",
        }],
      }),
      "signer",
      context,
    );
    expect(notYetValid.status).toBe("untrusted");
    expect(notYetValid.reasonCodes).toContain("key-not-yet-valid");
    expect(notYetValid.keyStatuses[0]?.validAtSigning).toBe("invalid");

    const expired = evaluateSignerTrust(
      subject,
      trustedResolution({
        keys: [{
          id: KeyId.ED25519,
          publicKey: PUBLIC_KEY,
          status: "active",
          validUntil: "2026-05-31T23:59:59.999Z",
        }],
      }),
      "signer",
      context,
    );
    expect(expired.status).toBe("untrusted");
    expect(expired.reasonCodes).toContain("key-expired");
  });

  it("accepts a retired key for historical signatures only before retirement", () => {
    const retiredAfterSigning = evaluateSignerTrust(
      subject,
      trustedResolution({
        keys: [{
          id: KeyId.ED25519,
          publicKey: PUBLIC_KEY,
          status: "retired",
          retiredAt: "2026-07-01T00:00:00.000Z",
        }],
      }),
      "signer",
      context,
    );
    expect(retiredAfterSigning.status).toBe("unknown");
    expect(retiredAfterSigning.timeEvidenceRequired).toBe(true);
    expect(retiredAfterSigning.reasonCodes).toContain("signing-time-not-attested");
    expect(retiredAfterSigning.keyStatuses[0]?.status).toBe("retired");
    expect(retiredAfterSigning.keyStatuses[0]?.validAtSigning).toBe("valid");

    const signedAfterRetirement = evaluateSignerTrust(
      subject,
      trustedResolution({
        keys: [{
          id: KeyId.ED25519,
          publicKey: PUBLIC_KEY,
          status: "retired",
          retiredAt: "2026-05-01T00:00:00.000Z",
        }],
      }),
      "signer",
      context,
    );
    expect(signedAfterRetirement.status).toBe("untrusted");
    expect(signedAfterRetirement.reasonCodes).toContain("key-retired");
  });

  it("distinguishes signatures before and after the effective revocation time", () => {
    const revokedAfterSigning = evaluateSignerTrust(
      subject,
      trustedResolution({
        keys: [{
          id: KeyId.ED25519,
          publicKey: PUBLIC_KEY,
          status: "revoked",
          revokedAt: "2026-07-01T00:00:00.000Z",
        }],
      }),
      "signer",
      context,
    );
    expect(revokedAfterSigning.status).toBe("unknown");
    expect(revokedAfterSigning.timeEvidenceRequired).toBe(true);
    expect(revokedAfterSigning.reasonCodes).toContain("signing-time-not-attested");
    expect(revokedAfterSigning.keyStatuses[0]?.status).toBe("revoked");
    expect(revokedAfterSigning.keyStatuses[0]?.validAtSigning).toBe("valid");

    const signedAfterRevocation = evaluateSignerTrust(
      subject,
      trustedResolution({
        keys: [{
          id: KeyId.ED25519,
          publicKey: PUBLIC_KEY,
          status: "revoked",
          revokedAt: "2026-05-01T00:00:00.000Z",
        }],
      }),
      "signer",
      context,
    );
    expect(signedAfterRevocation.status).toBe("untrusted");
    expect(signedAfterRevocation.reasonCodes).toContain("key-revoked");
  });

  it("fails closed when a retired or revoked key has no effective timestamp", () => {
    const noRevocationTime = evaluateSignerTrust(
      subject,
      trustedResolution({
        keys: [{ id: KeyId.ED25519, publicKey: PUBLIC_KEY, status: "revoked" }],
      }),
      "signer",
      context,
    );
    expect(noRevocationTime.status).toBe("untrusted");
    expect(noRevocationTime.reasonCodes).toContain("key-revoked");

    const noRetirementTime = evaluateSignerTrust(
      subject,
      trustedResolution({
        keys: [{ id: KeyId.ED25519, publicKey: PUBLIC_KEY, status: "retired" }],
      }),
      "signer",
      context,
    );
    expect(noRetirementTime.status).toBe("untrusted");
    expect(noRetirementTime.reasonCodes).toContain("key-retired");
  });

  it("evaluates authorization validity separately from identity trust", () => {
    const beforeAuthorization = evaluateSignerTrust(
      subject,
      trustedResolution({
        authorizationValidFrom: "2026-07-01T00:00:00.000Z",
      }),
      "signer",
      context,
    );
    expect(beforeAuthorization.identityTrusted).toBe(true);
    expect(beforeAuthorization.authorized).toBe(false);
    expect(beforeAuthorization.status).toBe("untrusted");
    expect(beforeAuthorization.reasonCodes).toContain("authorization-not-yet-valid");

    const validAuthorization = evaluateSignerTrust(
      subject,
      trustedResolution({
        authorizationValidFrom: "2026-05-01T00:00:00.000Z",
        authorizationValidUntil: "2027-07-01T00:00:00.000Z",
      }),
      "signer",
      context,
    );
    expect(validAuthorization.status).toBe("trusted");
    expect(validAuthorization.identityTrusted).toBe(true);
    expect(validAuthorization.authorized).toBe(true);
  });

  it("requires trusted time when key validity expired after the asserted signing time", () => {
    const expiredAfterSigning = evaluateSignerTrust(
      subject,
      trustedResolution({
        keys: [{
          id: KeyId.ED25519,
          publicKey: PUBLIC_KEY,
          status: "active",
          validFrom: "2026-01-01T00:00:00.000Z",
          validUntil: "2026-07-01T00:00:00.000Z",
        }],
      }),
      "signer",
      context,
    );
    expect(expiredAfterSigning.status).toBe("unknown");
    expect(expiredAfterSigning.timeEvidenceRequired).toBe(true);
    expect(expiredAfterSigning.reasonCodes).toContain("signing-time-not-attested");
    expect(expiredAfterSigning.keyStatuses[0]?.validAtSigning).toBe("valid");
  });

  it("requires trusted time when purpose authorization expired after the asserted signing time", () => {
    const expiredAfterSigning = evaluateSignerTrust(
      subject,
      trustedResolution({
        authorizationValidFrom: "2026-01-01T00:00:00.000Z",
        authorizationValidUntil: "2026-07-01T00:00:00.000Z",
      }),
      "signer",
      context,
    );
    expect(expiredAfterSigning.identityTrusted).toBe(true);
    expect(expiredAfterSigning.authorized).toBe(true);
    expect(expiredAfterSigning.status).toBe("unknown");
    expect(expiredAfterSigning.timeEvidenceRequired).toBe(true);
    expect(expiredAfterSigning.reasonCodes).toContain("signing-time-not-attested");
  });

  it("returns unknown for malformed provider lifecycle timestamps", () => {
    const malformed = evaluateSignerTrust(
      subject,
      trustedResolution({
        keys: [{
          id: KeyId.ED25519,
          publicKey: PUBLIC_KEY,
          status: "active",
          validFrom: "not-a-timestamp",
        }],
      }),
      "signer",
      context,
    );
    expect(malformed.status).toBe("unknown");
    expect(malformed.reasonCodes).toContain("provider-response-invalid");
  });

  it("returns unknown when lifecycle evidence needs a signing time but none is supplied", () => {
    const missingTime = evaluateSignerTrust(
      subject,
      trustedResolution({
        keys: [{
          id: KeyId.ED25519,
          publicKey: PUBLIC_KEY,
          status: "retired",
          retiredAt: "2026-07-01T00:00:00.000Z",
        }],
      }),
      "signer",
    );
    expect(missingTime.status).toBe("unknown");
    expect(missingTime.reasonCodes).toContain("key-lifecycle-time-unknown");
  });
});

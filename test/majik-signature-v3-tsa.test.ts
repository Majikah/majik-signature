import { beforeAll, describe, expect, it } from "vitest";
import { KeyId, type MajikKey } from "@majikah/majik-key";
import { HASH_ALGORITHM_ID, MajikHash } from "../src/core/hash/index.js";
import { MajikSignature } from "../src/majik-signature.js";
import { MajikSignatureRecordV3 } from "../src/protocol/v3/signature.js";
import type { MajikTSARequestV3, ExpectedSignerV3 } from "../src/protocol/v3/types.js";
import type { TrustProvider, TrustProviderRequest } from "../src/core/trust/types.js";
import { getTestKey } from "./helpers/crypto.js";

const SIGNED_AT = "2026-05-31T23:59:59.000Z";
const TSA_AT = "2026-06-01T00:00:00.000Z";
const RETIRED_AT = "2026-06-30T00:00:00.000Z";
const VERIFIED_AT = "2026-12-31T12:00:00.000Z";
const ALGORITHMS = [KeyId.ED25519, KeyId.ML_DSA_87] as const;
const TSA_ID = "tsa.test.majikah.solutions";

function expectedSigner(key: MajikKey): ExpectedSignerV3 {
  return MajikSignatureRecordV3.expectedSignerFromKey(key, ALGORITHMS);
}

describe("Majik Signature V3 timestamp authority", () => {
  let signer: MajikKey;
  let tsa: MajikKey;
  let trustedSigner: ExpectedSignerV3;
  let trustedTsa: ExpectedSignerV3;

  beforeAll(async () => {
    [signer, tsa] = await Promise.all([getTestKey(), getTestKey()]);
    trustedSigner = expectedSigner(signer);
    trustedTsa = expectedSigner(tsa);
  }, 120000);

  async function createStampedRecord(scope: "content" | "signature" = "signature") {
    const record = await MajikSignatureRecordV3.sign("historical V3 timestamp subject", signer, {
      algorithms: ALGORITHMS,
      hashAlgorithm: HASH_ALGORITHM_ID.SHA_384,
      policyHash: MajikHash.digest("timestamp subject policy", HASH_ALGORITHM_ID.SHA_384),
      timestamp: SIGNED_AT,
    });
    const request = record.buildTSARequestPayload(scope, HASH_ALGORITHM_ID.SHA3_256);
    const token = await MajikSignature.v3.signTSA(request, tsa, {
      id: TSA_ID,
      signerFingerprint: tsa.fingerprint,
      policyId: "test-accuracy-profile",
    }, {
      timestamp: TSA_AT,
      accuracyMs: 250,
      hashAlgorithm: HASH_ALGORITHM_ID.SHA_384,
    });
    return { record, request, token };
  }

  it("issues, attaches, verifies, and round-trips a signature-scope V3 token", async () => {
    const { record, request, token } = await createStampedRecord();
    expect(request.version).toBe(3);
    expect(request.requestId.length).toBeGreaterThan(0);
    expect(request.nonce).toMatch(/^[A-Za-z0-9+/]{43}=$/);
    expect(request.digest.scope).toBe("signature");
    expect(token.version).toBe(3);
    expect(token.payloadVersion).toBe(3);
    expect(token.payload.requestId).toBe(request.requestId);
    expect(token.payload.nonce).toBe(request.nonce);
    expect(token.payload.timestamp).toBe(TSA_AT);
    expect(token.payload.accuracyMs).toBe(250);
    expect(token.policy.signerId).toBe(tsa.fingerprint);

    const attached = await record.withTSA(token, {
      expectedRequest: request,
      expectedTsa: trustedTsa,
      now: new Date(TSA_AT),
    });
    expect(attached.hasTSA).toBe(true);
    const verified = await attached.verifyTSA({
      expectedRequest: request,
      expectedTsa: trustedTsa,
      now: new Date(TSA_AT),
    });
    expect(verified.valid).toBe(true);
    expect(verified.cryptographicallyValid).toBe(true);
    expect(verified.trusted).toBe(true);
    expect(verified.requestMatched).toBe(true);
    expect(verified.fresh).toBe(true);
    expect(verified.digest?.scope).toBe("signature");

    const jsonRoundTrip = MajikSignatureRecordV3.fromJSON(attached.toJSON());
    expect(jsonRoundTrip.toJSON()).toEqual(attached.toJSON());
    expect((await jsonRoundTrip.verifyTSA({
      expectedRequest: request,
      expectedTsa: trustedTsa,
      now: new Date(TSA_AT),
    })).valid).toBe(true);

    const cborRoundTrip = MajikSignatureRecordV3.fromCBOR(attached.toCBOR());
    expect(cborRoundTrip.toJSON()).toEqual(attached.toJSON());
    expect((await cborRoundTrip.verifyTSA({
      expectedRequest: request,
      expectedTsa: trustedTsa,
      now: new Date(TSA_AT),
    })).valid).toBe(true);
  });

  it("rejects a replayed or altered request ID and nonce", async () => {
    const { record, request, token } = await createStampedRecord();
    const wrongRequest: MajikTSARequestV3 = {
      ...request,
      requestId: "different-request-id",
      nonce: "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=",
    };
    const attached = await record.withTSA(token, {
      expectedTsa: trustedTsa,
      now: new Date(TSA_AT),
    });
    const result = await attached.verifyTSA({
      expectedTsa: trustedTsa,
      expectedRequest: wrongRequest,
      now: new Date(TSA_AT),
    });
    expect(result.valid).toBe(false);
    expect(result.requestMatched).toBe(false);
    expect(result.reason).toMatch(/request ID, nonce/i);
  });

  it("rejects a tampered V3 TSA payload even when the digest is unchanged", async () => {
    const { record, token } = await createStampedRecord();
    const tampered = {
      ...token,
      payload: {
        ...token.payload,
        requestId: "tampered-request-id",
      },
    };
    const untrustedRecord = MajikSignatureRecordV3.fromJSON({
      ...record.toJSON(),
      tsa: tampered,
    });
    const result = await untrustedRecord.verifyTSA({
      expectedTsa: trustedTsa,
      now: new Date(TSA_AT),
    });
    expect(result.valid).toBe(false);
    expect(result.cryptographicallyValid).toBe(false);
  });

  it("enforces timestamp freshness and future-skew limits", async () => {
    const { record, token } = await createStampedRecord();
    const attached = await record.withTSA(token, {
      expectedTsa: trustedTsa,
      now: new Date(TSA_AT),
    });
    const stale = await attached.verifyTSA({
      expectedTsa: trustedTsa,
      now: new Date(VERIFIED_AT),
      maxAgeMs: 1000,
    });
    expect(stale.valid).toBe(false);
    expect(stale.fresh).toBe(false);
    expect(stale.reason).toMatch(/stale/i);

    const future = await attached.verifyTSA({
      expectedTsa: trustedTsa,
      now: new Date("2026-05-31T23:59:59.000Z"),
    });
    expect(future.valid).toBe(false);
    expect(future.fresh).toBe(false);
  });

  it("does not treat content-scope timestamps as proof of signature creation time", async () => {
    const { record, token } = await createStampedRecord("content");
    const attached = await record.withTSA(token, {
      expectedRequest: undefined,
      expectedTsa: trustedTsa,
      now: new Date(TSA_AT),
    });
    const result = await attached.verifyTSA({
      expectedTsa: trustedTsa,
      now: new Date(TSA_AT),
    });
    expect(result.valid).toBe(true);
    expect(result.trusted).toBe(true);
    expect(result.digest?.scope).toBe("content");
  });

  it("uses only trusted signature-scope time evidence for historical signer lifecycle", async () => {
    const content = "historical V3 envelope with TSA";
    const envelope = await MajikSignature.v3.createEnvelope(content, signer, {
      signers: { mode: "allowlist", allowedSigners: [trustedSigner] },
      algorithms: { mode: "issuer" },
      timestamp: SIGNED_AT,
    });
    const request = envelope.signatures[0]!.buildTSARequestPayload("signature");
    const token = await MajikSignature.v3.signTSA(request, tsa, {
      id: TSA_ID,
      signerFingerprint: tsa.fingerprint,
    }, { timestamp: TSA_AT });
    const stamped = await envelope.withTSA(signer.fingerprint, token, {
      expectedRequest: request,
      now: new Date(TSA_AT),
    });

    const provider: TrustProvider = {
      resolveSigner: (input: TrustProviderRequest) => {
        if (input.purpose === "timestamp-authority") {
          return {
            signerId: tsa.fingerprint,
            identityStatus: "trusted",
            authorizedPurposes: ["timestamp-authority"],
            keys: trustedTsa.keys.map((entry) => ({ ...entry, status: "active" as const })),
            sourceId: "v3-tsa-trust-store",
          };
        }
        return {
          signerId: signer.fingerprint,
          identityStatus: "trusted",
          authorizedPurposes: ["signer"],
          keys: trustedSigner.keys.map((entry) => ({
            ...entry,
            status: "retired" as const,
            retiredAt: RETIRED_AT,
          })),
          sourceId: "historical-signer-trust-store",
        };
      },
    };

    const withoutTrustedTime = await envelope.verify({
      trustProvider: provider,
      requireTrustedSigners: true,
      now: new Date(VERIFIED_AT),
    });
    expect(withoutTrustedTime.valid).toBe(false);
    expect(withoutTrustedTime.results[0]?.trustEvaluation.status).toBe("unknown");
    expect(withoutTrustedTime.results[0]?.trustEvaluation.timeEvidenceRequired).toBe(true);

    const withTrustedTime = await stamped.verify({
      trustProvider: provider,
      requireTrustedSigners: true,
      requireTrustedTimestamps: true,
      now: new Date(VERIFIED_AT),
    });
    expect(withTrustedTime.valid).toBe(true);
    expect(withTrustedTime.cryptographicallyValid).toBe(true);
    expect(withTrustedTime.timestampCount).toBe(1);
    expect(withTrustedTime.trustedTimestampCount).toBe(1);
    expect(withTrustedTime.timestampTrustSatisfied).toBe(true);
    expect(withTrustedTime.results[0]?.timestamp?.trusted).toBe(true);
    expect(withTrustedTime.results[0]?.trustEvaluation.status).toBe("trusted");
    expect(withTrustedTime.results[0]?.trustEvaluation.timeEvidenceTimestamp).toBe(TSA_AT);
  });
});

import { beforeAll, describe, expect, it } from "vitest";
import { KeyId, type MajikKey } from "@majikah/majik-key";
import { HASH_ALGORITHM_ID, MajikHash } from "../src/core/hash/index.js";
import { MajikSignatureRecordV3 } from "../src/protocol/v3/signature.js";
import { MajikSignature } from "../src/majik-signature.js";
import type { ExpectedSignerV3 } from "../src/protocol/v3/types.js";
import type { SignatureAlgorithmPolicyProvider } from "../src/core/algorithm-policy/types.js";
import { getTestKey } from "./helpers/crypto.js";

const STAMP = "2026-12-31T12:00:00.000Z";
const ALGORITHMS = [KeyId.ED25519, KeyId.ML_DSA_87] as const;

function expectedSigner(key: MajikKey): ExpectedSignerV3 {
  return MajikSignatureRecordV3.expectedSignerFromKey(key, ALGORITHMS);
}

describe("V3 algorithm lifecycle policy integration", () => {
  let signer: MajikKey;
  let expected: ExpectedSignerV3;

  beforeAll(async () => {
    signer = await getTestKey();
    expected = expectedSigner(signer);
  }, 120000);

  function provider(status: "active" | "verify-only" | "disabled" | "unknown"): SignatureAlgorithmPolicyProvider {
    return {
      resolveAlgorithm: (request) => ({
        algorithm: request.algorithm,
        status,
        sourceId: "test-algorithm-governance",
      }),
    };
  }

  it("rejects new signing with a verify-only algorithm lifecycle status", async () => {
    await expect(MajikSignatureRecordV3.sign("new prohibited signature", signer, {
      algorithms: ALGORITHMS,
      hashAlgorithm: HASH_ALGORITHM_ID.SHA_256,
      policyHash: MajikHash.digest("policy"),
      timestamp: STAMP,
      algorithmPolicyProvider: provider("verify-only"),
    })).rejects.toThrow(/verify-only/i);
  });

  it("allows historical signature verification under verify-only status", async () => {
    const record = await MajikSignatureRecordV3.sign("historical signature", signer, {
      algorithms: ALGORITHMS,
      hashAlgorithm: HASH_ALGORITHM_ID.SHA_256,
      policyHash: MajikHash.digest("historical policy"),
      timestamp: STAMP,
    });
    const result = await MajikSignatureRecordV3.verify(
      "historical signature",
      record,
      expected,
      {
        now: new Date(STAMP),
        algorithmPolicyProvider: provider("verify-only"),
      },
    );
    expect(result.valid).toBe(true);
    expect(result.algorithmPolicy).toHaveLength(2);
    expect(result.algorithmPolicy?.every((entry) =>
      entry.status === "verify-only" && entry.allowed && entry.operation === "verify",
    )).toBe(true);
  });

  it("blocks verification when an algorithm has been disabled by caller policy", async () => {
    const record = await MajikSignatureRecordV3.sign("disabled algorithm", signer, {
      algorithms: ALGORITHMS,
      hashAlgorithm: HASH_ALGORITHM_ID.SHA_256,
      policyHash: MajikHash.digest("disabled policy"),
      timestamp: STAMP,
    });
    const result = await MajikSignatureRecordV3.verifyHash(
      record.contentHash,
      record,
      expected,
      {
        now: new Date(STAMP),
        algorithmPolicyProvider: provider("disabled"),
      },
    );
    expect(result.valid).toBe(false);
    expect(result.algorithmPolicy?.every((entry) => !entry.allowed && entry.status === "disabled")).toBe(true);
    expect(result.reason).toMatch(/disabled/i);
  });

  it("applies verify-only policy through V3 envelope verification", async () => {
    const envelope = await MajikSignature.v3.createEnvelope("policy-governed envelope", signer, {
      signers: { mode: "open" },
      algorithms: { mode: "issuer" },
      timestamp: STAMP,
    });
    const result = await envelope.verify({
      expectedSigners: [expected],
      requireTrustedSigners: true,
      algorithmPolicyProvider: provider("verify-only"),
      now: new Date(STAMP),
    });
    expect(result.cryptographicallyValid).toBe(true);
    expect(result.valid).toBe(true);
    expect(result.results[0]?.verification.algorithmPolicy?.every((entry) => entry.allowed)).toBe(true);
  });

  it("keeps existing registry behavior when no lifecycle provider is configured", async () => {
    const record = await MajikSignatureRecordV3.sign("legacy-default", signer, {
      algorithms: ALGORITHMS,
      hashAlgorithm: HASH_ALGORITHM_ID.SHA_256,
      policyHash: MajikHash.digest("legacy default policy"),
      timestamp: STAMP,
    });
    const result = await MajikSignatureRecordV3.verify(
      "legacy-default",
      record,
      expected,
      { now: new Date(STAMP) },
    );
    expect(result.valid).toBe(true);
    expect(result.algorithmPolicy?.every((entry) =>
      entry.allowed && entry.sourceId === "local-registry-default",
    )).toBe(true);
  });
});

import { describe, expect, it } from "vitest";
import { KeyId } from "@majikah/majik-key";
import { evaluateSignatureAlgorithmPolicy } from "../src/core/algorithm-policy/evaluate.js";
import type { SignatureAlgorithmPolicyProvider } from "../src/core/algorithm-policy/types.js";

describe("signature algorithm lifecycle policy", () => {
  it("keeps the local registry behavior when no provider is configured", async () => {
    const result = await evaluateSignatureAlgorithmPolicy({
      algorithm: KeyId.ED25519,
      operation: "sign",
    });
    expect(result.allowed).toBe(true);
    expect(result.status).toBe("active");
    expect(result.sourceId).toBe("local-registry-default");
  });

  it("permits verification but denies new signing when an algorithm is verify-only", async () => {
    const provider: SignatureAlgorithmPolicyProvider = {
      resolveAlgorithm: (request) => ({
        algorithm: request.algorithm,
        status: "verify-only",
        sourceId: "algorithm-governance",
      }),
    };
    const signing = await evaluateSignatureAlgorithmPolicy({
      algorithm: KeyId.ED25519,
      operation: "sign",
    }, provider);
    const verification = await evaluateSignatureAlgorithmPolicy({
      algorithm: KeyId.ED25519,
      operation: "verify",
    }, provider);
    expect(signing.allowed).toBe(false);
    expect(signing.status).toBe("verify-only");
    expect(verification.allowed).toBe(true);
    expect(verification.status).toBe("verify-only");
  });

  it("denies both signing and verification when an algorithm is disabled", async () => {
    const provider: SignatureAlgorithmPolicyProvider = {
      resolveAlgorithm: (request) => ({
        algorithm: request.algorithm,
        status: "disabled",
      }),
    };
    for (const operation of ["sign", "verify"] as const) {
      const result = await evaluateSignatureAlgorithmPolicy({
        algorithm: KeyId.ED25519,
        operation,
      }, provider);
      expect(result.allowed).toBe(false);
      expect(result.status).toBe("disabled");
    }
  });

  it("fails closed for missing, unknown, malformed, and mismatched policy responses", async () => {
    const providers: SignatureAlgorithmPolicyProvider[] = [
      { resolveAlgorithm: () => undefined },
      { resolveAlgorithm: (request) => ({ algorithm: request.algorithm, status: "unknown" }) },
      { resolveAlgorithm: (request) => ({ algorithm: KeyId.ML_DSA_87, status: "active" }) },
      { resolveAlgorithm: async () => { throw new Error("policy source unavailable"); } },
    ];
    for (const provider of providers) {
      const result = await evaluateSignatureAlgorithmPolicy({
        algorithm: KeyId.ED25519,
        operation: "verify",
      }, provider);
      expect(result.allowed).toBe(false);
      expect(result.status).toBe("unknown");
      expect(result.reason).toBeTruthy();
    }
  });
});

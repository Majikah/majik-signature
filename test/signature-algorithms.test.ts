import { describe, expect, it } from "vitest";
import { KeyId, KEY_ALGORITHMS } from "@majikah/majik-key";
import {
  DEFAULT_SIGNATURE_ALGORITHMS,
  getSignatureAlgorithm,
  knownSignatureAlgorithms,
  resolveSignatureAlgorithms,
  signatureAlgorithmIds,
} from "../src/core/signature-algorithms";

describe("Majik Signature algorithm registry", () => {
  it("defaults to Ed25519 plus ML-DSA-87", () => {
    expect(DEFAULT_SIGNATURE_ALGORITHMS).toEqual([
      KeyId.ED25519,
      KeyId.ML_DSA_87,
    ]);
    expect(signatureAlgorithmIds(resolveSignatureAlgorithms())).toEqual([
      KeyId.ED25519,
      KeyId.ML_DSA_87,
    ]);
  });

  it("only exposes implemented signature-purpose entries from the Majik Key registry", () => {
    for (const algorithm of knownSignatureAlgorithms()) {
      expect(KEY_ALGORITHMS[algorithm.id].purpose).toBe("signature");
      expect(KEY_ALGORITHMS[algorithm.id].implemented).toBe(true);
      expect(["stable", "experimental"]).toContain(
        KEY_ALGORITHMS[algorithm.id].status,
      );
      expect(getSignatureAlgorithm(algorithm.id)).toBe(algorithm);
    }

    expect(getSignatureAlgorithm(KeyId.ML_KEM_768)).toBeUndefined();
    expect(getSignatureAlgorithm(KeyId.LMS)).toBeUndefined();
    expect(getSignatureAlgorithm(KeyId.FN_DSA_512)).toBeUndefined();
  });

  it("canonicalizes caller algorithm order without adding defaults", () => {
    expect(
      signatureAlgorithmIds(
        resolveSignatureAlgorithms([KeyId.ML_DSA_87, KeyId.ED25519]),
      ),
    ).toEqual([KeyId.ED25519, KeyId.ML_DSA_87]);
    expect(signatureAlgorithmIds(
      resolveSignatureAlgorithms([KeyId.ML_DSA_87]),
    )).toEqual([KeyId.ML_DSA_87]);
  });

  it("rejects unknown, non-signature, duplicate, and empty algorithm sets", () => {
    expect(() => resolveSignatureAlgorithms([])).toThrow(/at least one/i);
    expect(() =>
      resolveSignatureAlgorithms([KeyId.ED25519, KeyId.ED25519]),
    ).toThrow(/duplicate/i);
    expect(() => resolveSignatureAlgorithms([KeyId.ML_KEM_768])).toThrow(
      /not a signature algorithm/i,
    );
    expect(() => resolveSignatureAlgorithms([KeyId.FN_DSA_512])).toThrow(
      /reserved/i,
    );
    expect(() =>
      resolveSignatureAlgorithms(["pq:future-signature"]),
    ).toThrow(/unknown/i);
  });

  it("provides known FIPS profile sizes through adapters", () => {
    const ed = getSignatureAlgorithm(KeyId.ED25519)!;
    const ml = getSignatureAlgorithm(KeyId.ML_DSA_87)!;
    const slh = getSignatureAlgorithm(KeyId.SLH_DSA_SHA2_128S)!;

    expect([ed.publicKeyLength, ed.secretKeyLength, ed.signatureLength]).toEqual([
      32, 64, 64,
    ]);
    expect([ml.publicKeyLength, ml.secretKeyLength, ml.signatureLength]).toEqual([
      2592, 4896, 4627,
    ]);
    expect([slh.publicKeyLength, slh.secretKeyLength, slh.signatureLength]).toEqual([
      32, 64, 7856,
    ]);
  });
});

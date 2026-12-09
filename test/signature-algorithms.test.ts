import { describe, expect, it } from "vitest";
import { KeyId, KEY_ALGORITHMS } from "@majikah/majik-key";
import {
  DEFAULT_SIGNATURE_ALGORITHMS,
  getSignatureAlgorithm,
  knownSignatureAlgorithms,
  MajikSignatureHandler,
  SIGNATURE_HANDLER_REGISTRY,
  SignatureHandlerRegistry,
  resolveSignatureAlgorithms,
  signatureAlgorithmIds,
} from "../src/core/signature/index.js";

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
    for (const handler of knownSignatureAlgorithms()) {
      expect(KEY_ALGORITHMS[handler.keyId].purpose).toBe("signature");
      expect(KEY_ALGORITHMS[handler.keyId].implemented).toBe(true);
      expect(["stable", "experimental"]).toContain(
        KEY_ALGORITHMS[handler.keyId].status,
      );
      expect(getSignatureAlgorithm(handler.keyId)).toBe(handler);
    }

    expect(getSignatureAlgorithm(KeyId.ML_KEM_768)).toBeUndefined();
    expect(getSignatureAlgorithm(KeyId.LMS)).toBeUndefined();
    expect(getSignatureAlgorithm(KeyId.FN_DSA_512)).toBeUndefined();
    // Falcon Round 3 is reserved until both SDKs can guarantee one fixed,
    // byte-compatible signature encoding. Do not expose the variable-length
    // Noble primitives through a handler that asserts a fixed size.
    expect(getSignatureAlgorithm(KeyId.FALCON_512)).toBeUndefined();
    expect(getSignatureAlgorithm(KeyId.FALCON_1024)).toBeUndefined();
    expect(() => resolveSignatureAlgorithms([KeyId.FALCON_512])).toThrow(
      /no SignatureHandler is registered/i,
    );
    expect(() => resolveSignatureAlgorithms([KeyId.FALCON_1024])).toThrow(
      /no SignatureHandler is registered/i,
    );
  });

  it("canonicalizes caller algorithm order without adding defaults", () => {
    expect(
      signatureAlgorithmIds(
        resolveSignatureAlgorithms([KeyId.ML_DSA_87, KeyId.ED25519]),
      ),
    ).toEqual([KeyId.ED25519, KeyId.ML_DSA_87]);
    expect(
      signatureAlgorithmIds(resolveSignatureAlgorithms([KeyId.ML_DSA_87])),
    ).toEqual([KeyId.ML_DSA_87]);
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
    expect(() => resolveSignatureAlgorithms(["pq:future-signature"])).toThrow(
      /unknown/i,
    );
  });

  it("resolves registered handlers by KeyId through an immutable registry", () => {
    expect(SIGNATURE_HANDLER_REGISTRY.require(KeyId.ED25519)).toBe(
      getSignatureAlgorithm(KeyId.ED25519),
    );
    expect(SIGNATURE_HANDLER_REGISTRY.get("pq:future")).toBeUndefined();
    expect(
      () =>
        new SignatureHandlerRegistry([
          getSignatureAlgorithm(KeyId.ED25519)!,
          getSignatureAlgorithm(KeyId.ED25519)!,
        ]),
    ).toThrow(/duplicate/i);
  });

  it("provides known algorithm sizes through uniform handlers", () => {
    const ed = getSignatureAlgorithm(KeyId.ED25519)!;
    const ml = getSignatureAlgorithm(KeyId.ML_DSA_87)!;
    const slh = getSignatureAlgorithm(KeyId.SLH_DSA_SHA2_128S)!;

    expect(ed).toBeInstanceOf(MajikSignatureHandler);
    expect([
      ed.sizes.publicKey,
      ed.sizes.privateKey,
      ed.sizes.signature,
    ]).toEqual([32, 64, 64]);
    expect([
      ml.sizes.publicKey,
      ml.sizes.privateKey,
      ml.sizes.signature,
    ]).toEqual([2592, 4896, 4627]);
    expect([
      slh.sizes.publicKey,
      slh.sizes.privateKey,
      slh.sizes.signature,
    ]).toEqual([32, 64, 7856]);
  });

  it("enforces a uniform contract and rejects malformed key/signature lengths", async () => {
    const handler = getSignatureAlgorithm(KeyId.ED25519)!;
    const keySeed = new Uint8Array(32);
    const { publicKey, secretKey } = await import("@stablelib/ed25519").then(
      (ed) => ed.generateKeyPairFromSeed(keySeed),
    );
    const message = new TextEncoder().encode("handler contract test");
    const signature = await handler.sign({ message, privateKey: secretKey });

    expect(await handler.verify({ message, signature, publicKey })).toBe(true);
    expect(
      await handler.verify({
        message: new TextEncoder().encode("tampered"),
        signature,
        publicKey,
      }),
    ).toBe(false);
    await expect(
      handler.sign({ message, privateKey: new Uint8Array(3) }),
    ).rejects.toThrow(/privateKey must be 64 bytes/i);
    await expect(
      handler.verify({ message, signature: new Uint8Array(2), publicKey }),
    ).rejects.toThrow(/signature must be 64 bytes/i);
  });
});

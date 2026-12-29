import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { MajikKey, KeyId } from "@majikah/majik-key";
import {
  MajikSignature,
  getSignatureAlgorithm,
  encodeEcdsaDerSignature,
  decodeEcdsaDerSignature,
  SignatureValidator,
} from "../src/index.js";

describe("Majik Key 1.6.0 classical signature integration", () => {
  let key: MajikKey | undefined;
  const algorithmIds = [
    KeyId.ED448,
    KeyId.ECDSA_P256,
    KeyId.ECDSA_P384,
    KeyId.ECDSA_P521,
    KeyId.ECDSA_SECP256K1,
    KeyId.ECDSA_BRAINPOOL_P256R1,
    KeyId.ECDSA_BRAINPOOL_P384R1,
    KeyId.ECDSA_BRAINPOOL_P512R1,
    KeyId.RSA_2048,
    KeyId.RSA_3072,
    KeyId.RSA_4096,
  ] as const;

  function getKey(): MajikKey {
    if (!key) throw new Error("Test Majik Key has not been initialized");
    return key;
  }

  beforeAll(async () => {
    const mnemonic = await MajikKey.generateMnemonic();
    key = await MajikKey.create(
      mnemonic,
      "classical-signature-test",
      "Classical Signature Test",
      { keys: [...algorithmIds] },
    );
  });

  afterAll(() => {
    key?.lock();
  });

  it("registers every new signature-purpose KeyId", () => {
    const account = getKey();
    for (const keyId of algorithmIds) {
      expect(getSignatureAlgorithm(keyId)).toBeDefined();
      expect(account.hasKey(keyId)).toBe(true);
    }
  });

  it("signs and verifies Ed448 and every new ECDSA curve", async () => {
    const account = getKey();
    const message = new TextEncoder().encode("Majik Signature raw primitive test");
    const ecdsaAndEd448 = algorithmIds.filter((id) => !id.startsWith("classic:rsa-"));
    for (const keyId of ecdsaAndEd448) {
      const signature = await MajikSignature.signBytes(message, account, { keyId });
      const publicKey = MajikSignature.publicKeyFromMajikKey(account, keyId);
      await expect(
        MajikSignature.verifyBytes(message, signature, publicKey, { keyId }),
      ).resolves.toBe(true);

      const tampered = Uint8Array.from(message);
      tampered[0] ^= 0x01;
      await expect(
        MajikSignature.verifyBytes(tampered, signature, publicKey, { keyId }),
      ).resolves.toBe(false);
    }
  });

  it("round-trips all ECDSA signatures through strict DER encoding", async () => {
    const account = getKey();
    const message = new TextEncoder().encode("ECDSA DER interoperability");
    const ecdsaIds = algorithmIds.filter((id) => id.startsWith("classic:ecdsa-"));
    for (const keyId of ecdsaIds) {
      const compact = await MajikSignature.signBytes(message, account, { keyId });
      const der = encodeEcdsaDerSignature(keyId, compact);
      const decoded = decodeEcdsaDerSignature(keyId, der);
      expect(decoded).toEqual(compact);
      await expect(
        MajikSignature.verifyBytes(message, decoded, account.getPublicKey(keyId), { keyId }),
      ).resolves.toBe(true);
    }
  });

  it("supports explicit RSA-PSS and PKCS#1 v1.5 schemes for RSA-2048, RSA-3072, and RSA-4096", async () => {
    const account = getKey();
    const message = new TextEncoder().encode("RSA format adapter integration");
    const rsaKeyIds = [KeyId.RSA_2048, KeyId.RSA_3072, KeyId.RSA_4096] as const;
    const rsaOptions = [
      { padding: "pss" as const, hashAlgorithm: "SHA-256" as const },
      { padding: "pkcs1-v1_5" as const, hashAlgorithm: "SHA-384" as const },
    ] as const;

    for (const keyId of rsaKeyIds) {
      const publicKey = MajikSignature.publicKeyFromMajikKey(account, keyId);
      for (const rsa of rsaOptions) {
        const signature = await MajikSignature.signBytes(message, account, { keyId, rsa });
        await expect(
          MajikSignature.verifyBytes(message, signature, publicKey, { keyId, rsa }),
        ).resolves.toBe(true);
      }
    }
  });

  it("keeps X448 outside the signature registry", () => {
    expect(getSignatureAlgorithm(KeyId.X448)).toBeUndefined();
    expect(() => SignatureValidator.getHandler(KeyId.X448)).toThrow(/Unsupported signature algorithm/);
  });

  it("rejects malformed and non-canonical ECDSA DER signatures", () => {
    expect(() => decodeEcdsaDerSignature(KeyId.ECDSA_P256, new Uint8Array([0x30, 0x00]))).toThrow();
    expect(() => encodeEcdsaDerSignature(KeyId.ECDSA_P256, new Uint8Array(63))).toThrow();
  });
});

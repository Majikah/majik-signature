import { describe, expect, it, vi } from "vitest";
import { KeyId, type MajikKey } from "@majikah/majik-key";
import { ml_dsa65 } from "@noble/post-quantum/ml-dsa.js";
import { p256 } from "@noble/curves/nist.js";
import { getSignatureAlgorithm } from "../src/core/signature/index.js";
import { MajikKeySignatureAdapter } from "../src/adapters/majik-key/index.js";

describe("MajikKeySignatureAdapter", () => {
  it("provides account-scoped references and wipes temporary private-key copies", async () => {
    const accountSecret = new Uint8Array(64).fill(0x42);
    const publicKey = new Uint8Array(2017).fill(0x24);
    let callbackSecret: Uint8Array | undefined;
    const account = {
      fingerprint: "test-account-fingerprint",
      isLocked: false,
      hasKey: vi.fn((keyId: string) => keyId === KeyId.COMPOSITE_ML_DSA_65_ECDSA_P256),
      getPublicKey: vi.fn(() => publicKey),
      getPrivateKey: vi.fn(() => accountSecret),
    } as unknown as MajikKey;
    const adapter = new MajikKeySignatureAdapter(account);
    const reference = adapter.reference(KeyId.COMPOSITE_ML_DSA_65_ECDSA_P256);

    expect(Object.isFrozen(reference)).toBe(true);
    expect(reference).toEqual({
      id: "test-account-fingerprint",
      keyId: KeyId.COMPOSITE_ML_DSA_65_ECDSA_P256,
    });
    const copiedPublicKey = await adapter.getPublicKey(reference);
    expect(copiedPublicKey).toEqual(publicKey);
    expect(copiedPublicKey).not.toBe(publicKey);

    await expect(adapter.withPrivateKey(reference, async (privateKey) => {
      callbackSecret = privateKey;
      expect(privateKey).toEqual(accountSecret);
      expect(privateKey).not.toBe(accountSecret);
      return "completed";
    })).resolves.toBe("completed");

    expect(callbackSecret?.every((byte) => byte === 0)).toBe(true);
    expect(accountSecret.every((byte) => byte === 0x42)).toBe(true);
    expect(account.getPrivateKey).toHaveBeenCalledOnce();
  });

  it("signs through the PAdES-ready adapter without exposing account-owned private bytes", async () => {
    const mlSeed = new Uint8Array(32).fill(0x35);
    const scalar = new Uint8Array(32);
    scalar[31] = 1;
    const accountSecret = new Uint8Array(64);
    accountSecret.set(mlSeed, 0);
    accountSecret.set(scalar, 32);
    const originalAccountSecret = Uint8Array.from(accountSecret);
    const mlPublic = ml_dsa65.keygen(mlSeed).publicKey;
    const classicalPublic = p256.getPublicKey(scalar, false);
    const publicKey = new Uint8Array(2017);
    publicKey.set(mlPublic, 0);
    publicKey.set(classicalPublic, 1952);
    const account = {
      fingerprint: "pades-test-account",
      isLocked: false,
      hasKey: (keyId: string) => keyId === KeyId.COMPOSITE_ML_DSA_65_ECDSA_P256,
      getPublicKey: () => publicKey,
      getPrivateKey: () => accountSecret,
    } as unknown as MajikKey;
    const adapter = new MajikKeySignatureAdapter(account);
    const message = new TextEncoder().encode("DER CMS signed attributes");
    const signature = await adapter.sign(
      KeyId.COMPOSITE_ML_DSA_65_ECDSA_P256,
      message,
    );
    const handler = getSignatureAlgorithm(KeyId.COMPOSITE_ML_DSA_65_ECDSA_P256)!;
    expect(await handler.verify({ message, signature, publicKey })).toBe(true);
    expect(accountSecret).toEqual(originalAccountSecret);
    mlSeed.fill(0);
    scalar.fill(0);
  });

  it("rejects foreign references, absent keys, and locked accounts", async () => {
    const account = {
      fingerprint: "account-a",
      isLocked: false,
      hasKey: (keyId: string) => keyId === KeyId.COMPOSITE_ML_DSA_65_ED25519,
      getPublicKey: () => new Uint8Array(1984),
      getPrivateKey: () => new Uint8Array(64),
    } as unknown as MajikKey;
    const adapter = new MajikKeySignatureAdapter(account);
    await expect(adapter.getPublicKey({
      id: "account-b",
      keyId: KeyId.COMPOSITE_ML_DSA_65_ED25519,
    })).rejects.toThrow(/different/i);
    expect(() => adapter.reference(KeyId.ED25519)).toThrow(/does not contain/i);

    const reference = adapter.reference(KeyId.COMPOSITE_ML_DSA_65_ED25519);
    Object.defineProperty(account, "isLocked", { value: true, configurable: true });
    await expect(adapter.withPrivateKey(reference, async () => undefined)).rejects.toThrow(/locked/i);
  });
});

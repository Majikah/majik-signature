import { describe, expect, it } from "vitest";
import { KeyId } from "@majikah/majik-key";
import { getTestKey } from "./helpers/crypto.js";
import {
  getSignatureAlgorithm,
  SignatureValidator,
} from "../src/core/signature/index.js";
import { bytesToBase64 } from "../src/core/hash/index.js";

describe("SignatureValidator", () => {
  it("accepts only registered signature-purpose KeyIds", () => {
    expect(SignatureValidator.getHandler(KeyId.ED25519).keyId).toBe(KeyId.ED25519);
    expect(() => SignatureValidator.getHandler("hash:sha-256")).toThrow(/unsupported signature algorithm/i);
    expect(() => SignatureValidator.getHandler("unknown:signature")).toThrow(/unsupported signature algorithm/i);
  });

  it("checks public, private, and signature payload sizes from the selected handler", async () => {
    const key = await getTestKey();
    const pair = key.getKeypair(KeyId.ED25519);
    try {
      expect(SignatureValidator.validatePublicKey(KeyId.ED25519, pair.public)).toHaveLength(32);
      expect(SignatureValidator.validatePrivateKey(KeyId.ED25519, pair.private)).toHaveLength(64);
      expect(() => SignatureValidator.validatePublicKey(KeyId.ED25519, new Uint8Array(31))).toThrow(/32 bytes/i);
      expect(() => SignatureValidator.validatePrivateKey(KeyId.ED25519, new Uint8Array(63))).toThrow(/64 bytes/i);
      expect(() => SignatureValidator.validateSignature(KeyId.ED25519, new Uint8Array(63))).toThrow(/64 bytes/i);
      expect(() => SignatureValidator.validateSignature(KeyId.ML_DSA_87, new Uint8Array(64))).toThrow(/4627 bytes/i);
    } finally {
      pair.private.fill(0);
    }
  });

  it("accepts canonical Base64 entries and rejects malformed encodings", async () => {
    const key = await getTestKey();
    const pair = key.getKeypair(KeyId.ED25519);
    try {
      expect(SignatureValidator.validatePublicKey(
        KeyId.ED25519,
        bytesToBase64(pair.public),
      )).toEqual(pair.public);
      expect(() => SignatureValidator.validatePublicKey(
        KeyId.ED25519,
        "not-base64!",
      )).toThrow(/canonical Base64/i);
    } finally {
      pair.private.fill(0);
    }
  });

  it("uses the registered cryptographic verifier rather than size alone", async () => {
    const key = await getTestKey();
    const pair = key.getKeypair(KeyId.ED25519);
    const message = new TextEncoder().encode("validator-backed Ed25519 verification");
    try {
      const handler = getSignatureAlgorithm(KeyId.ED25519);
      expect(handler).toBeDefined();
      const signature = await handler!.sign({
        message,
        privateKey: pair.private,
      });

      expect(await SignatureValidator.verify({
        keyId: KeyId.ED25519,
        message,
        signature,
        publicKey: pair.public,
      })).toBe(true);

      expect(await SignatureValidator.verify({
        keyId: KeyId.ED25519,
        message: new TextEncoder().encode("tampered message"),
        signature,
        publicKey: pair.public,
      })).toBe(false);

      expect(await SignatureValidator.verify({
        keyId: KeyId.ED25519,
        message,
        signature: new Uint8Array(64),
        publicKey: pair.public,
      })).toBe(false);
    } finally {
      pair.private.fill(0);
    }
  });
});

import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { KeyId } from "@majikah/majik-key";
import { ml_dsa44, ml_dsa65 } from "@noble/post-quantum/ml-dsa.js";
import * as ed25519 from "@stablelib/ed25519";
import { p256 } from "@noble/curves/nist.js";
import {
  buildRFC10073MessageRepresentative,
  getSignatureAlgorithm,
} from "../src/core/signature/index.js";

interface RFC10073Vector {
  readonly tcId: string;
  readonly pk: string;
  readonly s: string;
  readonly sWithContext: string;
}
interface RFC10073Fixture {
  readonly source: string;
  readonly m: string;
  readonly ctx: string;
  readonly tests: readonly RFC10073Vector[];
}

const fixture = JSON.parse(
  readFileSync(new URL("./fixtures/rfc10073-appendix-e.json", import.meta.url), "utf8"),
) as RFC10073Fixture;

const fromBase64 = (value: string): Uint8Array => {
  const binary = atob(value);
  const bytes = new Uint8Array(binary.length);
  for (let index = 0; index < binary.length; index += 1) bytes[index] = binary.charCodeAt(index);
  return bytes;
};
const fromHex = (value: string): Uint8Array => {
  if (value.length % 2 !== 0 || !/^[0-9a-f]*$/i.test(value)) {
    throw new TypeError("Expected an even-length hexadecimal string");
  }
  const bytes = new Uint8Array(value.length / 2);
  for (let index = 0; index < bytes.length; index += 1) {
    bytes[index] = Number.parseInt(value.slice(index * 2, index * 2 + 2), 16);
  }
  return bytes;
};
const toHex = (value: Uint8Array): string =>
  Array.from(value, (byte) => byte.toString(16).padStart(2, "0")).join("");
const encodeAscii = (value: string): Uint8Array => new TextEncoder().encode(value);

const APPENDIX_E_MESSAGE = fromBase64(fixture.m);
const APPENDIX_E_CONTEXT = fromBase64(fixture.ctx);
const VECTORS = [
  {
    tcId: "id-MLDSA44-Ed25519-SHA512",
    keyId: KeyId.COMPOSITE_ML_DSA_44_ED25519,
    label: "COMPSIG-MLDSA44-Ed25519-SHA512",
  },
  {
    tcId: "id-MLDSA65-Ed25519-SHA512",
    keyId: KeyId.COMPOSITE_ML_DSA_65_ED25519,
    label: "COMPSIG-MLDSA65-Ed25519-SHA512",
  },
  {
    tcId: "id-MLDSA65-ECDSA-P256-SHA512",
    keyId: KeyId.COMPOSITE_ML_DSA_65_ECDSA_P256,
    label: "COMPSIG-MLDSA65-ECDSA-P256-SHA512",
  },
] as const;

function vectorFor(tcId: string): RFC10073Vector {
  const result = fixture.tests.find((item) => item.tcId === tcId);
  if (!result) throw new Error("Missing RFC 10073 Appendix E vector: " + tcId);
  return result;
}

function verifyComponents(
  tcId: string,
  label: string,
  publicKey: Uint8Array,
  signature: Uint8Array,
  message: Uint8Array,
  context: Uint8Array,
): void {
  const keyId = VECTORS.find((item) => item.tcId === tcId)!.keyId;
  const representative = buildRFC10073MessageRepresentative(message, keyId, context);
  const mldsaContext = encodeAscii(label);
  try {
    if (keyId === KeyId.COMPOSITE_ML_DSA_44_ED25519) {
      expect(ml_dsa44.verify(
        signature.subarray(0, 2420), representative, publicKey.subarray(0, 1312),
        { context: mldsaContext },
      )).toBe(true);
      expect(ed25519.verify(
        publicKey.subarray(1312, 1344), representative, signature.subarray(2420, 2484),
      )).toBe(true);
    } else if (keyId === KeyId.COMPOSITE_ML_DSA_65_ED25519) {
      expect(ml_dsa65.verify(
        signature.subarray(0, 3309), representative, publicKey.subarray(0, 1952),
        { context: mldsaContext },
      )).toBe(true);
      expect(ed25519.verify(
        publicKey.subarray(1952, 1984), representative, signature.subarray(3309, 3373),
      )).toBe(true);
    } else {
      expect(ml_dsa65.verify(
        signature.subarray(0, 3309), representative, publicKey.subarray(0, 1952),
        { context: mldsaContext },
      )).toBe(true);
      expect(p256.verify(
        signature.subarray(3309), representative, publicKey.subarray(1952, 2017),
        { format: "der", lowS: false },
      )).toBe(true);
    }
  } finally {
    representative.fill(0);
  }
}

describe("RFC 10073 Appendix D message-representative golden values", () => {
  it("matches the published ML-DSA-65 + ECDSA P-256 empty-context representative", () => {
    const message = fromHex("00010203040506070809");
    const expected =
      "436f6d706f73697465416c676f726974686d5369676e61747572657332303235" +
      "434f4d505349472d4d4c44534136352d45434453412d503235362d534841353132" +
      "00" +
      "0f89ee1fcb7b0a4f7809d1267a029719004c5a5e5ec323a7c3523a20974f9a3f202f56fadba4cd9e8d654ab9f2e96dc5c795ea176fa20ede8d854c342f903533";
    expect(toHex(buildRFC10073MessageRepresentative(
      message, KeyId.COMPOSITE_ML_DSA_65_ECDSA_P256,
    ))).toBe(expected);
  });

  it("matches the published ML-DSA-65 + ECDSA P-256 non-empty-context representative", () => {
    const message = fromHex("00010203040506070809");
    const expected =
      "436f6d706f73697465416c676f726974686d5369676e61747572657332303235" +
      "434f4d505349472d4d4c44534136352d45434453412d503235362d534841353132" +
      "08" + "0813061205162623" +
      "0f89ee1fcb7b0a4f7809d1267a029719004c5a5e5ec323a7c3523a20974f9a3f202f56fadba4cd9e8d654ab9f2e96dc5c795ea176fa20ede8d854c342f903533";
    expect(toHex(buildRFC10073MessageRepresentative(
      message, KeyId.COMPOSITE_ML_DSA_65_ECDSA_P256, fromHex("0813061205162623"),
    ))).toBe(expected);
  });
});

describe("RFC 10073 Appendix E independent Python reference vectors", () => {
  it.each(VECTORS)("$tcId verifies empty and non-empty application contexts", async (item) => {
    const vector = vectorFor(item.tcId);
    const handler = getSignatureAlgorithm(item.keyId);
    expect(handler).toBeDefined();
    expect(handler!.applicationContext).toEqual({ maxLength: 255 });

    const publicKey = fromBase64(vector.pk);
    const emptyContextSignature = fromBase64(vector.s);
    const contextSignature = fromBase64(vector.sWithContext);

    expect(await handler!.verify({
      message: APPENDIX_E_MESSAGE, signature: emptyContextSignature, publicKey,
    })).toBe(true);
    expect(await handler!.verify({
      message: APPENDIX_E_MESSAGE, signature: emptyContextSignature, publicKey,
      context: new Uint8Array(),
    })).toBe(true);
    expect(await handler!.verify({
      message: APPENDIX_E_MESSAGE, signature: contextSignature, publicKey,
      context: APPENDIX_E_CONTEXT,
    })).toBe(true);
    expect(await handler!.verify({
      message: APPENDIX_E_MESSAGE, signature: contextSignature, publicKey,
    })).toBe(false);

    verifyComponents(item.tcId, item.label, publicKey, emptyContextSignature,
      APPENDIX_E_MESSAGE, new Uint8Array());
    verifyComponents(item.tcId, item.label, publicKey, contextSignature,
      APPENDIX_E_MESSAGE, APPENDIX_E_CONTEXT);
  });

  it.each(VECTORS)("$tcId signs and verifies using an explicit application context", async (item) => {
    const index = VECTORS.findIndex((vector) => vector.tcId === item.tcId);
    const mlSeed = new Uint8Array(32).fill(0x31 + index);
    const classicalSeed = new Uint8Array(32).fill(0x61 + index);
    const privateKey = new Uint8Array(64);
    privateKey.set(mlSeed, 0);
    let publicKey: Uint8Array;

    if (item.keyId === KeyId.COMPOSITE_ML_DSA_44_ED25519) {
      const ml = ml_dsa44.keygen(mlSeed);
      const classical = ed25519.generateKeyPairFromSeed(classicalSeed);
      publicKey = new Uint8Array(1344);
      publicKey.set(ml.publicKey, 0);
      publicKey.set(classical.publicKey, 1312);
      privateKey.set(classicalSeed, 32);
    } else if (item.keyId === KeyId.COMPOSITE_ML_DSA_65_ED25519) {
      const ml = ml_dsa65.keygen(mlSeed);
      const classical = ed25519.generateKeyPairFromSeed(classicalSeed);
      publicKey = new Uint8Array(1984);
      publicKey.set(ml.publicKey, 0);
      publicKey.set(classical.publicKey, 1952);
      privateKey.set(classicalSeed, 32);
    } else {
      const ml = ml_dsa65.keygen(mlSeed);
      const scalar = new Uint8Array(32);
      scalar[31] = 1;
      const classicalPublic = p256.getPublicKey(scalar, false);
      publicKey = new Uint8Array(2017);
      publicKey.set(ml.publicKey, 0);
      publicKey.set(classicalPublic, 1952);
      privateKey.set(scalar, 32);
      scalar.fill(0);
    }

    const handler = getSignatureAlgorithm(item.keyId)!;
    const signature = await handler.sign({
      message: APPENDIX_E_MESSAGE,
      privateKey,
      context: APPENDIX_E_CONTEXT,
    });
    expect(await handler.verify({
      message: APPENDIX_E_MESSAGE,
      signature,
      publicKey,
      context: APPENDIX_E_CONTEXT,
    })).toBe(true);
    expect(await handler.verify({
      message: APPENDIX_E_MESSAGE, signature, publicKey,
    })).toBe(false);
    privateKey.fill(0);
    mlSeed.fill(0);
    classicalSeed.fill(0);
  });

  it("cryptographically binds the ML-DSA component to the selected composite label", () => {
    const item = VECTORS[1];
    const vector = vectorFor(item.tcId);
    const publicKey = fromBase64(vector.pk);
    const signature = fromBase64(vector.s);
    const wrongRepresentative = buildRFC10073MessageRepresentative(
      APPENDIX_E_MESSAGE, KeyId.COMPOSITE_ML_DSA_65_ECDSA_P256,
    );
    expect(ml_dsa65.verify(
      signature.subarray(0, 3309), wrongRepresentative, publicKey.subarray(0, 1952),
      { context: encodeAscii(item.label) },
    )).toBe(false);
    expect(buildRFC10073MessageRepresentative(
      APPENDIX_E_MESSAGE, KeyId.COMPOSITE_ML_DSA_65_ED25519,
    )).not.toEqual(wrongRepresentative);
  });

  it.each(VECTORS)("$tcId rejects component reordering and tampering", async (item) => {
    const vector = vectorFor(item.tcId);
    const handler = getSignatureAlgorithm(item.keyId)!;
    const publicKey = fromBase64(vector.pk);
    const signature = fromBase64(vector.s);
    const firstLength = item.keyId === KeyId.COMPOSITE_ML_DSA_44_ED25519 ? 2420 : 3309;
    const first = signature.subarray(0, firstLength);
    const second = signature.subarray(firstLength);
    const reordered = new Uint8Array(signature.length);
    reordered.set(second, 0);
    reordered.set(first, second.length);
    expect(await handler.verify({
      message: APPENDIX_E_MESSAGE, signature: reordered, publicKey,
    })).toBe(false);

    const firstPublicLength = item.keyId === KeyId.COMPOSITE_ML_DSA_44_ED25519 ? 1312 : 1952;
    const publicKeyPart = publicKey.subarray(0, firstPublicLength);
    const classicalPublicPart = publicKey.subarray(firstPublicLength);
    const reorderedPublicKey = new Uint8Array(publicKey.length);
    reorderedPublicKey.set(classicalPublicPart, 0);
    reorderedPublicKey.set(publicKeyPart, classicalPublicPart.length);
    expect(await handler.verify({
      message: APPENDIX_E_MESSAGE, signature, publicKey: reorderedPublicKey,
    })).toBe(false);

    for (const index of [0, signature.length - 1]) {
      const tampered = Uint8Array.from(signature);
      tampered[index] ^= 0x01;
      expect(await handler.verify({
        message: APPENDIX_E_MESSAGE, signature: tampered, publicKey,
      })).toBe(false);
    }
  });

  it.each(VECTORS)("$tcId rejects truncated, oversized, and malformed signature values", async (item) => {
    const vector = vectorFor(item.tcId);
    const handler = getSignatureAlgorithm(item.keyId)!;
    const publicKey = fromBase64(vector.pk);
    const signature = fromBase64(vector.s);
    const minimumInvalidLength = item.keyId === KeyId.COMPOSITE_ML_DSA_65_ECDSA_P256
      ? 3316
      : signature.length - 1;
    await expect(handler.verify({
      message: APPENDIX_E_MESSAGE,
      signature: signature.subarray(0, minimumInvalidLength),
      publicKey,
    })).rejects.toThrow(/signature/i);

    const oversized = new Uint8Array(
      item.keyId === KeyId.COMPOSITE_ML_DSA_65_ECDSA_P256 ? 3382 : signature.length + 1,
    );
    oversized.set(signature.subarray(0, Math.min(signature.length, oversized.length)));
    await expect(handler.verify({
      message: APPENDIX_E_MESSAGE, signature: oversized, publicKey,
    })).rejects.toThrow(/signature/i);

    if (item.keyId === KeyId.COMPOSITE_ML_DSA_65_ECDSA_P256) {
      const malformedDer = new Uint8Array(3317);
      malformedDer.set(signature.subarray(0, 3309), 0);
      malformedDer.set([0x30, 0x06, 0x02, 0x01, 0x00, 0x02, 0x01, 0x01], 3309);
      expect(await handler.verify({
        message: APPENDIX_E_MESSAGE, signature: malformedDer, publicKey,
      })).toBe(false);
    } else {
      expect(await handler.verify({
        message: APPENDIX_E_MESSAGE,
        signature: new Uint8Array(signature.length),
        publicKey,
      })).toBe(false);
    }
  });

  it("rejects application contexts on handlers that do not advertise RFC 10073 support", async () => {
    const handler = getSignatureAlgorithm(KeyId.ED25519)!;
    expect(handler.applicationContext).toBeUndefined();
    await expect(handler.verify({
      message: new Uint8Array(),
      signature: new Uint8Array(64),
      publicKey: new Uint8Array(32),
      context: new Uint8Array(),
    })).rejects.toThrow(/does not support an application context/i);
  });

  it("rejects application contexts longer than RFC 10073 permits", async () => {
    const item = VECTORS[1];
    const handler = getSignatureAlgorithm(item.keyId)!;
    const vector = vectorFor(item.tcId);
    await expect(handler.verify({
      message: APPENDIX_E_MESSAGE,
      signature: fromBase64(vector.s),
      publicKey: fromBase64(vector.pk),
      context: new Uint8Array(256),
    })).rejects.toThrow(/255 bytes/i);
    expect(() => buildRFC10073MessageRepresentative(
      APPENDIX_E_MESSAGE, item.keyId, new Uint8Array(256),
    )).toThrow(/255 bytes/i);
  });
});

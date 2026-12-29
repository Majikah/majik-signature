import { ed448 } from "@noble/curves/ed448.js";
import { p256, p384, p521 } from "@noble/curves/nist.js";
import { secp256k1 } from "@noble/curves/secp256k1.js";
import {
  brainpoolP256r1,
  brainpoolP384r1,
  brainpoolP512r1,
} from "@noble/curves/misc.js";
import { KeyId, type KeyId as MajikKeyId } from "@majikah/majik-key";
import {
  MajikSignatureHandler,
  type SignatureHandler,
  type SignatureHandlerSizes,
  type RsaSignatureOptions,
} from "./handler.js";

interface NobleSignaturePrimitive {
  sign(message: Uint8Array, secretKey: Uint8Array): Uint8Array;
  verify(
    signature: Uint8Array,
    message: Uint8Array,
    publicKey: Uint8Array,
    options?: { readonly lowS?: boolean },
  ): boolean;
}

function nobleHandler(
  keyId: MajikKeyId,
  name: string,
  primitive: NobleSignaturePrimitive,
  sizes: SignatureHandlerSizes,
  allowHighS = false,
): SignatureHandler {
  return new MajikSignatureHandler({
    keyId,
    name,
    sizes,
    sign: ({ message, privateKey }) => primitive.sign(message, privateKey),
    verify: ({ message, signature, publicKey }) => {
      try {
        return allowHighS
          ? primitive.verify(signature, message, publicKey, { lowS: false })
          : primitive.verify(signature, message, publicKey);
      } catch {
        return false;
      }
    },
  });
}

function rsaAlgorithmIdentifier(options: RsaSignatureOptions | undefined): {
  readonly importAlgorithm: RsaHashedImportParams;
  readonly operation: AlgorithmIdentifier | RsaPssParams;
} {
  const padding = options?.padding ?? "pss";
  const hashAlgorithm = options?.hashAlgorithm ?? "SHA-256";
  const digestLength = hashAlgorithm === "SHA-256" ? 32 :
    hashAlgorithm === "SHA-384" ? 48 : 64;
  const importAlgorithm: RsaHashedImportParams = {
    name: padding === "pss" ? "RSA-PSS" : "RSASSA-PKCS1-v1_5",
    hash: hashAlgorithm,
  };
  const operation: AlgorithmIdentifier | RsaPssParams = padding === "pss"
    ? { name: "RSA-PSS", saltLength: options?.saltLength ?? digestLength }
    : { name: "RSASSA-PKCS1-v1_5" };
  return { importAlgorithm, operation };
}

function concat(...parts: readonly Uint8Array[]): Uint8Array {
  const length = parts.reduce((total, part) => total + part.length, 0);
  const output = new Uint8Array(length);
  let offset = 0;
  for (const part of parts) {
    output.set(part, offset);
    offset += part.length;
  }
  return output;
}

function derLength(length: number): Uint8Array {
  if (!Number.isSafeInteger(length) || length < 0) throw new RangeError("Invalid DER length");
  if (length < 0x80) return new Uint8Array([length]);
  const bytes: number[] = [];
  let remaining = length;
  while (remaining > 0) {
    bytes.unshift(remaining & 0xff);
    remaining = Math.floor(remaining / 256);
  }
  if (bytes.length > 4) throw new RangeError("RSA DER key exceeds the supported size");
  return new Uint8Array([0x80 | bytes.length, ...bytes]);
}

function derTlv(tag: number, value: Uint8Array): Uint8Array {
  return concat(new Uint8Array([tag]), derLength(value.length), value);
}

function derSequence(...values: Uint8Array[]): Uint8Array {
  const body = concat(...values);
  try {
    return derTlv(0x30, body);
  } finally {
    body.fill(0);
  }
}

const RSA_ALGORITHM_IDENTIFIER = new Uint8Array([
  0x30, 0x0d,
  0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01,
  0x05, 0x00,
]);

/** Wrap a PKCS#1 RSAPrivateKey in PKCS#8 PrivateKeyInfo for Web Crypto. */
function wrapRsaPrivateKey(pkcs1: Uint8Array): Uint8Array {
  const version = derTlv(0x02, new Uint8Array([0]));
  const privateOctets = derTlv(0x04, pkcs1);
  try {
    return derSequence(version, RSA_ALGORITHM_IDENTIFIER, privateOctets);
  } finally {
    version.fill(0);
    privateOctets.fill(0);
  }
}

/** Wrap a PKCS#1 RSAPublicKey in SubjectPublicKeyInfo for Web Crypto. */
function wrapRsaPublicKey(pkcs1: Uint8Array): Uint8Array {
  const bitValue = concat(new Uint8Array([0]), pkcs1);
  const bitString = derTlv(0x03, bitValue);
  bitValue.fill(0);
  try {
    return derSequence(RSA_ALGORITHM_IDENTIFIER, bitString);
  } finally {
    bitString.fill(0);
  }
}

function toArrayBuffer(bytes: Uint8Array): ArrayBuffer {
  const copy = Uint8Array.from(bytes);
  return copy.buffer as ArrayBuffer;
}

function subtleCrypto(): SubtleCrypto {
  const subtle = globalThis.crypto?.subtle;
  if (!subtle) throw new Error("Web Crypto SubtleCrypto is required for RSA signatures");
  return subtle;
}

async function rsaSign(
  message: Uint8Array,
  privateKey: Uint8Array,
  options: RsaSignatureOptions | undefined,
): Promise<Uint8Array> {
  const subtle = subtleCrypto();
  const parameters = rsaAlgorithmIdentifier(options);
  const pkcs8 = wrapRsaPrivateKey(privateKey);
  let key: CryptoKey;
  const keyData = toArrayBuffer(pkcs8);
  try {
    key = await subtle.importKey(
      "pkcs8",
      keyData,
      parameters.importAlgorithm,
      false,
      ["sign"],
    );
  } finally {
    new Uint8Array(keyData).fill(0);
    pkcs8.fill(0);
  }
  const signature = await subtle.sign(
    parameters.operation,
    key,
    toArrayBuffer(message),
  );
  return new Uint8Array(signature);
}

async function rsaVerify(
  message: Uint8Array,
  signature: Uint8Array,
  publicKey: Uint8Array,
  options: RsaSignatureOptions | undefined,
): Promise<boolean> {
  let spki: Uint8Array | undefined;
  try {
    const subtle = subtleCrypto();
    const parameters = rsaAlgorithmIdentifier(options);
    spki = wrapRsaPublicKey(publicKey);
    const key = await subtle.importKey(
      "spki",
      toArrayBuffer(spki),
      parameters.importAlgorithm,
      false,
      ["verify"],
    );
    return await subtle.verify(
      parameters.operation,
      key,
      toArrayBuffer(signature),
      toArrayBuffer(message),
    );
  } catch {
    return false;
  } finally {
    spki?.fill(0);
  }
}

function rsaHandler(keyId: MajikKeyId, bits: 2048 | 3072 | 4096): SignatureHandler {
  return new MajikSignatureHandler({
    keyId,
    name: "RSA-" + bits,
    sizes: {
      publicKey: { min: 128, max: 1024 },
      privateKey: { min: 512, max: 4096 },
      signature: bits / 8,
    },
    sign: ({ message, privateKey, rsa }) => rsaSign(message, privateKey, rsa),
    verify: ({ message, signature, publicKey, rsa }) =>
      rsaVerify(message, signature, publicKey, rsa),
  });
}

const ECDSA_HANDLERS: readonly SignatureHandler[] = Object.freeze([
  nobleHandler(KeyId.ECDSA_P256, "ECDSA P-256", p256, {
    publicKey: 65, privateKey: 32, signature: 64,
  }, true),
  nobleHandler(KeyId.ECDSA_P384, "ECDSA P-384", p384, {
    publicKey: 97, privateKey: 48, signature: 96,
  }, true),
  nobleHandler(KeyId.ECDSA_P521, "ECDSA P-521", p521, {
    publicKey: 133, privateKey: 66, signature: 132,
  }, true),
  nobleHandler(KeyId.ECDSA_SECP256K1, "ECDSA secp256k1", secp256k1, {
    publicKey: 65, privateKey: 32, signature: 64,
  }, true),
  nobleHandler(KeyId.ECDSA_BRAINPOOL_P256R1, "ECDSA brainpoolP256r1", brainpoolP256r1, {
    publicKey: 65, privateKey: 32, signature: 64,
  }, true),
  nobleHandler(KeyId.ECDSA_BRAINPOOL_P384R1, "ECDSA brainpoolP384r1", brainpoolP384r1, {
    publicKey: 97, privateKey: 48, signature: 96,
  }, true),
  nobleHandler(KeyId.ECDSA_BRAINPOOL_P512R1, "ECDSA brainpoolP512r1", brainpoolP512r1, {
    publicKey: 129, privateKey: 64, signature: 128,
  }, true),
]);

const ED448_PRIMITIVE: NobleSignaturePrimitive = {
  sign: (message, secretKey) => ed448.sign(message, secretKey),
  verify: (signature, message, publicKey) => ed448.verify(signature, message, publicKey),
};

const ED448_HANDLER = nobleHandler(KeyId.ED448, "Ed448", ED448_PRIMITIVE, {
  publicKey: 57, privateKey: 57, signature: 114,
});

/**
 * Classical handlers newly supplied by Majik Key 1.6.0. Maturity status is
 * inherited from KEY_ALGORITHMS; RSA, secp256k1, and Brainpool remain
 * explicitly experimental. X448 is key-agreement-only and is not registered.
 */
export const CLASSICAL_SIGNATURE_HANDLERS: readonly SignatureHandler[] = Object.freeze([
  ED448_HANDLER,
  ...ECDSA_HANDLERS,
  rsaHandler(KeyId.RSA_2048, 2048),
  rsaHandler(KeyId.RSA_3072, 3072),
  rsaHandler(KeyId.RSA_4096, 4096),
]);

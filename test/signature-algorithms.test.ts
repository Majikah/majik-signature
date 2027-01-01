import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { falcon512padded, falcon1024padded } from "@noble/post-quantum/falcon.js";
import { ml_dsa44, ml_dsa65 } from "@noble/post-quantum/ml-dsa.js";
import * as ed25519 from "@stablelib/ed25519";
import { sha512 } from "@noble/hashes/sha2.js";
import { p256 } from "@noble/curves/nist.js";
import { KEY_ALGORITHMS, KeyId } from "@majikah/majik-key";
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

const COMPOSITE_ML_DSA_44_ED25519_KEY_ID = KeyId.COMPOSITE_ML_DSA_44_ED25519;
const COMPOSITE_ML_DSA_65_ED25519_KEY_ID = KeyId.COMPOSITE_ML_DSA_65_ED25519;
const COMPOSITE_ML_DSA_65_ECDSA_P256_KEY_ID = KeyId.COMPOSITE_ML_DSA_65_ECDSA_P256;

const P256_ORDER =
  BigInt("0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551");

function readDerInteger(der: Uint8Array, offset: number): { value: bigint; next: number } {
  if (offset + 2 > der.length || der[offset] !== 0x02) {
    throw new TypeError("Expected DER INTEGER.");
  }
  const length = der[offset + 1]!;
  const end = offset + 2 + length;
  if (length < 1 || end > der.length) {
    throw new TypeError("Invalid DER INTEGER length.");
  }
  let value = 0n;
  for (const byte of der.subarray(offset + 2, end)) {
    value = (value << 8n) | BigInt(byte);
  }
  return { value, next: end };
}

function encodeDerInteger(value: bigint): Uint8Array {
  if (value <= 0n) throw new RangeError("ECDSA INTEGER must be positive.");
  let hex = value.toString(16);
  if (hex.length % 2 !== 0) hex = "0" + hex;
  const bytes = new Uint8Array(hex.length / 2);
  for (let i = 0; i < bytes.length; i += 1) {
    bytes[i] = Number.parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  const prefix = (bytes[0]! & 0x80) !== 0 ? 1 : 0;
  const output = new Uint8Array(2 + prefix + bytes.length);
  output[0] = 0x02;
  output[1] = prefix + bytes.length;
  if (prefix) output[2] = 0;
  output.set(bytes, 2 + prefix);
  return output;
}

function toHighSCompositeSignature(signature: Uint8Array): Uint8Array {
  if (signature.length <= 3309) throw new TypeError("Composite signature is incomplete.");
  const der = signature.subarray(3309);
  if (der.length < 8 || der[0] !== 0x30 || der[1] !== der.length - 2) {
    throw new TypeError("Invalid ECDSA DER sequence.");
  }
  const r = readDerInteger(der, 2);
  const s = readDerInteger(der, r.next);
  if (s.next !== der.length || s.value >= P256_ORDER) {
    throw new TypeError("Invalid ECDSA DER signature.");
  }
  const highS = P256_ORDER - s.value;
  const rDer = encodeDerInteger(r.value);
  const sDer = encodeDerInteger(highS);
  const bodyLength = rDer.length + sDer.length;
  const highSDer = new Uint8Array(2 + bodyLength);
  highSDer[0] = 0x30;
  highSDer[1] = bodyLength;
  highSDer.set(rDer, 2);
  highSDer.set(sDer, 2 + rDer.length);
  const composite = new Uint8Array(3309 + highSDer.length);
  composite.set(signature.subarray(0, 3309), 0);
  composite.set(highSDer, 3309);
  return composite;
}

describe("Majik Signature algorithm registry", () => {
  it("keeps the published algorithm tables synchronized with the runtime registry", () => {
    const compositeIds = new Set<string>([
      COMPOSITE_ML_DSA_44_ED25519_KEY_ID,
      COMPOSITE_ML_DSA_65_ED25519_KEY_ID,
      COMPOSITE_ML_DSA_65_ECDSA_P256_KEY_ID,
    ]);
    const registryIds = knownSignatureAlgorithms().map((handler) => handler.keyId);
    const standaloneIds = registryIds.filter((keyId) => !compositeIds.has(keyId));
    const registeredCompositeIds = registryIds.filter((keyId) => compositeIds.has(keyId));

    const readFirstColumn = (document: URL, header: string): string[] => {
      const lines = readFileSync(document, "utf8").split(/\r?\n/);
      const headerIndex = lines.findIndex((line) => line.trim() === header);
      if (headerIndex < 0) {
        throw new Error(`Algorithm table header not found: ${header}`);
      }

      const ids: string[] = [];
      for (let index = headerIndex + 1; index < lines.length; index += 1) {
        const line = lines[index]?.trim() ?? "";
        if (!line.startsWith("|")) break;
        const cells = line.split("|").slice(1, -1).map((cell) => cell.trim());
        if (cells.length === 0 || cells.every((cell) => /^:?-{3,}:?$/.test(cell))) {
          continue;
        }
        const rawId = cells[0] ?? "";
        const id = rawId.startsWith("`") && rawId.endsWith("`")
          ? rawId.slice(1, -1)
          : rawId;
        if (id.length > 0) ids.push(id);
      }
      return ids;
    };

    const standaloneTableIds = readFirstColumn(
      new URL("../README.md", import.meta.url),
      "| Majik Key ID | Algorithm | Standard / lineage | Status |",
    );
    const compositeTableIds = readFirstColumn(
      new URL("../docs/ietf/envelope/composite-ml-dsa-65-ed25519.md", import.meta.url),
      "| Majik Key ID | RFC 10073 algorithm | OID | Public key | Signature |",
    );

    expect(standaloneIds).toHaveLength(29);
    expect(registeredCompositeIds).toHaveLength(3);
    expect(new Set(standaloneTableIds).size).toBe(standaloneTableIds.length);
    expect(new Set(compositeTableIds).size).toBe(compositeTableIds.length);
    expect([...standaloneTableIds].sort()).toEqual([...standaloneIds].sort());
    expect([...compositeTableIds].sort()).toEqual([...registeredCompositeIds].sort());
  });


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

  it(
    "signs and verifies the RFC 10073 ML-DSA-44 + Ed25519 composite",
    async () => {
      const mlSeed = new Uint8Array(32).fill(0x44);
      const edSeed = new Uint8Array(32).fill(0x39);
      const ml = ml_dsa44.keygen(mlSeed);
      const ed = ed25519.generateKeyPairFromSeed(edSeed);
      const privateKey = new Uint8Array(64);
      privateKey.set(mlSeed, 0);
      privateKey.set(edSeed, 32);
      const publicKey = new Uint8Array(1344);
      publicKey.set(ml.publicKey, 0);
      publicKey.set(ed.publicKey, 1312);
      const handler = getSignatureAlgorithm(COMPOSITE_ML_DSA_44_ED25519_KEY_ID)!;
      const message = new TextEncoder().encode("RFC 10073 ML-DSA-44 Ed25519 composite round trip");
      const prefix = new TextEncoder().encode("CompositeAlgorithmSignatures2025");
      const label = new TextEncoder().encode("COMPSIG-MLDSA44-Ed25519-SHA512");
      const prehash = sha512(message);
      const representative = new Uint8Array(prefix.length + label.length + 1 + prehash.length);
      let offset = 0;
      representative.set(prefix, offset); offset += prefix.length;
      representative.set(label, offset); offset += label.length;
      representative[offset] = 0; offset += 1;
      representative.set(prehash, offset);

      try {
        expect(handler.sizes).toEqual({ publicKey: 1344, privateKey: 64, signature: 2484 });
        const signature = await handler.sign({ message, privateKey });
        expect(signature).toHaveLength(2484);
        expect(await handler.verify({ message, signature, publicKey })).toBe(true);
        expect(ml_dsa44.verify(
          signature.subarray(0, 2420),
          representative,
          publicKey.subarray(0, 1312),
          { context: label },
        )).toBe(true);
        expect(ed25519.verify(
          publicKey.subarray(1312, 1344),
          representative,
          signature.subarray(2420, 2484),
        )).toBe(true);

        const badMl = Uint8Array.from(signature);
        badMl[0] ^= 0x01;
        expect(await handler.verify({ message, signature: badMl, publicKey })).toBe(false);
        const badEd = Uint8Array.from(signature);
        badEd[2483] ^= 0x01;
        expect(await handler.verify({ message, signature: badEd, publicKey })).toBe(false);
        expect(await handler.verify({
          message: new TextEncoder().encode("changed ML-DSA-44 composite message"),
          signature,
          publicKey,
        })).toBe(false);
      } finally {
        privateKey.fill(0);
        ml.secretKey.fill(0);
        ed.secretKey.fill(0);
        representative.fill(0);
        prehash.fill(0);
        ed.publicKey.fill(0);
      }
    },
  );
  it(
    "signs and verifies the RFC 10073 composite, requiring both component signatures",
    async () => {
      const mlSeed = new Uint8Array(32).fill(0x31);
      const edSeed = new Uint8Array(32).fill(0x72);
      const ml = ml_dsa65.keygen(mlSeed);
      const ed = ed25519.generateKeyPairFromSeed(edSeed);
      const privateKey = new Uint8Array(64);
      privateKey.set(mlSeed, 0);
      privateKey.set(edSeed, 32);
      const publicKey = new Uint8Array(1984);
      publicKey.set(ml.publicKey, 0);
      publicKey.set(ed.publicKey, 1952);
      const handler = getSignatureAlgorithm(COMPOSITE_ML_DSA_65_ED25519_KEY_ID)!;
      const message = new TextEncoder().encode("RFC 10073 composite signature round trip");
      const prefix = new TextEncoder().encode("CompositeAlgorithmSignatures2025");
      const label = new TextEncoder().encode("COMPSIG-MLDSA65-Ed25519-SHA512");
      const prehash = sha512(message);
      const representative = new Uint8Array(prefix.length + label.length + 1 + prehash.length);
      let offset = 0;
      representative.set(prefix, offset); offset += prefix.length;
      representative.set(label, offset); offset += label.length;
      representative[offset] = 0; offset += 1;
      representative.set(prehash, offset);

      try {
        expect(handler.sizes).toEqual({ publicKey: 1984, privateKey: 64, signature: 3373 });
        const signature = await handler.sign({ message, privateKey });
        expect(signature).toHaveLength(3373);
        expect(await handler.verify({ message, signature, publicKey })).toBe(true);

        const badMl = Uint8Array.from(signature);
        badMl[0] ^= 0x01;
        expect(await handler.verify({ message, signature: badMl, publicKey })).toBe(false);

        const badEd = Uint8Array.from(signature);
        badEd[3372] ^= 0x01;
        expect(await handler.verify({ message, signature: badEd, publicKey })).toBe(false);

        expect(await handler.verify({
          message: new TextEncoder().encode("changed message"),
          signature,
          publicKey,
        })).toBe(false);

        expect(ml_dsa65.verify(
          signature.subarray(0, 3309),
          representative,
          publicKey.subarray(0, 1952),
          { context: label },
        )).toBe(true);
        expect(ed25519.verify(
          publicKey.subarray(1952, 1984),
          representative,
          signature.subarray(3309, 3373),
        )).toBe(true);
      } finally {
        privateKey.fill(0);
        ml.secretKey.fill(0);
        ed.secretKey.fill(0);
        representative.fill(0);
        prehash.fill(0);
      }
    },
  );

  it(
    "signs and verifies the RFC 10073 ML-DSA-65 + ECDSA P-256 composite",
    async () => {
      const mlSeed = new Uint8Array(32).fill(0x31);
      const p256Scalar = new Uint8Array(32);
      p256Scalar[31] = 1;
      const ml = ml_dsa65.keygen(mlSeed);
      const p256PublicKey = p256.getPublicKey(p256Scalar, false);
      const privateKey = new Uint8Array(64);
      privateKey.set(mlSeed, 0);
      privateKey.set(p256Scalar, 32);
      const publicKey = new Uint8Array(2017);
      publicKey.set(ml.publicKey, 0);
      publicKey.set(p256PublicKey, 1952);
      const handler = getSignatureAlgorithm(COMPOSITE_ML_DSA_65_ECDSA_P256_KEY_ID)!;
      const message = new TextEncoder().encode("RFC 10073 P-256 composite signature round trip");
      const prefix = new TextEncoder().encode("CompositeAlgorithmSignatures2025");
      const label = new TextEncoder().encode("COMPSIG-MLDSA65-ECDSA-P256-SHA512");
      const prehash = sha512(message);
      const representative = new Uint8Array(prefix.length + label.length + 1 + prehash.length);
      let offset = 0;
      representative.set(prefix, offset); offset += prefix.length;
      representative.set(label, offset); offset += label.length;
      representative[offset] = 0; offset += 1;
      representative.set(prehash, offset);

      try {
        const signature = await handler.sign({ message, privateKey });
        expect(signature.length).toBeGreaterThanOrEqual(3317);
        expect(signature.length).toBeLessThanOrEqual(3381);
        expect(await handler.verify({ message, signature, publicKey })).toBe(true);

        // A valid high-S ECDSA twin is standards-valid; verification must not
        // impose a low-S policy that RFC 10073 does not require.
        const highSComposite = toHighSCompositeSignature(signature);
        expect(await handler.verify({
          message,
          signature: highSComposite,
          publicKey,
        })).toBe(true);

        const ecdsaDer = signature.subarray(3309);
        expect(p256.verify(
          ecdsaDer,
          representative,
          p256PublicKey,
          { format: "der" },
        )).toBe(true);

        const badMl = Uint8Array.from(signature);
        badMl[0] ^= 0x01;
        expect(await handler.verify({ message, signature: badMl, publicKey })).toBe(false);

        const badEcdsa = Uint8Array.from(signature);
        badEcdsa[badEcdsa.length - 1] ^= 0x01;
        expect(await handler.verify({ message, signature: badEcdsa, publicKey })).toBe(false);

        expect(await handler.verify({
          message: new TextEncoder().encode("changed P-256 composite message"),
          signature,
          publicKey,
        })).toBe(false);
      } finally {
        privateKey.fill(0);
        p256Scalar.fill(0);
        ml.secretKey.fill(0);
        representative.fill(0);
        prehash.fill(0);
        p256PublicKey.fill(0);
      }
    },
  );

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

  it.each([
    [KeyId.FALCON_512, falcon512padded, new Uint8Array(48).fill(0x51)],
    [KeyId.FALCON_1024, falcon1024padded, new Uint8Array(48).fill(0xA2)],
  ] as const)("uses the fixed-length padded Round 3 wire format for %s", async (keyId, primitive, seed) => {
    const { publicKey, secretKey } = primitive.keygen(seed);
    const handler = getSignatureAlgorithm(keyId)!;
    const message = new TextEncoder().encode("Majik Signature Falcon Round 3 padded compatibility");
    const signature = await handler.sign({ message, privateKey: secretKey });

    expect(handler.sizes.publicKey).toBe(publicKey.length);
    expect(handler.sizes.privateKey).toBe(secretKey.length);
    expect(handler.sizes.signature).toBe(primitive.lengths.signature);
    expect(signature).toHaveLength(primitive.lengths.signature as number);
    expect(primitive.verify(signature, message, publicKey)).toBe(true);
    expect(await handler.verify({ message, signature, publicKey })).toBe(true);

    const tampered = Uint8Array.from(signature);
    tampered[tampered.length - 1] ^= 0x01;
    expect(await handler.verify({ message, signature: tampered, publicKey })).toBe(false);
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

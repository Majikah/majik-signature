import { beforeAll, describe, expect, it, vi } from "vitest";
import { KeyId, type MajikKey } from "@majikah/majik-key";
import { getTestKey } from "./helpers/crypto.js";
import { MajikSignature } from "../src/majik-signature.js";
import { MajikSignatureRecordV1 } from "../src/protocol/v1/signature.js";
import { MajikSignatureRecordV2 } from "../src/protocol/v2/signature.js";
import { MajikSignatureEnvelopeV2 } from "../src/protocol/v2/envelope.js";
import {
  HASH_ALGORITHM_ID,
  MajikHash,
} from "../src/core/hash/index.js";
import { SignatureValidator } from "../src/core/signature/index.js";
import type { ExpectedSignerV2 } from "../src/protocol/v2/types.js";

describe("adversarial protocol input hardening", () => {
  let key: MajikKey;
  let content: Uint8Array;
  let signature: MajikSignatureRecordV2;

  beforeAll(async () => {
    key = await getTestKey();
    content = new TextEncoder().encode("adversarial input hardening fixture");
    signature = await MajikSignature.sign(content, key);
  }, 120000);

  it("rejects accessor-backed facade inputs without invoking attacker getters", () => {
    const input = signature.toJSON();
    let getterCalled = false;
    Object.defineProperty(input, "version", {
      enumerable: true,
      configurable: true,
      get() {
        getterCalled = true;
        return 2;
      },
    });

    expect(() => MajikSignature.fromJSON(input)).toThrow();
    expect(() => MajikSignatureRecordV2.fromJSON(input)).toThrow();
    expect(getterCalled).toBe(false);
  });

  it("rejects custom-prototype signature objects instead of reading inherited schema fields", () => {
    const input = signature.toJSON();
    const inherited = Object.create({ version: 2 }) as Record<string, unknown>;
    Object.assign(inherited, input);
    delete inherited.version;

    expect(() => MajikSignature.fromJSON(inherited)).toThrow(/schema version/i);
    expect(() => MajikSignatureRecordV2.fromJSON(inherited)).toThrow();
  });

  it("rejects sparse and accessor-backed V2 key arrays before iterating their entries", () => {
    const sparse = signature.toJSON();
    delete sparse.keys[0];
    expect(() => MajikSignatureRecordV2.fromJSON(sparse)).toThrow();

    const accessor = signature.toJSON();
    const first = accessor.keys[0];
    let getterCalled = false;
    Object.defineProperty(accessor.keys, "0", {
      enumerable: true,
      configurable: true,
      get() {
        getterCalled = true;
        return first;
      },
    });

    expect(() => MajikSignatureRecordV2.fromJSON(accessor)).toThrow();
    expect(getterCalled).toBe(false);
  });

  it("rejects undeclared V2 record and envelope fields", () => {
    const record = {
      ...signature.toJSON(),
      attackerControlledExtension: { ignoredByOlderReaders: true },
    };
    expect(() => MajikSignatureRecordV2.fromJSON(record)).toThrow(
      /unsupported field/i,
    );

    const envelope = MajikSignatureEnvelopeV2.empty()
      .withSignature(signature)
      .toJSON();
    const extended = { ...envelope, attackerControlledExtension: "ignored" };
    expect(() => MajikSignatureEnvelopeV2.fromJSON(extended)).toThrow(
      /unsupported field/i,
    );
  });

  it("rejects sparse envelope signatures and oversized signer-algorithm arrays", () => {
    const envelope = MajikSignatureEnvelopeV2.empty()
      .withSignature(signature)
      .toJSON();
    const sparse = { ...envelope, signatures: [...envelope.signatures] };
    delete sparse.signatures[0];
    expect(() => MajikSignatureEnvelopeV2.fromJSON(sparse)).toThrow();

    const oversized = signature.toJSON();
    oversized.keys = Array.from({ length: 33 }, () => ({ ...oversized.keys[0] }));
    oversized.signatures = Array.from(
      { length: 33 },
      () => ({ ...oversized.signatures[0] }),
    );
    expect(() => MajikSignatureRecordV2.fromJSON(oversized)).toThrow();
  });

  it("rejects oversized Base64 signature and public-key strings before decoding", () => {
    const decodeSpy = vi.spyOn(globalThis, "atob");
    try {
      const oversized = "A".repeat(256_000);
      expect(() =>
        SignatureValidator.validateSignature(KeyId.ED25519, oversized),
      ).toThrow(/encoded length/i);
      expect(() =>
        SignatureValidator.validatePublicKey(KeyId.ED25519, oversized),
      ).toThrow(/encoded length/i);
      expect(decodeSpy).not.toHaveBeenCalled();
    } finally {
      decodeSpy.mockRestore();
    }
  });

  it("copies caller-owned binary key and signature inputs before returning validated bytes", () => {
    const publicKey = new Uint8Array(32);
    const signatureBytes = new Uint8Array(64);
    const validatedPublicKey = SignatureValidator.validatePublicKey(
      KeyId.ED25519,
      publicKey,
    );
    const validatedSignature = SignatureValidator.validateSignature(
      KeyId.ED25519,
      signatureBytes,
    );

    publicKey.fill(0xff);
    signatureBytes.fill(0xff);

    expect(validatedPublicKey).not.toBe(publicKey);
    expect(validatedSignature).not.toBe(signatureBytes);
    expect(validatedPublicKey.every((byte) => byte === 0)).toBe(true);
    expect(validatedSignature.every((byte) => byte === 0)).toBe(true);
  });

  it("rejects accessor-backed low-level verification requests without invoking getters", async () => {
    let getterCalled = false;
    const request = {
      keyId: KeyId.ED25519,
      signature: new Uint8Array(64),
      publicKey: new Uint8Array(32),
    };
    Object.defineProperty(request, "message", {
      enumerable: true,
      get() {
        getterCalled = true;
        return content;
      },
    });

    await expect(
      SignatureValidator.verify(request as never),
    ).rejects.toThrow(/plain data object/i);
    expect(getterCalled).toBe(false);
  });

  it("rejects accessor-backed legacy V1 records without invoking attacker getters", async () => {
    const legacy = await MajikSignature.v1.sign(content, key);
    const input = legacy.toJSON();
    let getterCalled = false;
    Object.defineProperty(input, "signerId", {
      enumerable: true,
      configurable: true,
      get() {
        getterCalled = true;
        return legacy.signerId;
      },
    });

    expect(() => MajikSignatureRecordV1.fromJSON(input)).toThrow();
    expect(getterCalled).toBe(false);
  });

  it("keeps digest internals private and returns independent digest byte copies", () => {
    const digest = MajikHash.digest("immutable digest state");
    const original = digest.toHex();
    const exported = digest.toBytes();

    expect(Object.isFrozen(digest)).toBe(true);
    expect(Reflect.ownKeys(digest)).toEqual([]);
    expect(
      (digest as unknown as Record<string, unknown>)._bytes,
    ).toBeUndefined();

    exported.fill(0);
    expect(digest.toHex()).toBe(original);
    expect(digest.alg).toBe(HASH_ALGORITHM_ID.SHA_256);
  });

  it("rejects accessor-backed hash JSON without invoking attacker getters", () => {
    const digest = MajikHash.digest("hash parser hardening");
    const input = digest.toJSON();
    let getterCalled = false;
    Object.defineProperty(input, "alg", {
      enumerable: true,
      configurable: true,
      get() {
        getterCalled = true;
        return HASH_ALGORITHM_ID.SHA_256;
      },
    });

    expect(() => MajikHash.fromJSON(input)).toThrow();
    expect(getterCalled).toBe(false);
  });

  it("freezes hash identifiers and preserves default signing policy", () => {
    expect(Object.isFrozen(HASH_ALGORITHM_ID)).toBe(true);
    expect(Object.getOwnPropertyDescriptor(HASH_ALGORITHM_ID, "SHA_256")?.writable)
      .toBe(false);
    expect(MajikSignature.currentProtocolVersion).toBe(2);
    expect(signature.algorithms).toEqual([
      KeyId.ED25519,
      KeyId.ML_DSA_87,
    ]);
  });

  it("rejects accessor-backed trusted signer inputs before invoking getters", () => {
    const expectedSigner = MajikSignature.expectedSignerFromKey(
      key,
    ) as ExpectedSignerV2;
    let getterCalled = false;
    Object.defineProperty(expectedSigner, "keys", {
      enumerable: true,
      configurable: true,
      get() {
        getterCalled = true;
        return [];
      },
    });

    expect(() =>
      MajikSignature.verify(
        content,
        signature,
        expectedSigner,
      ),
    ).toThrow(/ExpectedSignerV2/i);
    expect(getterCalled).toBe(false);
  });
});

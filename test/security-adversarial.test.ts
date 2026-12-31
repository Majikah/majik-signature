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
import { SignatureValidator, resolveSignatureAlgorithms, SIGNATURE_HANDLER_REGISTRY, DEFAULT_SIGNATURE_ALGORITHMS } from "../src/core/signature/index.js";
import { exceedsUtf8ByteLimit } from "../src/core/security/untrusted-input.js";
import type { ExpectedSignerV2 } from "../src/protocol/v2/types.js";

describe("adversarial protocol input hardening", () => {
  let key: MajikKey;
  let content: Uint8Array;
  let signature: MajikSignatureRecordV2;

  beforeAll(async () => {
    key = await getTestKey();
    content = new TextEncoder().encode("adversarial input hardening fixture");
    signature = await MajikSignature.v2.sign(content, key);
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

  it("rejects schema fields inherited from a polluted Object.prototype", () => {
    const input = signature.toJSON() as unknown as Record<string, unknown>;
    delete input.version;
    Object.defineProperty(Object.prototype, "version", {
      configurable: true,
      enumerable: false,
      writable: true,
      value: 2,
    });

    try {
      expect(() => MajikSignature.fromJSON(input)).toThrow();
      expect(() => MajikSignatureRecordV2.fromJSON(input)).toThrow();
    } finally {
      Reflect.deleteProperty(Object.prototype, "version");
    }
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

  it("rejects forged objects that only inherit a protocol record prototype", () => {
    const forgedV2 = Object.create(
      MajikSignatureRecordV2.prototype,
    ) as MajikSignatureRecordV2;
    expect(() => MajikSignatureRecordV2.fromJSON(forgedV2)).toThrow();
    expect(() => MajikSignature.fromJSON(forgedV2)).toThrow();

    const forgedV1 = Object.create(
      MajikSignatureRecordV1.prototype,
    ) as MajikSignatureRecordV1;
    expect(() => MajikSignatureRecordV1.fromJSON(forgedV1 as never)).toThrow();
    expect(() => MajikSignature.fromJSON(forgedV1)).toThrow();

    const DirectV1Constructor = MajikSignatureRecordV1 as unknown as new (
      ...args: unknown[]
    ) => MajikSignatureRecordV1;
    const DirectV2Constructor = MajikSignatureRecordV2 as unknown as new (
      ...args: unknown[]
    ) => MajikSignatureRecordV2;
    const DirectEnvelopeConstructor = MajikSignatureEnvelopeV2 as unknown as new (
      ...args: unknown[]
    ) => MajikSignatureEnvelopeV2;

    expect(() => new DirectV1Constructor({})).toThrow(
      /Use MajikSignatureRecordV1/i,
    );
    expect(() => new DirectV2Constructor({})).toThrow(
      /Use MajikSignatureRecordV2/i,
    );
    expect(() => new DirectEnvelopeConstructor({ signatures: [] })).toThrow(
      /Use MajikSignatureEnvelopeV2/i,
    );
  });

  it("freezes legacy records and nested V2 revision and chain-anchor state", async () => {
    const legacy = await MajikSignature.v1.sign(content, key);
    expect(Object.isFrozen(legacy)).toBe(true);

    const revisionEnvelope = MajikSignatureEnvelopeV2.empty()
      .withSignature(signature)
      .withFileVersion({
        version: 1,
        timestamp: "2026-12-08T12:00:00.000Z",
        contentHash: signature.contentHash.toJSON(),
        createdBy: key.fingerprint,
        message: "initial revision",
      });
    expect(Object.isFrozen(revisionEnvelope.fileVersions)).toBe(true);
    expect(Object.isFrozen(revisionEnvelope.fileVersions[0])).toBe(true);
    expect(
      Object.isFrozen(revisionEnvelope.fileVersions[0].contentHash),
    ).toBe(true);

    const sealed = MajikSignatureEnvelopeV2.empty()
      .withSignature(signature)
      .withSeal(key.fingerprint, "2026-12-08T12:00:00.000Z");
    const anchored = sealed.withChainAnchor({
      version: 2,
      id: "anchor-security-test",
      chain: "solana",
      network: "devnet",
      digest: sealed.seal!.hash,
      memo: "majik-notary-security-test",
      txSignature: "transaction-signature",
      slot: 1,
      blockTime: 1,
      confirmedAt: "2026-12-08T12:00:00.000Z",
      status: "confirmed",
    });
    expect(Object.isFrozen(anchored.chainAnchors)).toBe(true);
    expect(Object.isFrozen(anchored.chainAnchors[0])).toBe(true);
    expect(Object.isFrozen(anchored.chainAnchors[0].digest)).toBe(true);
  });

  it("rejects accessor-backed and sparse legacy envelope conversion inputs", () => {
    const accessorEnvelope = { version: 1, signatures: [] as unknown[] };
    let getterCalled = false;
    Object.defineProperty(accessorEnvelope, "signatures", {
      enumerable: true,
      configurable: true,
      get() {
        getterCalled = true;
        return [];
      },
    });

    expect(() =>
      MajikSignatureEnvelopeV2.fromLegacyJSON(accessorEnvelope as never),
    ).toThrow(/plain V1 data object/i);
    expect(getterCalled).toBe(false);

    const sparseEnvelope = {
      version: 1,
      signatures: [null],
    };
    delete sparseEnvelope.signatures[0];
    expect(() =>
      MajikSignatureEnvelopeV2.fromLegacyJSON(sparseEnvelope as never),
    ).toThrow(/sparse or oversized collection/i);
  });

  it("validates legacy TSA objects before reading their fields", () => {
    const token = { version: 1 } as Record<string, unknown>;
    let getterCalled = false;
    Object.defineProperty(token, "version", {
      enumerable: true,
      configurable: true,
      get() {
        getterCalled = true;
        return 1;
      },
    });

    expect(() =>
      MajikSignatureRecordV2.fromLegacyTSA(token as never),
    ).toThrow(/plain data object/i);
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

  it("bounds algorithm selection arrays and rejects accessor-backed algorithm lists", () => {
    expect(() =>
      resolveSignatureAlgorithms(
        Array.from({ length: 33 }, () => KeyId.ED25519),
      ),
    ).toThrow(/dense array/i);

    const selected = [KeyId.ED25519];
    let getterCalled = false;
    Object.defineProperty(selected, "0", {
      enumerable: true,
      configurable: true,
      get() {
        getterCalled = true;
        return KeyId.ED25519;
      },
    });
    expect(() => resolveSignatureAlgorithms(selected)).toThrow(/dense array/i);
    expect(getterCalled).toBe(false);

    expect(() => SignatureValidator.getHandler("x".repeat(65))).toThrow(
      /at most 64 characters/i,
    );
  });

  it("keeps global algorithm registries and default profiles immutable", () => {
    expect(Object.isFrozen(SIGNATURE_HANDLER_REGISTRY)).toBe(true);
    expect(Object.isFrozen(DEFAULT_SIGNATURE_ALGORITHMS)).toBe(true);
    expect(Object.isFrozen(HASH_ALGORITHM_ID)).toBe(true);
  });

  it("rejects undeclared hash JSON and CBOR fields", () => {
    const digest = MajikHash.digest("hash schema confusion");
    expect(() =>
      MajikHash.fromJSON({
        ...digest.toJSON(),
        injected: "ignored by old readers",
      }),
    ).toThrow(/unsupported field/i);
    expect(() =>
      MajikHash.fromCBOR({
        ...digest.toCBOR(),
        injected: new Uint8Array([1]),
      }),
    ).toThrow(/unsupported field/i);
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
    expect(MajikSignature.currentProtocolVersion).toBe(3);
    expect(signature.algorithms).toEqual([
      KeyId.ED25519,
      KeyId.ML_DSA_87,
    ]);
  });

  it("rejects accessor-backed trusted signer inputs before invoking getters", () => {
    const expectedSigner = MajikSignature.v2.expectedSignerFromKey(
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
  it("rejects undeclared fields inside V2 key and signature entries", () => {
    const keyEntry = signature.toJSON();
    keyEntry.keys[0] = { ...keyEntry.keys[0], injected: true } as never;
    expect(() => MajikSignatureRecordV2.fromJSON(keyEntry)).toThrow(
      /unsupported field/i,
    );

    const signatureEntry = signature.toJSON();
    signatureEntry.signatures[0] = {
      ...signatureEntry.signatures[0],
      injected: true,
    } as never;
    expect(() => MajikSignatureRecordV2.fromJSON(signatureEntry)).toThrow(
      /unsupported field/i,
    );
  });

  it("rejects undeclared revision, chain-anchor, and seal metadata fields", () => {
    const base = MajikSignatureEnvelopeV2.empty()
      .withSignature(signature)
      .toJSON();

    const withRevision = {
      ...base,
      fileVersions: [{
        hashVersion: 2,
        version: 1,
        timestamp: "2026-12-08T12:00:00.000Z",
        contentHash: signature.contentHash.toJSON(),
        attackerField: "must not be ignored",
      }],
    };
    expect(() => MajikSignatureEnvelopeV2.fromJSON(withRevision)).toThrow(
      /unsupported field/i,
    );

    const withAnchor = {
      ...base,
      chainAnchors: [{
        version: 2,
        id: "anchor-1",
        chain: "solana",
        network: "devnet",
        digest: signature.contentHash.toJSON(),
        memo: "majik-notary-test",
        txSignature: "transaction-signature",
        slot: null,
        blockTime: null,
        confirmedAt: null,
        status: "pending",
        attackerField: true,
      }],
    };
    expect(() => MajikSignatureEnvelopeV2.fromJSON(withAnchor)).toThrow(
      /unsupported field/i,
    );

    const withSeal = {
      ...base,
      seal: {
        hash: signature.contentHash.toJSON(),
        timestamp: "2026-12-08T12:00:00.000Z",
        sealedBy: signature.signerId,
        payloadVersion: 2,
        attackerField: true,
      },
    };
    expect(() => MajikSignatureEnvelopeV2.fromJSON(withSeal)).toThrow(
      /unsupported field/i,
    );
  });

  it("rejects oversized envelope collections before parsing entries", () => {
    const envelope = MajikSignatureEnvelopeV2.empty()
      .withSignature(signature)
      .toJSON();
    const oversized = {
      ...envelope,
      signatures: Array.from({ length: 1_025 }, () => null),
    };
    expect(() => MajikSignatureEnvelopeV2.fromJSON(oversized)).toThrow();
  });

  it("counts UTF-8 bytes rather than UTF-16 code units for input budgets", () => {
    const input = "😀".repeat(16);
    expect(input.length).toBe(32);
    expect(exceedsUtf8ByteLimit(input, 63)).toBe(true);
    expect(exceedsUtf8ByteLimit(input, 64)).toBe(false);
  });

  it("snapshots mutable message and private-key buffers before asynchronous signing", async () => {
    // Use an isolated key because this test intentionally mutates the caller's
    // private buffer to simulate a race with an untrusted caller.
    const isolatedKey = await getTestKey();
    const pair = isolatedKey.getKeypair(KeyId.ED25519);
    const originalMessage = new TextEncoder().encode(
      "handler must sign the validated byte snapshot",
    );
    const message = Uint8Array.from(originalMessage);
    const signing = SignatureValidator.getHandler(KeyId.ED25519).sign({
      message,
      privateKey: pair.private,
    });

    // Mutate both caller-owned buffers immediately, before the async primitive resolves.
    message.fill(0);
    pair.private.fill(0);

    const signed = await signing;
    const valid = await SignatureValidator.verify({
      keyId: KeyId.ED25519,
      message: originalMessage,
      signature: signed,
      publicKey: pair.public,
    });
    expect(valid).toBe(true);
  });

  it("rejects accessor-backed direct handler calls without invoking getters", async () => {
    let getterCalled = false;
    const input = {
      message: content,
      privateKey: new Uint8Array(64),
    };
    Object.defineProperty(input, "message", {
      enumerable: true,
      get() {
        getterCalled = true;
        return content;
      },
    });

    await expect(
      SignatureValidator.getHandler(KeyId.ED25519).sign(input as never),
    ).rejects.toThrow(/plain data object/i);
    expect(getterCalled).toBe(false);
  });

});

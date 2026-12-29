import { KEY_ALGORITHMS, type KeyId, type MajikKey } from "@majikah/majik-key";
import { getSignatureAlgorithm } from "../../core/signature/algorithms.js";
import type { RsaSignatureOptions } from "../../core/signature/handler.js";

/** Opaque reference bound to one Majik Key account and a single signing KeyId. */
export interface MajikKeySignatureReference {
  readonly id: string;
  readonly keyId: string;
}

/** Structural key-custody contract also consumed by MajikPAdES. */
export interface MajikKeySignatureKeyProvider {
  reference(keyId: string): MajikKeySignatureReference;
  getPublicKey(reference: MajikKeySignatureReference): Promise<Uint8Array>;
  withPrivateKey<T>(
    reference: MajikKeySignatureReference,
    use: (privateKey: Uint8Array) => Promise<T>,
  ): Promise<T>;
}

/**
 * Adapts a live Majik Key account to the public signing-handler contract.
 * References are scoped to this account and each private-key operation gets
 * a temporary copy that is wiped even when the callback rejects.
 */
export class MajikKeySignatureAdapter implements MajikKeySignatureKeyProvider {
  readonly #account: MajikKey;

  /** Bind this adapter to one Majik Key account. */
  constructor(account: MajikKey) {
    if (!account || typeof account !== "object") {
      throw new TypeError("A Majik Key account is required");
    }
    this.#account = account;
    Object.freeze(this);
  }

  #requireAvailableKey(keyId: string): KeyId {
    if (typeof keyId !== "string" || keyId.length === 0) {
      throw new TypeError("A signature KeyId is required");
    }
    const definition = KEY_ALGORITHMS[keyId as KeyId];
    if (
      !definition ||
      definition.id !== keyId ||
      definition.purpose !== "signature" ||
      !definition.implemented ||
      (definition.status !== "stable" && definition.status !== "experimental")
    ) {
      throw new TypeError("Not an enabled signature KeyId: " + keyId);
    }
    if (!this.#account.hasKey(keyId as KeyId)) {
      throw new TypeError("Majik Key account does not contain the requested key: " + keyId);
    }
    return keyId as KeyId;
  }

  #assertReference(reference: MajikKeySignatureReference): KeyId {
    if (
      !reference ||
      typeof reference !== "object" ||
      reference.id !== this.#account.fingerprint
    ) {
      throw new TypeError("Signing key reference belongs to a different Majik Key account");
    }
    return this.#requireAvailableKey(reference.keyId);
  }

  /** Create an opaque reference after checking the account's key registry and slots. */
  reference(keyId: string): MajikKeySignatureReference {
    const availableKeyId = this.#requireAvailableKey(keyId);
    return Object.freeze({
      id: this.#account.fingerprint,
      keyId: availableKeyId,
    });
  }

  /** Return a detached copy of the selected account-owned public key. */
  async getPublicKey(reference: MajikKeySignatureReference): Promise<Uint8Array> {
    const keyId = this.#assertReference(reference);
    return Uint8Array.from(this.#account.getPublicKey(keyId));
  }

  /**
   * Run one asynchronous operation with a temporary private-key copy.
   * The account's own live private buffer is never passed to the callback.
   */
  async withPrivateKey<T>(
    reference: MajikKeySignatureReference,
    use: (privateKey: Uint8Array) => Promise<T>,
  ): Promise<T> {
    const keyId = this.#assertReference(reference);
    if (typeof use !== "function") {
      throw new TypeError("A private-key callback is required");
    }
    if (this.#account.isLocked) {
      throw new Error("Majik Key is locked. Unlock it before signing.");
    }
    const temporary = Uint8Array.from(this.#account.getPrivateKey(keyId));
    try {
      return await use(temporary);
    } finally {
      temporary.fill(0);
    }
  }

  /** Sign directly with this account and the registered handler for one KeyId. */
  async sign(
    keyId: string,
    message: Uint8Array,
    context?: Uint8Array,
    rsa?: RsaSignatureOptions,
  ): Promise<Uint8Array> {
    const handler = getSignatureAlgorithm(keyId);
    if (!handler) {
      throw new TypeError("No registered Majik Signature handler for " + keyId);
    }
    const reference = this.reference(keyId);
    return this.withPrivateKey(reference, async (privateKey) =>
      Uint8Array.from(await handler.sign({
        message,
        privateKey,
        ...(context === undefined ? {} : { context }),
        ...(rsa === undefined ? {} : { rsa }),
      })),
    );
  }
}

Object.freeze(MajikKeySignatureAdapter.prototype);
Object.freeze(MajikKeySignatureAdapter);

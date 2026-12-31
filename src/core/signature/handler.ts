/**
 * signature-handler.ts
 *
 * Uniform contract and reusable adapter base for one signature algorithm.
 * Majik Key owns key identity and lifecycle; this abstraction owns the
 * algorithm-specific sign/verify primitive.
 */

import { isPlainDataRecord } from "../security/untrusted-input.js";
import {
  KEY_ALGORITHMS,
  type KeyId,
  type KeyStatus,
} from "@majikah/majik-key";

/** Fixed or bounded byte-length constraint for one cryptographic value. */
export type SignatureByteLength =
  | number
  | {
      readonly min: number;
      readonly max: number;
    };

/** Key and signature byte sizes declared by one signature handler. */
export interface SignatureHandlerSizes {
  readonly publicKey: SignatureByteLength;
  readonly privateKey: SignatureByteLength;
  readonly signature: SignatureByteLength;
}

/** Inputs are named to prevent accidental message/key/signature argument swaps. */
export type RsaSignaturePadding = "pss" | "pkcs1-v1_5";

/** RSA scheme parameters for format-level signatures and verification. */
export interface RsaSignatureOptions {
  /** Defaults to RSA-PSS. PKCS#1 v1.5 must be explicitly requested. */
  readonly padding?: RsaSignaturePadding;
  /** Defaults to SHA-256. Format metadata must encode the same algorithm. */
  readonly hashAlgorithm?: "SHA-256" | "SHA-384" | "SHA-512";
  /** RSA-PSS salt length in bytes; defaults to the selected digest length. */
  readonly saltLength?: number;
}

/** Named message and private-key bytes supplied to one signature primitive. Named fields prevent accidental argument-order mistakes. */
export interface SignatureSignInput {
  readonly message: Uint8Array;
  readonly privateKey: Uint8Array;
  /** RFC 10073 application context (composite handlers only). */
  readonly context?: Uint8Array;
  /** Explicit RSA scheme parameters. */
  readonly rsa?: RsaSignatureOptions;
}

/** Public verification inputs for one algorithm. */
export interface SignatureVerifyInput {
  readonly message: Uint8Array;
  readonly signature: Uint8Array;
  readonly publicKey: Uint8Array;
  /** RFC 10073 application context (composite handlers only). */
  readonly context?: Uint8Array;
  /** Must match the parameters used by the signer. */
  readonly rsa?: RsaSignatureOptions;
}

/** A primitive may be synchronous (Noble) or asynchronous (WebCrypto/WASM). */
export type MaybePromise<T> = T | Promise<T>;

/**
 * One algorithm's uniform signing and verification contract.
 *
 * Implementations must be stateless: key material is provided for each call
 * and must never be retained on the handler instance.
 */
export interface SignatureHandler {
  /** Permanent Majik Key registry identifier for this algorithm. */
  readonly keyId: KeyId;
  /** Human-readable display name. */
  readonly name: string;
  /** Standard or specification reported by the Majik Key registry. */
  readonly standard: string;
  /** Stable/experimental maturity inherited from Majik Key. */
  readonly status: KeyStatus;
  /** Registered byte-size constraints for this primitive. */
  readonly sizes: SignatureHandlerSizes;
  /** Maximum RFC 10073 application-context length; absent for ordinary handlers. */
  readonly applicationContext?: { readonly maxLength: number };

  /** Sign canonical message bytes using this algorithm's private key. */
  sign(input: SignatureSignInput): MaybePromise<Uint8Array>;

  /** Verify a signature over canonical message bytes using the public key. */
  verify(input: SignatureVerifyInput): MaybePromise<boolean>;
}

/** Adapter functions for a concrete cryptographic implementation. */
export interface MajikSignatureHandlerOptions {
  readonly keyId: KeyId;
  readonly name: string;
  readonly sizes: SignatureHandlerSizes;
  /** Advertise RFC 10073 application-context support when implemented. */
  readonly applicationContext?: { readonly maxLength: number };
  readonly sign: (
    input: SignatureSignInput,
  ) => MaybePromise<Uint8Array>;
  readonly verify: (
    input: SignatureVerifyInput,
  ) => MaybePromise<boolean>;
}

function copyRsaOptions(
  keyId: KeyId,
  value: RsaSignatureOptions | undefined,
): RsaSignatureOptions | undefined {
  if (value === undefined) return undefined;
  if (!String(keyId).startsWith("classic:rsa-")) {
    throw new TypeError("RSA signature parameters are only valid for RSA KeyIds");
  }
  if (!isPlainDataRecord(value)) {
    throw new TypeError("RSA signature parameters must be a plain data object without accessors");
  }
  const allowed = new Set(["padding", "hashAlgorithm", "saltLength"]);
  if (Object.keys(value).some((key) => !allowed.has(key))) {
    throw new TypeError("RSA signature parameters contain an unknown property");
  }
  const padding = value.padding ?? "pss";
  const hashAlgorithm = value.hashAlgorithm ?? "SHA-256";
  if (padding !== "pss" && padding !== "pkcs1-v1_5") {
    throw new TypeError("RSA padding must be pss or pkcs1-v1_5");
  }
  if (hashAlgorithm !== "SHA-256" && hashAlgorithm !== "SHA-384" && hashAlgorithm !== "SHA-512") {
    throw new TypeError("RSA hashAlgorithm must be SHA-256, SHA-384, or SHA-512");
  }
  if (padding === "pkcs1-v1_5" && value.saltLength !== undefined) {
    throw new TypeError("saltLength is only valid with RSA-PSS");
  }
  const saltLength = value.saltLength;
  if (saltLength !== undefined &&
      (typeof saltLength !== "number" || !Number.isInteger(saltLength) || saltLength < 0 || saltLength > 512)) {
    throw new TypeError("RSA-PSS saltLength must be an integer from 0 to 512 bytes");
  }
  return Object.freeze({
    padding,
    hashAlgorithm,
    ...(saltLength === undefined ? {} : { saltLength }),
  });
}

function assertBytes(
  value: unknown,
  field: string,
): asserts value is Uint8Array {
  if (!(value instanceof Uint8Array)) {
    throw new TypeError(`${field} must be a Uint8Array`);
  }
}

function assertByteLength(
  value: Uint8Array,
  constraint: SignatureByteLength,
  field: string,
): void {
  const valid =
    typeof constraint === "number"
      ? value.byteLength === constraint
      : value.byteLength >= constraint.min &&
        value.byteLength <= constraint.max;

  if (!valid) {
    const expected =
      typeof constraint === "number"
        ? `${constraint} bytes`
        : `${constraint.min}–${constraint.max} bytes`;
    throw new TypeError(
      `${field} must be ${expected}; received ${value.byteLength} bytes`,
    );
  }
}

/**
 * Configurable stateless implementation of SignatureHandler.
 *
 * Register one instance for each KeyId. For exceptional primitives, a
 * dedicated class may implement SignatureHandler directly while preserving
 * the same contract.
 */
export class MajikSignatureHandler implements SignatureHandler {
  readonly keyId: KeyId;
  readonly name: string;
  readonly standard: string;
  readonly status: KeyStatus;
  readonly sizes: SignatureHandlerSizes;
  readonly applicationContext?: { readonly maxLength: number };

  readonly #sign: MajikSignatureHandlerOptions["sign"];
  readonly #verify: MajikSignatureHandlerOptions["verify"];

  /**
   * Create a stateless adapter for one implemented signature-purpose KeyId.
   * The constructor checks the Majik Key registry and freezes the handler metadata.
   */
  constructor(options: MajikSignatureHandlerOptions) {
    if (!options || typeof options !== "object") {
      throw new TypeError("Signature handler options must be an object");
    }

    const definition = KEY_ALGORITHMS[options.keyId];
    if (!definition) {
      throw new TypeError(`Unknown Majik Key algorithm: ${options.keyId}`);
    }
    if (definition.purpose !== "signature") {
      throw new TypeError(
        `${options.keyId} is a ${definition.purpose} key, not a signature algorithm`,
      );
    }
    if (
      !definition.implemented ||
      (definition.status !== "stable" &&
        definition.status !== "experimental")
    ) {
      throw new TypeError(
        `${options.keyId} is not currently available for signature operations`,
      );
    }
    if (
      typeof options.name !== "string" ||
      options.name.trim().length === 0 ||
      typeof options.sign !== "function" ||
      typeof options.verify !== "function"
    ) {
      throw new TypeError(
        "Signature handler requires a name, sign function, and verify function",
      );
    }

    this.keyId = options.keyId;
    this.name = options.name;
    this.standard = definition.standard;
    this.status = definition.status;
    this.sizes = Object.freeze({ ...options.sizes });
    if (options.applicationContext !== undefined) {
      const maxLength = options.applicationContext.maxLength;
      if (!Number.isInteger(maxLength) || maxLength < 1 || maxLength > 255) {
        throw new TypeError("applicationContext.maxLength must be an integer from 1 to 255");
      }
      this.applicationContext = Object.freeze({ maxLength });
    }
    this.#sign = options.sign;
    this.#verify = options.verify;
    Object.freeze(this);
  }

  #copyApplicationContext(context: Uint8Array | undefined): Uint8Array | undefined {
    if (context === undefined) return undefined;
    if (!this.applicationContext) {
      throw new TypeError("This signature algorithm does not support an application context");
    }
    assertBytes(context, "context");
    if (context.byteLength > this.applicationContext.maxLength) {
      throw new TypeError(
        `context must be at most ${this.applicationContext.maxLength} bytes; received ${context.byteLength} bytes`,
      );
    }
    return Uint8Array.from(context);
  }

  /**
   * Sign the supplied message after validating and snapshotting the key bytes.
   * The temporary private-key copy is best-effort zeroized after the primitive returns.
   */
  async sign(input: SignatureSignInput): Promise<Uint8Array> {
    if (!isPlainDataRecord(input)) {
      throw new TypeError("Signature signing input must be a plain data object without accessors");
    }
    assertBytes(input.message, "message");
    assertBytes(input.privateKey, "privateKey");
    assertByteLength(input.privateKey, this.sizes.privateKey, "privateKey");

    // Snapshot untrusted caller-owned buffers before crossing an async boundary.
    // The application context is copied and wiped after the primitive completes.
    const context = this.#copyApplicationContext(input.context);
    const rsa = copyRsaOptions(this.keyId, input.rsa);
    const message = Uint8Array.from(input.message);
    const privateKey = Uint8Array.from(input.privateKey);
    try {
      const signature = await this.#sign({
        message,
        privateKey,
        ...(context === undefined ? {} : { context }),
        ...(rsa === undefined ? {} : { rsa }),
      });
      assertBytes(signature, "signature");
      assertByteLength(signature, this.sizes.signature, "signature");
      if (signature.byteLength === 0) {
        throw new TypeError("Signature handler returned an empty signature");
      }
      return Uint8Array.from(signature);
    } finally {
      privateKey.fill(0);
      context?.fill(0);
    }
  }

  /**
   * Verify the supplied signature after checking algorithm-specific key and signature sizes.
   * Caller-owned byte arrays are copied before the asynchronous primitive is invoked.
   */
  async verify(input: SignatureVerifyInput): Promise<boolean> {
    if (!isPlainDataRecord(input)) {
      throw new TypeError("Signature verification input must be a plain data object without accessors");
    }
    assertBytes(input.message, "message");
    assertBytes(input.signature, "signature");
    assertBytes(input.publicKey, "publicKey");
    assertByteLength(input.publicKey, this.sizes.publicKey, "publicKey");
    assertByteLength(input.signature, this.sizes.signature, "signature");
    // Defend against caller mutation while an async primitive is running.
    const context = this.#copyApplicationContext(input.context);
    const rsa = copyRsaOptions(this.keyId, input.rsa);
    try {
      return Boolean(
        await this.#verify({
          message: Uint8Array.from(input.message),
          signature: Uint8Array.from(input.signature),
          publicKey: Uint8Array.from(input.publicKey),
          ...(context === undefined ? {} : { context }),
          ...(rsa === undefined ? {} : { rsa }),
        }),
      );
    } finally {
      context?.fill(0);
    }
  }
}

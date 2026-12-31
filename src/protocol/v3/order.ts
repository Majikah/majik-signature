/**
 * Authenticated V3 signing-order attestations.
 *
 * The order is a separate V3-signed artifact bound to the V3 envelope policy
 * hash and the exact ordered signer fingerprint list. It avoids inferring
 * signing order from JSON array order alone and does not rewrite the envelope.
 */
import type { MajikKey } from "@majikah/majik-key";
import {
  HASH_ALGORITHM_ID,
  MajikHash,
  type HashAlgorithmId,
} from "../../core/hash/index.js";
import { decodeDeterministicCBOR, encodeDeterministicCBOR } from "../../core/cbor/deterministic.js";
import type { ExpectedSignerV3, MajikSignatureV3JSON } from "./types.js";
import { MajikSignatureRecordV3 } from "./signature.js";
import { MajikSignatureEnvelopeV3 } from "./envelope.js";

/** Protocol constant used by the V3 implementation. */
export const MAJIK_SIGNING_ORDER_V3_DOMAIN = "majikah-signing-order-v3:" as const;

/** Versioned JSON representation of an authenticated signing order and its participant sequence. */
export interface SigningOrderV3JSON {
  version: 3;
  id: string;
  envelopePolicyHash: ReturnType<MajikHash["toJSON"]>;
  orderedSignerIds: string[];
  createdAt: string;
  signature: MajikSignatureV3JSON;
}

/** Result of verifying the signature and participant ordering in a V3 signing-order record. */
export interface SigningOrderVerificationV3 {
  valid: boolean;
  cryptographicallyValid: boolean;
  orderMatches: boolean;
  signerId?: string;
  orderedSignerIds: readonly string[];
  actualSignerIds: readonly string[];
  reason?: string;
}

function validateId(value: unknown, field: string): asserts value is string {
  if (typeof value !== "string" || value.length === 0 || value.length > 256 ||
      value.trim() !== value) {
    throw new TypeError(field + " must be a non-empty bounded identifier");
  }
}

function validateTimestamp(value: unknown): asserts value is string {
  if (typeof value !== "string" || !Number.isFinite(Date.parse(value)) ||
      new Date(Date.parse(value)).toISOString() !== value) {
    throw new TypeError("Signing-order createdAt must be a canonical ISO 8601 UTC timestamp");
  }
}

/** Builds or evaluates build signing order payload v3 using the V3 protocol rules. */
export function buildSigningOrderPayloadV3(input: {
  version: 3;
  id: string;
  envelopePolicyHash: ReturnType<MajikHash["toJSON"]>;
  orderedSignerIds: readonly string[];
  createdAt: string;
}): Uint8Array {
  /** Performs the validate id operation for this V3 implementation. */
  validateId(input.id, "signing-order id");
  /** Performs the validate timestamp operation for this V3 implementation. */
  validateTimestamp(input.createdAt);
  if (!Array.isArray(input.orderedSignerIds) || input.orderedSignerIds.length === 0 ||
      input.orderedSignerIds.length > 128 ||
      input.orderedSignerIds.some((id) => typeof id !== "string" || id.length === 0 || id.length > 128) ||
      new Set(input.orderedSignerIds).size !== input.orderedSignerIds.length) {
    throw new TypeError("V3 signing-order signer list must be bounded and unique");
  }
  const body = encodeDeterministicCBOR({
    version: 3,
    id: input.id,
    envelopePolicyHash: MajikHash.fromJSON(input.envelopePolicyHash).toCBOR(),
    orderedSignerIds: [...input.orderedSignerIds],
    createdAt: input.createdAt,
  });
  const prefix = new TextEncoder().encode(MAJIK_SIGNING_ORDER_V3_DOMAIN);
  const output = new Uint8Array(prefix.byteLength + body.byteLength);
  output.set(prefix);
  output.set(body, prefix.byteLength);
  return output;
}

/** Public V3 implementation responsible for majik signature order v3 operations. */
export class MajikSignatureOrderV3 {
  readonly #value: SigningOrderV3JSON;

  private constructor(input: SigningOrderV3JSON) {
    this.#value = Object.freeze({
      ...input,
      envelopePolicyHash: Object.freeze({ ...input.envelopePolicyHash }),
      orderedSignerIds: Object.freeze([...input.orderedSignerIds]) as unknown as string[],
      signature: Object.freeze({
        ...input.signature,
        keys: Object.freeze(input.signature.keys.map((entry) => Object.freeze({ ...entry }))) as unknown as MajikSignatureV3JSON["keys"],
        signatures: Object.freeze(input.signature.signatures.map((entry) => Object.freeze({ ...entry }))) as unknown as MajikSignatureV3JSON["signatures"],
      }),
    });
    Object.freeze(this);
  }

  /** Creates a new V3 object from the supplied input and signer. */
  static async create(
    envelope: MajikSignatureEnvelopeV3,
    orderedSignerIds: readonly string[],
    issuer: MajikKey,
    options: {
      id?: string;
      createdAt?: string;
      hashAlgorithm?: HashAlgorithmId;
      signatureHashAlgorithm?: HashAlgorithmId;
      algorithms?: readonly import("@majikah/majik-key").KeyId[];
    } = {},
  ): Promise<MajikSignatureOrderV3> {
    const createdAt = options.createdAt ?? new Date().toISOString();
    validateTimestamp(createdAt);
    if (orderedSignerIds.length !== envelope.signatures.length ||
        new Set(orderedSignerIds).size !== orderedSignerIds.length ||
        orderedSignerIds.some((id) => !envelope.signatures.some((entry) => entry.signerId === id))) {
      throw new TypeError("V3 signing order must contain every envelope signer exactly once");
    }
    const id = options.id ?? globalThis.crypto?.randomUUID?.();
    validateId(id, "signing-order id");
    const envelopePolicyHash = MajikSignatureEnvelopeV3.hashPolicy(
      envelope.policy,
      options.hashAlgorithm ?? HASH_ALGORITHM_ID.SHA3_512,
    ).toJSON();
    const payload = buildSigningOrderPayloadV3({
      version: 3,
      id,
      envelopePolicyHash,
      orderedSignerIds,
      createdAt,
    });
    const policyHash = MajikHash.digest(payload, options.hashAlgorithm ?? HASH_ALGORITHM_ID.SHA3_512);
    const signature = await MajikSignatureRecordV3.sign(payload, issuer, {
      ...(options.algorithms ? { algorithms: options.algorithms } : {}),
      hashAlgorithm: options.signatureHashAlgorithm ?? HASH_ALGORITHM_ID.SHA3_512,
      policyHash,
      timestamp: createdAt,
      contentType: "application/vnd.majikah.signing-order.v3",
    });
    return new MajikSignatureOrderV3({
      version: 3,
      id,
      envelopePolicyHash,
      orderedSignerIds: [...orderedSignerIds],
      createdAt,
      signature: signature.toJSON(),
    });
  }

  /** Creates a V3 object from the supplied json representation after validating its structure. */
  static fromJSON(input: SigningOrderV3JSON): MajikSignatureOrderV3 {
    if (!input || input.version !== 3 || !Array.isArray(input.orderedSignerIds) ||
        !input.signature || typeof input.id !== "string" || !input.envelopePolicyHash) {
      throw new TypeError("V3 signing-order record is malformed");
    }
    const parsedSignature = MajikSignatureRecordV3.fromJSON(input.signature);
    const allowed = ["version", "id", "envelopePolicyHash", "orderedSignerIds", "createdAt", "signature"];
    const extra = Object.keys(input as unknown as Record<string, unknown>).filter((key) => !allowed.includes(key));
    if (extra.length > 0) throw new TypeError("V3 signing-order record contains unsupported fields");
    const normalized = {
      version: 3 as const,
      id: input.id,
      envelopePolicyHash: MajikHash.fromJSON(input.envelopePolicyHash).toJSON(),
      orderedSignerIds: [...input.orderedSignerIds],
      createdAt: input.createdAt,
      signature: parsedSignature.toJSON(),
    };
    buildSigningOrderPayloadV3(normalized);
    return new MajikSignatureOrderV3(normalized);
  }

  /** Serializes this V3 object to its json representation. */
  toJSON(): SigningOrderV3JSON {
    return {
      version: 3,
      id: this.#value.id,
      envelopePolicyHash: { ...this.#value.envelopePolicyHash },
      orderedSignerIds: [...this.#value.orderedSignerIds],
      createdAt: this.#value.createdAt,
      signature: MajikSignatureRecordV3.fromJSON(this.#value.signature).toJSON(),
    };
  }

  /** Serializes this V3 object to its cbor representation. */
  toCBOR(): Uint8Array {
    return encodeDeterministicCBOR(this.toJSON());
  }

  /** Creates a V3 object from the supplied cbor representation after validating its structure. */
  static fromCBOR(input: Uint8Array | ArrayBuffer): MajikSignatureOrderV3 {
    const value = decodeDeterministicCBOR(input);
    if (!value || typeof value !== "object" || Array.isArray(value) || value instanceof Uint8Array) {
      throw new TypeError("V3 signing-order CBOR payload is malformed");
    }
    return MajikSignatureOrderV3.fromJSON(value as SigningOrderV3JSON);
  }

  /** Verifies the  using the supplied V3 verification requirements. */
  async verify(
    envelope: MajikSignatureEnvelopeV3,
    expectedIssuer: ExpectedSignerV3,
    options: { now?: Date } = {},
  ): Promise<SigningOrderVerificationV3> {
    const value = this.#value;
    const payload = buildSigningOrderPayloadV3({
      version: 3,
      id: value.id,
      envelopePolicyHash: value.envelopePolicyHash,
      orderedSignerIds: value.orderedSignerIds,
      createdAt: value.createdAt,
    });
    const expectedPolicyHash = MajikSignatureEnvelopeV3.hashPolicy(
      envelope.policy,
      MajikHash.fromJSON(value.envelopePolicyHash).alg,
    );
    const policyMatches = expectedPolicyHash.equals(MajikHash.fromJSON(value.envelopePolicyHash));
    const actualSignerIds = envelope.signatures.map((entry) => entry.signerId);
    const orderMatches = policyMatches &&
      value.orderedSignerIds.length === actualSignerIds.length &&
      value.orderedSignerIds.every((id, index) => id === actualSignerIds[index]);
    const signature = MajikSignatureRecordV3.fromJSON(value.signature);
    const cryptographic = await MajikSignatureRecordV3.verify(
      payload,
      signature,
      expectedIssuer,
      { ...(options.now ? { now: options.now } : {}) },
    );
    const valid = cryptographic.valid && orderMatches;
    return {
      valid,
      cryptographicallyValid: cryptographic.valid,
      orderMatches,
      ...(signature.signerId ? { signerId: signature.signerId } : {}),
      orderedSignerIds: value.orderedSignerIds,
      actualSignerIds,
      ...(!policyMatches
        ? { reason: "V3 signing-order attestation is bound to a different envelope policy" }
        : !orderMatches
          ? { reason: "V3 envelope signer order does not match the authenticated signing-order attestation" }
          : !cryptographic.valid
            ? { reason: cryptographic.reason ?? "V3 signing-order signature is invalid" }
            : {}),
    };
  }
}

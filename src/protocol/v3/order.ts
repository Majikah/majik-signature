/**
 * Authenticated V3 signing-order attestations.
 *
 * A valid order proof is based on a signer-authenticated predecessor hash
 * chain, not on mutable envelope-array positions. Verification checks every
 * participant signature and requires the original content bytes.
 */
import type { MajikKey } from "@majikah/majik-key";
import {
  HASH_ALGORITHM_ID,
  MajikHash,
  type HashAlgorithmId,
  type MajikHashJSON,
} from "../../core/hash/index.js";
import { decodeDeterministicCBOR, encodeDeterministicCBOR } from "../../core/cbor/deterministic.js";
import type { ExpectedSignerV3, MajikSignatureV3JSON, VerificationResultV3, VerifyOptionsV3 } from "./types.js";
import { MajikSignatureRecordV3 } from "./signature.js";
import { MajikSignatureEnvelopeV3 } from "./envelope.js";

/** Domain separator for V3 signing-order attestations. */
export const MAJIK_SIGNING_ORDER_V3_DOMAIN = "majikah-signing-order-v3:" as const;
/** Domain separator for the ordered immutable signature-record sequence commitment. */
export const MAJIK_SIGNING_ORDER_SEQUENCE_V3_DOMAIN = "majikah-signing-order-sequence-v3:" as const;

/**
 * Versioned JSON representation of an issuer-authenticated signing order.
 * envelopeSignatureHash is optional only when parsing historical attestations;
 * those historical objects cannot produce a valid sequence proof.
 */
export interface SigningOrderV3JSON {
  version: 3;
  id: string;
  envelopePolicyHash: MajikHashJSON;
  envelopeSignatureHash?: MajikHashJSON;
  /** Issuer-required order. It is compared to the observed envelope order; it is not copied from it. */
  orderedSignerIds: string[];
  createdAt: string;
  signature: MajikSignatureV3JSON;
}

/** Result of verifying a V3 signing-order attestation and its participant chain. */
export interface SigningOrderVerificationV3 {
  /** True only when the order attestation, signer chain, every signature, and original content all verify. */
  valid: boolean;
  /** True when the order attestation and participant signature cryptography verify; content may still be unverified. */
  cryptographicallyValid: boolean;
  orderAttestationValid: boolean;
  signaturesVerified: boolean;
  contentVerified: boolean;
  chainValid: boolean;
  envelopeSignatureHashMatches: boolean;
  /** True only when the signed predecessor chain, exact sequence commitment, content, and order all agree. */
  sequenceAuthenticated: boolean;
  /** Positional comparison of the required order to the observed envelope order; not sufficient by itself to validate the proof. */
  orderMatches: boolean;
  /** True only when each participant fingerprint matches caller-trusted public keys. */
  identityTrusted: boolean;
  trustedSignerIds: readonly string[];
  untrustedSignerIds: readonly string[];
  signerId?: string;
  orderedSignerIds: readonly string[];
  actualSignerIds: readonly string[];
  signatureResults: readonly VerificationResultV3[];
  reason?: string;
}

function validateId(value: unknown, field: string): asserts value is string {
  if (typeof value !== "string" || value.length === 0 || value.length > 256 ||
      value.trim() !== value) {
    throw new TypeError(field + " must be a non-empty bounded identifier");
  }
}

function matchesTrustedDescriptor(
  record: MajikSignatureRecordV3,
  descriptor: ExpectedSignerV3,
): boolean {
  if (descriptor.signerId !== record.signerId || descriptor.keys.length !== record.keys.length) {
    return false;
  }
  return record.keys.every((key) =>
    descriptor.keys.some((expected) =>
      expected.id === key.id && expected.publicKey === key.publicKey,
    ),
  );
}

function validateTimestamp(value: unknown): asserts value is string {
  if (typeof value !== "string" || !Number.isFinite(Date.parse(value)) ||
      new Date(Date.parse(value)).toISOString() !== value) {
    throw new TypeError("Signing-order createdAt must be a canonical ISO 8601 UTC timestamp");
  }
}

export function buildSigningOrderPayloadV3(input: {
  version: 3;
  id: string;
  envelopePolicyHash: MajikHashJSON;
  envelopeSignatureHash?: MajikHashJSON;
  orderedSignerIds: readonly string[];
  createdAt: string;
}): Uint8Array {
  return signingOrderPayload(input);
}

function signingOrderPayload(input: {
  version: 3;
  id: string;
  envelopePolicyHash: MajikHashJSON;
  envelopeSignatureHash?: MajikHashJSON;
  orderedSignerIds: readonly string[];
  createdAt: string;
}): Uint8Array {
  validateId(input.id, "signing-order id");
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
    ...(input.envelopeSignatureHash !== undefined
      ? { envelopeSignatureHash: MajikHash.fromJSON(input.envelopeSignatureHash).toCBOR() }
      : {}),
    orderedSignerIds: [...input.orderedSignerIds],
    createdAt: input.createdAt,
  });
  const prefix = new TextEncoder().encode(MAJIK_SIGNING_ORDER_V3_DOMAIN);
  const output = new Uint8Array(prefix.byteLength + body.byteLength);
  output.set(prefix);
  output.set(body, prefix.byteLength);
  return output;
}

/** Build the domain-separated hash for the exact ordered immutable signature sequence. */
export function buildSigningOrderEnvelopeHashV3(
  envelope: MajikSignatureEnvelopeV3,
  envelopePolicyHash: MajikHashJSON,
): MajikHashJSON {
  if (!(envelope instanceof MajikSignatureEnvelopeV3)) {
    throw new TypeError("A V3 envelope is required to calculate the signing-order sequence hash");
  }
  const signatureHashes = envelope.signatures.map((signature) =>
    MajikSignatureRecordV3.hashForChain(signature).toCBOR(),
  );
  const body = encodeDeterministicCBOR({
    version: 3,
    envelopePolicyHash: MajikHash.fromJSON(envelopePolicyHash).toCBOR(),
    signatureHashes,
  });
  const prefix = new TextEncoder().encode(MAJIK_SIGNING_ORDER_SEQUENCE_V3_DOMAIN);
  const payload = new Uint8Array(prefix.byteLength + body.byteLength);
  payload.set(prefix);
  payload.set(body, prefix.byteLength);
  return MajikHash.digest(payload, HASH_ALGORITHM_ID.SHA3_512).toJSON();
}

/** Public V3 implementation responsible for authenticated signing-order attestations. */
export class MajikSignatureOrderV3 {
  readonly #value: SigningOrderV3JSON;

  private constructor(input: SigningOrderV3JSON) {
    this.#value = Object.freeze({
      ...input,
      envelopePolicyHash: Object.freeze({ ...input.envelopePolicyHash }),
      ...(input.envelopeSignatureHash !== undefined
        ? { envelopeSignatureHash: Object.freeze({ ...input.envelopeSignatureHash }) }
        : {}),
      orderedSignerIds: Object.freeze([...input.orderedSignerIds]) as unknown as string[],
      signature: Object.freeze({
        ...input.signature,
        keys: Object.freeze(input.signature.keys.map((entry) => Object.freeze({ ...entry }))) as unknown as MajikSignatureV3JSON["keys"],
        signatures: Object.freeze(input.signature.signatures.map((entry) => Object.freeze({ ...entry }))) as unknown as MajikSignatureV3JSON["signatures"],
      }),
    });
    Object.freeze(this);
  }

  /** Create an issuer-signed attestation for an already chained V3 envelope. */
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
    if (!(envelope instanceof MajikSignatureEnvelopeV3)) {
      throw new TypeError("V3 signing-order creation requires a V3 envelope");
    }
    if (issuer.fingerprint !== envelope.policy.issuerSignerId) {
      throw new TypeError("Only the V3 policy issuer may attest the envelope signing order");
    }
    if (!envelope.hasAuthenticatedSigningOrder) {
      throw new TypeError("Cannot attest signing order for an envelope without a complete authenticated predecessor chain");
    }
    const actualSignerIds = envelope.signatures.map((entry) => entry.signerId);
    const expectedSignerSet = new Set(orderedSignerIds);
    const actualSignerSet = new Set(actualSignerIds);
    if (orderedSignerIds.length !== actualSignerIds.length ||
        expectedSignerSet.size !== orderedSignerIds.length ||
        actualSignerSet.size !== actualSignerIds.length ||
        actualSignerIds.some((id) => !expectedSignerSet.has(id))) {
      throw new TypeError("V3 required signing order must contain every envelope participant exactly once");
    }
    const createdAt = options.createdAt ?? new Date().toISOString();
    validateTimestamp(createdAt);
    const id = options.id ?? globalThis.crypto?.randomUUID?.();
    validateId(id, "signing-order id");
    const hashAlgorithm = options.hashAlgorithm ?? HASH_ALGORITHM_ID.SHA3_512;
    const envelopePolicyHash = MajikSignatureEnvelopeV3.hashPolicy(envelope.policy, hashAlgorithm).toJSON();
    const envelopeSignatureHash = buildSigningOrderEnvelopeHashV3(envelope, envelopePolicyHash);
    const payload = signingOrderPayload({
      version: 3,
      id,
      envelopePolicyHash,
      envelopeSignatureHash,
      orderedSignerIds: [...orderedSignerIds],
      createdAt,
    });
    const orderPolicyHash = MajikHash.digest(payload, hashAlgorithm);
    const signature = await MajikSignatureRecordV3.sign(payload, issuer, {
      ...(options.algorithms ? { algorithms: options.algorithms } : {}),
      hashAlgorithm: options.signatureHashAlgorithm ?? HASH_ALGORITHM_ID.SHA3_512,
      policyHash: orderPolicyHash,
      timestamp: createdAt,
      contentType: "application/vnd.majikah.signing-order.v3",
    });
    return new MajikSignatureOrderV3({
      version: 3,
      id,
      envelopePolicyHash,
      envelopeSignatureHash,
      orderedSignerIds: [...orderedSignerIds],
      createdAt,
      signature: signature.toJSON(),
    });
  }

  /** Parse a historical or current V3 order-attestation JSON object. */
  static fromJSON(input: SigningOrderV3JSON): MajikSignatureOrderV3 {
    if (!input || input.version !== 3 || !Array.isArray(input.orderedSignerIds) ||
        !input.signature || typeof input.id !== "string" || !input.envelopePolicyHash) {
      throw new TypeError("V3 signing-order record is malformed");
    }
    const parsedSignature = MajikSignatureRecordV3.fromJSON(input.signature);
    const allowed = [
      "version", "id", "envelopePolicyHash", "envelopeSignatureHash",
      "orderedSignerIds", "createdAt", "signature",
    ];
    const extra = Object.keys(input as unknown as Record<string, unknown>).filter((key) => !allowed.includes(key));
    if (extra.length > 0) throw new TypeError("V3 signing-order record contains unsupported fields");
    const normalized: SigningOrderV3JSON = {
      version: 3,
      id: input.id,
      envelopePolicyHash: MajikHash.fromJSON(input.envelopePolicyHash).toJSON(),
      ...(input.envelopeSignatureHash !== undefined
        ? { envelopeSignatureHash: MajikHash.fromJSON(input.envelopeSignatureHash).toJSON() }
        : {}),
      orderedSignerIds: [...input.orderedSignerIds],
      createdAt: input.createdAt,
      signature: parsedSignature.toJSON(),
    };
    signingOrderPayload(normalized);
    return new MajikSignatureOrderV3(normalized);
  }

  /** Return a defensive JSON representation. */
  toJSON(): SigningOrderV3JSON {
    return {
      version: 3,
      id: this.#value.id,
      envelopePolicyHash: { ...this.#value.envelopePolicyHash },
      ...(this.#value.envelopeSignatureHash !== undefined
        ? { envelopeSignatureHash: { ...this.#value.envelopeSignatureHash } }
        : {}),
      orderedSignerIds: [...this.#value.orderedSignerIds],
      createdAt: this.#value.createdAt,
      signature: MajikSignatureRecordV3.fromJSON(this.#value.signature).toJSON(),
    };
  }

  /** Encode this order attestation using deterministic CBOR. */
  toCBOR(): Uint8Array {
    return encodeDeterministicCBOR(this.toJSON());
  }

  /** Parse a deterministic-CBOR V3 signing-order attestation. */
  static fromCBOR(input: Uint8Array | ArrayBuffer): MajikSignatureOrderV3 {
    const value = decodeDeterministicCBOR(input);
    if (!value || typeof value !== "object" || Array.isArray(value) || value instanceof Uint8Array) {
      throw new TypeError("V3 signing-order CBOR payload is malformed");
    }
    return MajikSignatureOrderV3.fromJSON(value as SigningOrderV3JSON);
  }

  /**
   * Verify the issuer attestation, exact envelope sequence, predecessor links,
   * every participant signature, and (when supplied) the original content.
   * Content bytes are mandatory for valid=true; digest-only verification is
   * reported separately and is never presented as proof of content signing.
   */
  async verify(
    envelope: MajikSignatureEnvelopeV3,
    expectedIssuer: ExpectedSignerV3,
    options: VerifyOptionsV3 & {
      content?: Uint8Array | string;
      /** Caller-trusted descriptors for every envelope participant; expectedIssuer covers the policy issuer. */
      expectedSigners?: readonly ExpectedSignerV3[];
    } = {},
  ): Promise<SigningOrderVerificationV3> {
    if (!(envelope instanceof MajikSignatureEnvelopeV3)) {
      throw new TypeError("Signing-order verification requires a V3 envelope");
    }
    const value = this.#value;
    const payload = signingOrderPayload({
      version: 3,
      id: value.id,
      envelopePolicyHash: value.envelopePolicyHash,
      ...(value.envelopeSignatureHash !== undefined
        ? { envelopeSignatureHash: value.envelopeSignatureHash }
        : {}),
      orderedSignerIds: value.orderedSignerIds,
      createdAt: value.createdAt,
    });
    const expectedPolicyHash = MajikSignatureEnvelopeV3.hashPolicy(
      envelope.policy,
      MajikHash.fromJSON(value.envelopePolicyHash).alg,
    );
    const envelopePolicyIntegrity = envelope.verifyPolicyIntegrity();
    const policyMatches = expectedPolicyHash.equals(MajikHash.fromJSON(value.envelopePolicyHash)) &&
      envelopePolicyIntegrity.valid &&
      expectedIssuer.signerId === envelope.policy.issuerSignerId &&
      value.signature.signerId === envelope.policy.issuerSignerId;
    const actualSignerIds = envelope.signatures.map((entry) => entry.signerId);
    const orderMatches = value.orderedSignerIds.length === actualSignerIds.length &&
      value.orderedSignerIds.every((id, index) => id === actualSignerIds[index]);
    const chainValid = envelope.hasAuthenticatedSigningOrder;
    const envelopeSignatureHashMatches = value.envelopeSignatureHash !== undefined &&
      MajikHash.fromJSON(buildSigningOrderEnvelopeHashV3(envelope, value.envelopePolicyHash))
        .equals(MajikHash.fromJSON(value.envelopeSignatureHash));

    const orderSignature = MajikSignatureRecordV3.fromJSON(value.signature);
    const orderAttestation = await MajikSignatureRecordV3.verify(
      payload,
      orderSignature,
      expectedIssuer,
      {
        ...(options.now ? { now: options.now } : {}),
        ...(options.algorithmPolicyProvider ? { algorithmPolicyProvider: options.algorithmPolicyProvider } : {}),
      },
    );

    const trustedParticipants = new Map<string, ExpectedSignerV3>([[expectedIssuer.signerId, expectedIssuer]]);
    for (const descriptor of options.expectedSigners ?? []) {
      if (trustedParticipants.has(descriptor.signerId)) {
        throw new TypeError("expectedSigners must not duplicate the signing-order issuer or another participant");
      }
      trustedParticipants.set(descriptor.signerId, descriptor);
    }
    const signatureResults: VerificationResultV3[] = [];
    const trustedSignerIds: string[] = [];
    const untrustedSignerIds: string[] = [];
    for (const record of envelope.signatures) {
      const trustedDescriptor = trustedParticipants.get(record.signerId);
      const verificationExpected: ExpectedSignerV3 = trustedDescriptor ?? {
        signerId: record.signerId,
        keys: record.keys.map((entry) => ({ ...entry })),
      };
      if (trustedDescriptor && matchesTrustedDescriptor(record, trustedDescriptor)) {
        trustedSignerIds.push(record.signerId);
      } else {
        untrustedSignerIds.push(record.signerId);
      }
      const verification = options.content !== undefined
        ? await MajikSignatureRecordV3.verify(options.content, record, verificationExpected, {
            ...(options.now ? { now: options.now } : {}),
            ...(options.algorithmPolicyProvider ? { algorithmPolicyProvider: options.algorithmPolicyProvider } : {}),
          })
        : await MajikSignatureRecordV3.verifyHash(record.contentHash, record, verificationExpected, {
            ...(options.now ? { now: options.now } : {}),
            ...(options.algorithmPolicyProvider ? { algorithmPolicyProvider: options.algorithmPolicyProvider } : {}),
          });
      signatureResults.push(verification);
    }
    const signaturesVerified = signatureResults.length === envelope.signatures.length &&
      signatureResults.every((entry) => entry.valid);
    const identityTrusted = untrustedSignerIds.length === 0 && trustedSignerIds.length === envelope.signatures.length;
    const contentVerified = options.content !== undefined;
    const orderAttestationValid = orderAttestation.valid;
    const cryptographicallyValid = orderAttestationValid && signaturesVerified;
    const sequenceAuthenticated = chainValid && envelopeSignatureHashMatches &&
      orderMatches && signaturesVerified && contentVerified;
    const valid = policyMatches && sequenceAuthenticated && orderAttestationValid && identityTrusted;
    const firstInvalidSignature = signatureResults.find((entry) => !entry.valid);
    const reason = !policyMatches
      ? "V3 signing-order attestation is bound to a different envelope policy"
      : !orderAttestationValid
        ? orderAttestation.reason ?? "V3 signing-order attestation signature is invalid"
        : !envelopeSignatureHashMatches
          ? "V3 envelope signature sequence does not match the issuer-authenticated sequence hash"
          : !chainValid
            ? "V3 envelope does not contain a complete authenticated predecessor-signature chain"
            : !orderMatches
              ? "V3 envelope signer order differs from the issuer-authenticated sequence"
              : firstInvalidSignature
                ? firstInvalidSignature.reason ?? "One or more V3 participant signatures are invalid"
                : !contentVerified
                  ? "Original content bytes are required to authenticate V3 signing order"
                  : !identityTrusted
                    ? "Caller-trusted signer descriptors are required for every participant before signing order can identify who signed"
                    : undefined;

    return {
      valid,
      cryptographicallyValid,
      orderAttestationValid,
      signaturesVerified,
      contentVerified,
      chainValid,
      envelopeSignatureHashMatches,
      sequenceAuthenticated,
      // This field reports only the positional comparison. The overall proof
      // additionally requires the authenticated predecessor chain and exact
      // ordered-record commitment, so a positional match cannot bypass them.
      orderMatches: policyMatches && orderMatches,
      identityTrusted,
      trustedSignerIds,
      untrustedSignerIds,
      ...(orderSignature.signerId ? { signerId: orderSignature.signerId } : {}),
      orderedSignerIds: value.orderedSignerIds,
      actualSignerIds,
      signatureResults,
      ...(reason ? { reason } : {}),
    };
  }
}
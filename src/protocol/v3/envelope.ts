import type { MajikSignatureEnvelopeContract } from "../../core/implementations/contracts/envelope.contract.js";
/**
 * Immutable V3 multi-signature envelope with policy-bound co-signatures and
 * signer-authenticated seals.
 */
import type { KeyId, MajikKey, MajikKeyFingerprint } from "@majikah/majik-key";
import {
  HASH_ALGORITHM_ID,
  MajikHash,
  type HashAlgorithmId,
  type MajikHashJSON,
  bytesToBase64,
} from "../../core/hash/index.js";
import {
  buildEnvelopePolicyPayloadV3,
  buildEnvelopeSealPayloadV3,
  buildEnvelopeSnapshotPayloadV3,
} from "../../core/payload-v3.js";
import {
  MAX_ALLOWLIST_ENTRIES,
  MAX_SIGNATURES_PER_ENVELOPE,
  MAX_ENVELOPE_BYTES,
  MJKSIG_MAGIC,
  MJKSIG_MAGIC_LEN,
  MJKSIG_HEADER_LEN,
  MJKSIG_VERSION,
  MJKSIG_CBOR_VERSION,
  MJKSIG_MEDIA_TYPE,
} from "../../core/constants.js";
import { decodeDeterministicCBOR, encodeDeterministicCBOR } from "../../core/cbor/deterministic.js";
import { isDenseDataArray, isPlainDataRecord } from "../../core/security/untrusted-input.js";
import {
  evaluateSignerTrust,
  evaluateSignerTrustWithTrustedTime,
} from "../../core/trust/evaluate.js";
import type { TrustEvaluationContext, TrustPurpose, TrustedSignerResolution } from "../../core/trust/types.js";
import { SignatureValidator } from "../../core/signature/validator.js";
import { resolveSignatureAlgorithms } from "../../core/signature/index.js";
import { MajikSignatureRecordV3 } from "./signature.js";
import type {
  EnvelopePolicyV3,
  EnvelopePolicyOptionsV3,
  EnvelopeQuorumV3,
  EnvelopeSealV3,
  ExpectedSignerV3,
  EnvelopeVerificationV3,
  MajikSignatureV3JSON,
  MultiSigEnvelopeV3JSON,
  PolicyEvaluationV3,
  PolicyIntegrityV3,
  SealVerificationV3,
  VerifyEnvelopeOptionsV3,
} from "./types.js";

const ENVELOPE_TOKEN = Symbol("Majik Signature V3 envelope");
const SEAL_CONTENT_TYPE = "application/vnd.majikah.envelope-seal.v3";

function isRecord(value: unknown): value is Record<string, unknown> {
  return isPlainDataRecord(value);
}

function compareText(a: string, b: string): number {
  return a < b ? -1 : a > b ? 1 : 0;
}

function assertExactKeys(value: Record<string, unknown>, allowed: readonly string[], field: string): void {
  const keys = new Set(allowed);
  const unexpected = Object.keys(value).filter((key) => !keys.has(key));
  if (unexpected.length > 0) {
    throw new TypeError(`${field} contains unsupported field(s): ${unexpected.join(", ")}`);
  }
}

function canonicalFingerprint(value: unknown, field: string): string {
  if (typeof value !== "string" || value.length !== 44) {
    throw new TypeError(`${field} must be a canonical Base64 32-byte fingerprint`);
  }
  const bytes = Uint8Array.from(atob(value), (character) => character.charCodeAt(0));
  if (bytes.byteLength !== 32 || btoa(String.fromCharCode(...bytes)) !== value) {
    throw new TypeError(`${field} must be a canonical Base64 32-byte fingerprint`);
  }
  return value;
}

function canonicalSigner(input: unknown, index: number): ExpectedSignerV3 {
  if (!isRecord(input) || typeof input.signerId !== "string" ||
      !isDenseDataArray(input.keys, 32) || input.keys.length === 0) {
    throw new TypeError(`policy.signers.allowedSigners[${index}] is malformed`);
  }
  /** Performs the assert exact keys operation for this V3 implementation. */
  assertExactKeys(input, ["signerId", "keys"], `allowedSigners[${index}]`);
  const signerId = canonicalFingerprint(input.signerId, `allowedSigners[${index}].signerId`);
  const keys = input.keys.map((entry, keyIndex) => {
    if (!isRecord(entry) || typeof entry.id !== "string" || typeof entry.publicKey !== "string") {
      throw new TypeError(`allowedSigners[${index}].keys[${keyIndex}] is malformed`);
    }
    assertExactKeys(entry, ["id", "publicKey"], `allowedSigners[${index}].keys[${keyIndex}]`);
    SignatureValidator.validatePublicKey(entry.id, entry.publicKey, `allowedSigners[${index}].keys[${keyIndex}].publicKey`);
    return { id: entry.id as KeyId, publicKey: entry.publicKey };
  }).sort((a, b) => compareText(a.id, b.id));
  if (new Set(keys.map((entry) => entry.id)).size !== keys.length) {
    throw new TypeError(`allowedSigners[${index}] contains duplicate KeyIds`);
  }
  return { signerId, keys };
}

function canonicalPolicy(input: unknown): EnvelopePolicyV3 {
  if (!isRecord(input) || input.version !== 3 ||
      typeof input.issuerSignerId !== "string" ||
      !isRecord(input.signers) || !isRecord(input.algorithms) ||
      !isDenseDataArray(input.issuerAlgorithms, 32) || input.issuerAlgorithms.length === 0) {
    throw new TypeError("V3 envelope policy is malformed");
  }
  assertExactKeys(input, ["version", "issuerSignerId", "issuerAlgorithms", "signers", "algorithms", "requiredSigners", "quorum"], "V3 policy");
  assertExactKeys(input.signers, input.signers.mode === "allowlist" ? ["mode", "allowedSigners"] : ["mode"], "V3 policy.signers");
  assertExactKeys(input.algorithms, input.algorithms.mode === "allowlist" ? ["mode", "allowedAlgorithms"] : ["mode"], "V3 policy.algorithms");
  const issuerSignerId = canonicalFingerprint(input.issuerSignerId, "policy.issuerSignerId");
  const issuerAlgorithms = (input.issuerAlgorithms as unknown[])
    .map((entry) => {
      if (typeof entry !== "string" || entry.length === 0 || entry.length > 64) {
        throw new TypeError("policy.issuerAlgorithms contains an invalid KeyId");
      }
      return entry as KeyId;
    }).sort(compareText);
  if (new Set(issuerAlgorithms).size !== issuerAlgorithms.length) {
    throw new TypeError("policy.issuerAlgorithms must be unique");
  }
  /** Performs the resolve signature algorithms operation for this V3 implementation. */
  resolveSignatureAlgorithms(issuerAlgorithms);

  let signers: EnvelopePolicyV3["signers"];
  if (input.signers.mode === "open") {
    signers = { mode: "open" };
  } else if (input.signers.mode === "allowlist" &&
      isDenseDataArray(input.signers.allowedSigners, MAX_ALLOWLIST_ENTRIES) &&
      input.signers.allowedSigners.length > 0) {
    const allowedSigners = input.signers.allowedSigners.map(canonicalSigner)
      .sort((a, b) => compareText(a.signerId, b.signerId));
    if (new Set(allowedSigners.map((entry) => entry.signerId)).size !== allowedSigners.length) {
      throw new TypeError("policy.signers.allowedSigners must not contain duplicate signer IDs");
    }
    signers = { mode: "allowlist", allowedSigners };
  } else {
    throw new TypeError("policy.signers must be open or a non-empty allowlist");
  }

  let algorithms: EnvelopePolicyV3["algorithms"];
  if (input.algorithms.mode === "open" || input.algorithms.mode === "issuer") {
    algorithms = { mode: input.algorithms.mode };
  } else if (input.algorithms.mode === "allowlist" &&
      isDenseDataArray(input.algorithms.allowedAlgorithms, 32) &&
      input.algorithms.allowedAlgorithms.length > 0 &&
      input.algorithms.allowedAlgorithms.every((entry) =>
        typeof entry === "string" && entry.length > 0 && entry.length <= 64,
      )) {
    const allowedAlgorithms = [...input.algorithms.allowedAlgorithms] as KeyId[];
    allowedAlgorithms.sort(compareText);
    if (new Set(allowedAlgorithms).size !== allowedAlgorithms.length) {
      throw new TypeError("policy.algorithms.allowedAlgorithms must be unique");
    }
    resolveSignatureAlgorithms(allowedAlgorithms);
    if (issuerAlgorithms.some((id) => !allowedAlgorithms.includes(id))) {
      throw new TypeError("The issuer algorithm set must be included in the committed algorithm allowlist");
    }
    algorithms = { mode: "allowlist", allowedAlgorithms };
  } else {
    throw new TypeError("policy.algorithms is malformed");
  }

  let requiredSigners: string[] | undefined;
  if (input.requiredSigners !== undefined) {
    if (!isDenseDataArray(input.requiredSigners, MAX_ALLOWLIST_ENTRIES)) {
      throw new TypeError("policy.requiredSigners must be a bounded dense array");
    }
    requiredSigners = input.requiredSigners.map((entry, index) =>
      canonicalFingerprint(entry, `policy.requiredSigners[${index}]`),
    ).sort(compareText);
    if (new Set(requiredSigners).size !== requiredSigners.length) {
      throw new TypeError("policy.requiredSigners must be unique");
    }
    if (signers.mode === "allowlist" &&
        requiredSigners.some((id) => !signers.allowedSigners.some((entry) => entry.signerId === id))) {
      throw new TypeError("Every required signer must exist in the committed signer allowlist");
    }
  }

  let quorum: EnvelopeQuorumV3 | undefined;
  if (input.quorum !== undefined) {
    if (!isRecord(input.quorum) ||
        !Number.isSafeInteger(input.quorum.minimumSigners) ||
        (input.quorum.minimumSigners as number) < 1 ||
        (input.quorum.minimumSigners as number) > MAX_ALLOWLIST_ENTRIES) {
      throw new TypeError("policy.quorum.minimumSigners must be a positive bounded integer");
    }
    assertExactKeys(input.quorum, ["minimumSigners"], "V3 policy.quorum");
    const minimumSigners = input.quorum.minimumSigners as number;
    if (signers.mode === "allowlist" && minimumSigners > signers.allowedSigners.length) {
      throw new TypeError("policy quorum cannot exceed the committed signer allowlist size");
    }
    quorum = { minimumSigners };
  }

  if (signers.mode === "allowlist" &&
      !signers.allowedSigners.some((entry) => entry.signerId === issuerSignerId)) {
    throw new TypeError("The policy issuer must be present in the signer allowlist");
  }
  return {
    version: 3,
    issuerSignerId,
    issuerAlgorithms,
    signers,
    algorithms,
    ...(requiredSigners !== undefined ? { requiredSigners } : {}),
    ...(quorum !== undefined ? { quorum } : {}),
  };
}

function policyHash(policy: EnvelopePolicyV3, algorithm: HashAlgorithmId): MajikHash {
  return MajikHash.digest(buildEnvelopePolicyPayloadV3(policy), algorithm);
}

function unionIds(values: readonly string[]): string[] {
  return [...new Set(values)].sort(compareText);
}

function expectedSigner(record: MajikSignatureV3JSON): ExpectedSignerV3 {
  return {
    signerId: record.signerId,
    keys: record.keys.map((entry) => ({ ...entry })),
  };
}

function matchesSigner(record: MajikSignatureV3JSON, expected: ExpectedSignerV3): boolean {
  try {
    const normalized = canonicalSigner(expected, 0);
    if (record.signerId !== normalized.signerId || normalized.keys.length !== record.keys.length) return false;
    const map = new Map(normalized.keys.map((entry) => [entry.id, entry.publicKey]));
    return record.keys.every((entry) => map.get(entry.id) === entry.publicKey);
  } catch {
    return false;
  }
}

function trustedResolutionFromExpected(
  expected: ExpectedSignerV3,
  purpose: TrustPurpose,
): TrustedSignerResolution {
  return {
    signerId: expected.signerId,
    identityStatus: "trusted",
    authorizedPurposes: [purpose],
    keys: expected.keys.map((entry) => ({
      ...entry,
      status: "active" as const,
    })),
    sourceId: "explicit-expected-signer",
  };
}

function envelopeSnapshot(policy: EnvelopePolicyV3, signatures: readonly MajikSignatureRecordV3[]): MultiSigEnvelopeV3JSON {
  const algorithms = unionIds(signatures.flatMap((entry) => entry.algorithms)) as KeyId[];
  return {
    version: 3,
    alg: algorithms,
    policy,
    signatures: signatures.map((entry) => entry.toJSON()),
  };
}

/** Public V3 implementation responsible for majik signature envelope v3 operations. */
export class MajikSignatureEnvelopeV3 implements MajikSignatureEnvelopeContract<3, MajikSignatureRecordV3, unknown> {
  readonly #policy: EnvelopePolicyV3;
  readonly #signatures: readonly MajikSignatureRecordV3[];
  readonly #seal?: EnvelopeSealV3;

  private constructor(
    data: { policy: EnvelopePolicyV3; signatures: readonly MajikSignatureRecordV3[]; seal?: EnvelopeSealV3 },
    token: typeof ENVELOPE_TOKEN,
  ) {
    if (token !== ENVELOPE_TOKEN) throw new TypeError("Use empty() or fromJSON() to create V3 envelopes");
    this.#policy = canonicalPolicy(data.policy);
    this.#signatures = Object.freeze([...data.signatures]);
    this.#seal = data.seal ? Object.freeze({
      ...data.seal,
      snapshotHash: { ...data.seal.snapshotHash },
      signature: MajikSignatureRecordV3.fromJSON(data.seal.signature).toJSON(),
    }) : undefined;
    Object.freeze(this);
  }

  /** Returns the protocol version represented by this object. */
  get version(): 3 { return 3; }
  /** Performs the policy operation for this V3 implementation. */
  get policy(): EnvelopePolicyV3 { return canonicalPolicy(this.#policy); }
  /** Returns the signatures recorded by this V3 object. */
  get signatures(): readonly MajikSignatureRecordV3[] { return this.#signatures; }
  /** Performs the seal operation for this V3 implementation. */
  get seal(): EnvelopeSealV3 | undefined {
    return this.#seal ? {
      ...this.#seal,
      snapshotHash: { ...this.#seal.snapshotHash },
      signature: { ...this.#seal.signature },
    } : undefined;
  }
  /** Returns the alg recorded by this V3 object. */
  get alg(): readonly KeyId[] {
    return unionIds(this.#signatures.flatMap((entry) => entry.algorithms)) as KeyId[];
  }
  /** Reports whether the file carries a historical V2 seal. */
  get isSealed(): boolean { return this.#seal !== undefined; }
  /** Reports whether every V3 signature is linked to its immediate predecessor by a signer-authenticated hash. */
  get hasAuthenticatedSigningOrder(): boolean {
    if (this.#signatures.length === 0 || this.#signatures[0]!.previousSignatureHash !== undefined) return false;
    for (let index = 1; index < this.#signatures.length; index += 1) {
      const previous = this.#signatures[index - 1]!;
      const current = this.#signatures[index]!;
      if (!current.previousSignatureHash ||
          !current.previousSignatureHash.equals(MajikSignatureRecordV3.hashForChain(previous))) {
        return false;
      }
    }
    return true;
  }

  /** Creates an empty V3 envelope with the supplied issuer policy. */
  static empty(options: EnvelopePolicyOptionsV3, issuerSignerId: MajikKeyFingerprint,
    issuerAlgorithms: readonly KeyId[]): MajikSignatureEnvelopeV3 {
    const policy = canonicalPolicy({
      version: 3,
      issuerSignerId,
      issuerAlgorithms: [...issuerAlgorithms],
      signers: options.signers,
      algorithms: options.algorithms,
      ...(options.requiredSigners !== undefined ? { requiredSigners: options.requiredSigners } : {}),
      ...(options.quorum !== undefined ? { quorum: options.quorum } : {}),
    });
    return new MajikSignatureEnvelopeV3({ policy, signatures: [] }, ENVELOPE_TOKEN);
  }

  /** Computes the canonical hash of an issuer-authenticated V3 envelope policy. */
  static hashPolicy(policy: EnvelopePolicyV3, algorithm: HashAlgorithmId = HASH_ALGORITHM_ID.SHA_256): MajikHash {
    return policyHash(canonicalPolicy(policy), algorithm);
  }

  /** Checks that a signer has the keys and algorithms required by the envelope policy. */
  assertCanSign(signer: ExpectedSignerV3, algorithms: readonly KeyId[]): void {
    // This method validates authorization, not mutability. Sealed envelopes
    // must remain parseable so verification can inspect their committed signers.
    const policy = this.#policy;
    const normalized = canonicalSigner(signer, 0);
    if (policy.signers.mode === "allowlist" &&
        !policy.signers.allowedSigners.some((entry) =>
          entry.signerId === normalized.signerId &&
          entry.keys.length === normalized.keys.length &&
          entry.keys.every((key) => normalized.keys.some((candidate) =>
            candidate.id === key.id && candidate.publicKey === key.publicKey,
          )),
        )) {
      throw new TypeError("Signer public keys are not authorized by the V3 envelope policy");
    }
    const sorted = [...algorithms].sort(compareText);
    if (sorted.length === 0 || new Set(sorted).size !== sorted.length) {
      throw new TypeError("Signer algorithm set must be non-empty and unique");
    }
    if (policy.algorithms.mode === "issuer" &&
        sorted.some((id, index) => id !== policy.issuerAlgorithms[index]) ||
        policy.algorithms.mode === "issuer" && sorted.length !== policy.issuerAlgorithms.length) {
      throw new TypeError("Signer must use the exact algorithm set committed by the V3 policy issuer");
    }
    if (policy.algorithms.mode === "allowlist") {
      const allowedAlgorithms = policy.algorithms.allowedAlgorithms;
      if (sorted.some((id) => !allowedAlgorithms.includes(id))) {
        throw new TypeError("Signer selected an algorithm outside the V3 policy allowlist");
      }
    }
  }

  /** Creates the policy commitment used by V3 signature records. */
  createPolicyHash(algorithm: HashAlgorithmId = HASH_ALGORITHM_ID.SHA_256): MajikHash {
    return policyHash(this.#policy, algorithm);
  }

  /** Returns a new V3 envelope with the supplied signature record added. */
  withSignature(signatureInput: MajikSignatureRecordV3 | MajikSignatureV3JSON): MajikSignatureEnvelopeV3 {
    if (this.isSealed) throw new TypeError("A sealed V3 envelope cannot accept additional signatures");
    if (this.#signatures.length > 1 && !this.hasAuthenticatedSigningOrder) {
      throw new TypeError("Cannot extend a legacy V3 envelope with multiple signatures that lack an authenticated predecessor chain; preserve it as historical evidence and start a new envelope");
    }
    const signature = MajikSignatureRecordV3.fromJSON(signatureInput);
    if (this.#signatures.some((entry) => entry.signerId === signature.signerId)) {
      throw new TypeError("A V3 envelope cannot contain duplicate signer identities");
    }
    this.assertCanSign(expectedSigner(signature.toJSON()), signature.algorithms);
    if (this.#signatures.length === 0) {
      if (signature.previousSignatureHash !== undefined) {
        throw new TypeError("The issuer first V3 signature must not contain a previousSignatureHash");
      }
    } else {
      const previous = this.#signatures[this.#signatures.length - 1]!;
      const expectedPreviousHash = MajikSignatureRecordV3.hashForChain(previous);
      if (!signature.previousSignatureHash ||
          !signature.previousSignatureHash.equals(expectedPreviousHash)) {
        throw new TypeError("V3 co-signature does not commit to the immediately preceding signature record");
      }
    }
    const expected = this.createPolicyHash(signature.policyHash.alg);
    if (!signature.policyHash.equals(expected)) {
      throw new TypeError("Every V3 signer must authenticate the same committed envelope policy hash");
    }
    if (this.#signatures.length === 0) {
      if (signature.signerId !== this.#policy.issuerSignerId) {
        throw new TypeError("Only the recorded issuer may create the first V3 envelope signature");
      }
      if (signature.algorithms.length !== this.#policy.issuerAlgorithms.length ||
          signature.algorithms.some((id, index) => id !== this.#policy.issuerAlgorithms[index])) {
        throw new TypeError("Issuer signature algorithm set does not match the V3 policy");
      }
    } else if (signature.signerId === this.#policy.issuerSignerId) {
      throw new TypeError("The V3 policy issuer may only sign once");
    }
    return new MajikSignatureEnvelopeV3({
      policy: this.#policy,
      signatures: [...this.#signatures, signature],
    }, ENVELOPE_TOKEN);
  }

  /** Checks that the V3 envelope policy matches its committed policy hash. */
  verifyPolicyIntegrity(): PolicyIntegrityV3 {
    const issuer = this.#signatures.find((entry) => entry.signerId === this.#policy.issuerSignerId);
    if (this.#signatures.length === 0) {
      return { valid: true, issuerSignerId: this.#policy.issuerSignerId };
    }
    if (!issuer) {
      return { valid: false, issuerSignerId: this.#policy.issuerSignerId,
        reason: "The policy issuer's V3 signature is missing" };
    }
    if (this.#signatures[0]?.signerId !== this.#policy.issuerSignerId) {
      return { valid: false, issuerSignerId: this.#policy.issuerSignerId,
        reason: "The policy issuer's V3 signature must be the first record in the envelope" };
    }
    if (issuer.algorithms.length !== this.#policy.issuerAlgorithms.length ||
        issuer.algorithms.some((id, index) => id !== this.#policy.issuerAlgorithms[index])) {
      return { valid: false, issuerSignerId: this.#policy.issuerSignerId,
        reason: "The issuer signature algorithm set does not match the committed policy" };
    }
    const commitments = this.#signatures.map((entry) => entry.policyHash);
    const first = commitments[0];
    if (commitments.some((entry) => !entry.equals(first))) {
      return { valid: false, issuerSignerId: this.#policy.issuerSignerId,
        reason: "V3 co-signers do not share one policy commitment" };
    }
    const expected = policyHash(this.#policy, first.alg);
    if (!expected.equals(first)) {
      return { valid: false, policyHash: first.toJSON(), issuerSignerId: this.#policy.issuerSignerId,
        reason: "V3 policy hash does not match the canonical issuer policy" };
    }
    return { valid: true, policyHash: first.toJSON(), issuerSignerId: this.#policy.issuerSignerId };
  }

  /** Evaluates required signers and quorum rules for the signatures in this envelope. */
  evaluatePolicyRequirements(
    verifiedSignerIds: readonly string[],
    trustedSignerIds: readonly string[],
    options: { requiredSigners?: readonly string[]; quorum?: EnvelopeQuorumV3 } = {},
  ): PolicyEvaluationV3 {
    const required = unionIds([
      ...(this.#policy.requiredSigners ?? []),
      ...(options.requiredSigners ?? []),
    ]);
    const verified = new Set(verifiedSignerIds);
    const trusted = new Set(trustedSignerIds);
    if ([...trusted].some((id) => !verified.has(id))) {
      throw new TypeError("trustedSignerIds must be a subset of verifiedSignerIds");
    }
    const minimumSigners = Math.max(
      this.#policy.quorum?.minimumSigners ?? 0,
      options.quorum?.minimumSigners ?? 0,
    ) || undefined;
    const missingRequiredSigners = required.filter((id) => !verified.has(id));
    const missingTrustedRequiredSigners = required.filter((id) => !trusted.has(id));
    const quorumSatisfied = minimumSigners === undefined || verified.size >= minimumSigners;
    const trustedQuorumSatisfied = minimumSigners === undefined || trusted.size >= minimumSigners;
    const satisfied = missingRequiredSigners.length === 0 && quorumSatisfied;
    const trustedSatisfied = missingTrustedRequiredSigners.length === 0 && trustedQuorumSatisfied;
    return {
      satisfied,
      trustedSatisfied,
      requiredSigners: required,
      missingRequiredSigners,
      missingTrustedRequiredSigners,
      ...(minimumSigners !== undefined ? { minimumSigners } : {}),
      verifiedSignerCount: verified.size,
      trustedSignerCount: trusted.size,
      quorumSatisfied,
      trustedQuorumSatisfied,
      ...(!satisfied ? { reason: [
        missingRequiredSigners.length ? "One or more required V3 signers are missing" : undefined,
        !quorumSatisfied ? `V3 signer quorum of ${minimumSigners} is not met` : undefined,
      ].filter(Boolean).join("; ") } : {}),
      ...(!trustedSatisfied ? { trustedReason: [
        missingTrustedRequiredSigners.length ? "One or more required V3 signers are not trusted" : undefined,
        !trustedQuorumSatisfied ? `Trusted V3 signer quorum of ${minimumSigners} is not met` : undefined,
      ].filter(Boolean).join("; ") } : {}),
    };
  }

  /**
   * Attach a V3 timestamp token to one existing signer record without changing
   * the signed envelope policy. TSA attachment changes the envelope snapshot,
   * so it must occur before the envelope is sealed.
   */
  async withTSA(
    signerId: MajikKeyFingerprint,
    token: import("./types.js").MajikTimestampV3,
    options: import("./types.js").TSAVerificationOptionsV3 = {},
  ): Promise<MajikSignatureEnvelopeV3> {
    if (this.isSealed) throw new TypeError("A sealed V3 envelope cannot be modified to attach a timestamp");
    const index = this.#signatures.findIndex((entry) => entry.signerId === signerId);
    if (index < 0) throw new TypeError("The requested V3 TSA signer does not exist in this envelope");
    const updated = await this.#signatures[index].withTSA(token, options);
    const signatures = this.#signatures.map((entry, current) => current === index ? updated : entry);
    return new MajikSignatureEnvelopeV3({
      policy: this.#policy,
      signatures,
    }, ENVELOPE_TOKEN);
  }

  /** Returns a new V3 envelope with an authenticated snapshot seal attached. */
  async withSeal(
    key: MajikKey,
    options: {
      timestamp?: string;
      hashAlgorithm?: HashAlgorithmId;
      algorithmPolicyProvider?: import("../../core/algorithm-policy/types.js").SignatureAlgorithmPolicyProvider;
    } = {},
  ): Promise<MajikSignatureEnvelopeV3> {
    if (this.isSealed) throw new TypeError("V3 envelope is already sealed");
    const signer = this.#signatures.find((entry) => entry.signerId === key.fingerprint);
    if (!signer) throw new TypeError("The V3 sealer must be one of the envelope's signed participants");
    const expectedSigner = MajikSignatureRecordV3.expectedSignerFromKey(key, signer.algorithms);
    if (!matchesSigner(signer.toJSON(), expectedSigner)) {
      throw new TypeError("Sealer key does not match the participant's signed public keys");
    }
    const timestamp = options.timestamp ?? new Date().toISOString();
    if (!Number.isFinite(Date.parse(timestamp)) || new Date(Date.parse(timestamp)).toISOString() !== timestamp) {
      throw new TypeError("seal.timestamp must be a canonical ISO 8601 timestamp");
    }
    const snapshot = envelopeSnapshot(this.#policy, this.#signatures);
    const snapshotHash = MajikHash.digest(
      buildEnvelopeSnapshotPayloadV3(snapshot),
      options.hashAlgorithm ?? HASH_ALGORITHM_ID.SHA3_512,
    );
    const unsignedSealPayload = buildEnvelopeSealPayloadV3({
      snapshotHash: snapshotHash.toJSON(),
      timestamp,
      sealedBy: key.fingerprint,
      policyHash: signer.policyHash.toJSON(),
    });
    const sealSignature = await MajikSignatureRecordV3.sign(unsignedSealPayload, key, {
      algorithms: signer.algorithms,
      hashAlgorithm: options.hashAlgorithm ?? HASH_ALGORITHM_ID.SHA_256,
      policyHash: signer.policyHash,
      timestamp,
      contentType: SEAL_CONTENT_TYPE,
      ...(options.algorithmPolicyProvider ? { algorithmPolicyProvider: options.algorithmPolicyProvider } : {}),
    });
    const seal: EnvelopeSealV3 = {
      version: 3,
      timestamp,
      sealedBy: key.fingerprint,
      snapshotHash: snapshotHash.toJSON(),
      signature: sealSignature.toJSON(),
    };
    return new MajikSignatureEnvelopeV3({
      policy: this.#policy,
      signatures: this.#signatures,
      seal,
    }, ENVELOPE_TOKEN);
  }

  /** Verifies the authenticated snapshot seal attached to this envelope. */
  async verifySeal(
    expectedSealer?: ExpectedSignerV3,
    options: import("./types.js").VerifyOptionsV3 = {},
  ): Promise<SealVerificationV3> {
    if (!this.#seal) return {
      valid: false, cryptographicallyValid: false, trusted: false,
      reason: "V3 envelope is not sealed",
    };
    const snapshot = envelopeSnapshot(this.#policy, this.#signatures);
    const computed = MajikHash.digest(
      buildEnvelopeSnapshotPayloadV3(snapshot),
      MajikHash.fromJSON(this.#seal.snapshotHash).alg,
    );
    if (!computed.equals(MajikHash.fromJSON(this.#seal.snapshotHash))) {
      return {
        valid: false, cryptographicallyValid: false, trusted: false,
        sealedBy: this.#seal.sealedBy,
        timestamp: this.#seal.timestamp,
        snapshotHash: this.#seal.snapshotHash,
        reason: "V3 seal snapshot hash does not match the canonical envelope state",
      };
    }
    const participant = this.#signatures.find((entry) => entry.signerId === this.#seal!.sealedBy);
    if (!participant || this.#seal.signature.signerId !== this.#seal.sealedBy ||
        this.#seal.signature.timestamp !== this.#seal.timestamp ||
        this.#seal.signature.contentType !== SEAL_CONTENT_TYPE ||
        !participant.policyHash.equals(MajikHash.fromJSON(this.#seal.signature.policyHash))) {
      return {
        valid: false, cryptographicallyValid: false, trusted: false,
        sealedBy: this.#seal.sealedBy,
        timestamp: this.#seal.timestamp,
        snapshotHash: this.#seal.snapshotHash,
        reason: "V3 sealer is not an authenticated envelope participant",
      };
    }
    // Cryptographic integrity is checked with the envelope's participant key.
    // Caller trust is evaluated separately against expectedSealer.
    const expected = expectedSigner(participant.toJSON());
    const payload = buildEnvelopeSealPayloadV3({
      snapshotHash: this.#seal.snapshotHash,
      timestamp: this.#seal.timestamp,
      sealedBy: this.#seal.sealedBy,
      policyHash: participant.policyHash.toJSON(),
    });
    const verified = await MajikSignatureRecordV3.verify(
      payload,
      this.#seal.signature,
      expected,
      options,
    );
    const trusted = expectedSealer !== undefined &&
      matchesSigner(this.#seal.signature, expectedSealer);
    return {
      valid: verified.valid && (expectedSealer === undefined || trusted),
      cryptographicallyValid: verified.valid,
      trusted,
      sealedBy: this.#seal.sealedBy,
      timestamp: this.#seal.timestamp,
      snapshotHash: this.#seal.snapshotHash,
      ...(!verified.valid ? { reason: verified.reason ?? "V3 sealer signature is invalid" } : {}),
      ...(expectedSealer !== undefined && !trusted ? { reason: "V3 sealer does not match the caller-trusted sealer" } : {}),
    };
  }

  /** Verifies the  using the supplied V3 verification requirements. */
  async verify(options: VerifyEnvelopeOptionsV3 = {}): Promise<EnvelopeVerificationV3> {
    const verificationDate = options.now ?? new Date();
    const verificationTime = verificationDate.toISOString();
    const trustContext: TrustEvaluationContext = { verificationTime };
    const policyIntegrity = this.verifyPolicyIntegrity();
    const pinnedPolicyHash = options.expectedPolicyHash !== undefined
      ? MajikHash.fromJSON(options.expectedPolicyHash)
      : undefined;
    const expectedPolicyHashMatches = pinnedPolicyHash === undefined ||
      this.createPolicyHash(pinnedPolicyHash.alg).equals(pinnedPolicyHash);
    const trusted = new Map((options.expectedSigners ?? []).map((entry) => [entry.signerId, entry]));
    if (trusted.size !== (options.expectedSigners ?? []).length) {
      throw new TypeError("expectedSigners must not contain duplicate signer identities");
    }
    const results: EnvelopeVerificationV3["results"] = [];
    for (const signature of this.#signatures) {
      const expected = trusted.get(signature.signerId);
      // Resolve trust separately from cryptographic verification. Embedded keys
      // are used only to verify the signature bytes; they never create trust.
      const resolution = expected !== undefined
        ? trustedResolutionFromExpected(expected, "signer")
        : options.trustProvider
        ? await options.trustProvider.resolveSigner({
            signerId: signature.signerId,
            purpose: "signer",
            algorithms: signature.algorithms,
            signedAt: signature.timestamp,
            verificationTime,
          })
        : undefined;
      const timestampVerification = signature.hasTSA
        ? await signature.verifyTSA({
            ...(options.expectedTsa ? { expectedTsa: options.expectedTsa } : {}),
            ...(options.trustProvider ? { trustProvider: options.trustProvider } : {}),
            ...(options.algorithmPolicyProvider ? { algorithmPolicyProvider: options.algorithmPolicyProvider } : {}),
            now: verificationDate,
            ...(options.maxTimestampAgeMs !== undefined ? { maxAgeMs: options.maxTimestampAgeMs } : {}),
            ...(options.maxTimestampFutureSkewMs !== undefined
              ? { maxFutureSkewMs: options.maxTimestampFutureSkewMs }
              : {}),
          })
        : undefined;
      const tsaScope = signature.tsa?.payload.digest.scope;
      const trustedTime = timestampVerification?.valid &&
        timestampVerification.trusted &&
        tsaScope === "signature"
        ? timestampVerification.timestamp
        : undefined;
      const signatureTrustContext: TrustEvaluationContext = {
        ...trustContext,
        signedAt: signature.timestamp,
      };
      const trustEvaluation = trustedTime
        ? evaluateSignerTrustWithTrustedTime(
            signature.toJSON(), resolution, "signer", signatureTrustContext, trustedTime,
          )
        : evaluateSignerTrust(
            signature.toJSON(), resolution, "signer", signatureTrustContext,
          );
      const signer = expectedSigner(signature.toJSON());
      const policyHash = signature.policyHash;
      const recordVerification = options.content !== undefined
        ? await MajikSignatureRecordV3.verify(
            options.content,
            signature,
            signer,
            {
              now: verificationDate,
              ...(options.algorithmPolicyProvider ? { algorithmPolicyProvider: options.algorithmPolicyProvider } : {}),
            },
          )
        : await MajikSignatureRecordV3.verifyHash(
            signature.contentHash,
            signature,
            signer,
            {
              now: verificationDate,
              ...(options.algorithmPolicyProvider ? { algorithmPolicyProvider: options.algorithmPolicyProvider } : {}),
            },
          );
      const trustedIdentity = trustEvaluation.status === "trusted";
      results.push({
        verification: recordVerification,
        trusted: trustedIdentity,
        keySource: trustedIdentity ? "caller" : "embedded",
        trustEvaluation,
        ...(timestampVerification ? { timestamp: timestampVerification } : {}),
      });
      // Keep the policy hash binding in the envelope result even when signature bytes verify.
      if (!policyHash.equals(this.createPolicyHash(policyHash.alg))) {
        throw new TypeError("Signature policy commitment mismatch");
      }
    }

    const verifiedSignerIds = results.filter((entry) => entry.verification.valid).map((entry) => entry.verification.signerId!);
    const trustedSignerIds = results.filter((entry) => entry.verification.valid && entry.trusted).map((entry) => entry.verification.signerId!);
    const policyEvaluation = this.evaluatePolicyRequirements(
      verifiedSignerIds,
      trustedSignerIds,
      {
        ...(options.requiredSigners !== undefined ? { requiredSigners: options.requiredSigners } : {}),
        ...(options.quorum !== undefined ? { quorum: options.quorum } : {}),
      },
    );
    let sealIntegrity: SealVerificationV3 | { valid: true; cryptographicallyValid: true; trusted: true };
    if (this.#seal) {
      const sealerResolution = options.expectedSealer !== undefined
        ? trustedResolutionFromExpected(options.expectedSealer, "sealer")
        : options.trustProvider
        ? await options.trustProvider.resolveSigner({
            signerId: this.#seal.sealedBy,
            purpose: "sealer",
            algorithms: this.#seal.signature.signatures.map((entry) => entry.alg),
            signedAt: this.#seal.timestamp,
            verificationTime,
          })
        : undefined;
      const sealerTrustContext: TrustEvaluationContext = {
        ...trustContext,
        signedAt: this.#seal.timestamp,
      };
      const sealerTrustEvaluation = evaluateSignerTrust(
        this.#seal.signature,
        sealerResolution,
        "sealer",
        sealerTrustContext,
      );
      const expectedSealer = options.expectedSealer ??
        (sealerTrustEvaluation.status === "trusted" && sealerResolution
          ? {
              signerId: sealerResolution.signerId,
              keys: sealerResolution.keys.map(({ id, publicKey }) => ({ id, publicKey })),
            }
          : undefined);
      const verifiedSeal = await this.verifySeal(expectedSealer, {
        now: verificationDate,
        ...(options.algorithmPolicyProvider ? { algorithmPolicyProvider: options.algorithmPolicyProvider } : {}),
      });
      sealIntegrity = { ...verifiedSeal, trustEvaluation: sealerTrustEvaluation };
    } else if (options.requireSealed || options.requireTrustedSealer || options.expectedSealer !== undefined) {
      sealIntegrity = {
        valid: false,
        cryptographicallyValid: false,
        trusted: false,
        reason: "V3 envelope is not sealed",
      };
    } else {
      sealIntegrity = { valid: true, cryptographicallyValid: true, trusted: true };
    }
    const timestampResults = results.flatMap((entry) =>
      entry.timestamp ? [entry.timestamp] : [],
    );
    const timestampCount = timestampResults.length;
    const trustedTimestampCount = results.filter((entry) =>
      entry.timestamp?.valid &&
      entry.timestamp.trusted &&
      entry.timestamp.digest?.scope === "signature",
    ).length;
    const timestampTrustSatisfied = timestampCount > 0 &&
      trustedTimestampCount === timestampCount;
    const timestampCryptographicallyValid = results.every((entry) =>
      !entry.timestamp ||
      (entry.timestamp.valid && entry.timestamp.cryptographicallyValid && entry.timestamp.fresh),
    );
    const timestampRequirementSatisfied = !options.requireTrustedTimestamps ||
      (results.length > 0 && results.every((entry) =>
        entry.timestamp?.valid &&
        entry.timestamp.trusted &&
        entry.timestamp.digest?.scope === "signature",
      ));
    // Legacy V3 envelopes without predecessor commitments retain their
    // historical verification semantics. Once a record uses the new chain
    // field, however, the entire predecessor chain is mandatory and any
    // reordered, removed, or substituted record fails ordinary verification.
    const hasSigningOrderCommitments = this.#signatures.some(
      (entry) => entry.previousSignatureHash !== undefined,
    );
    const signingOrderIntegrity = hasSigningOrderCommitments
      ? this.hasAuthenticatedSigningOrder
      : undefined;
    const signingOrderIntegrityValid = signingOrderIntegrity !== false;
    const cryptographicallyValid = this.#signatures.length > 0 &&
      policyIntegrity.valid &&
      signingOrderIntegrityValid &&
      results.every((entry) => entry.verification.valid) &&
      timestampCryptographicallyValid &&
      sealIntegrity.cryptographicallyValid;
    // Embedded keys are an explicit compatibility choice, never an implicit
    // trust source. A caller may opt in through allowEmbeddedSigners or by
    // explicitly setting requireTrustedSigners:false.
    const requireTrustedSigners = options.requireTrustedSigners ??
      (options.allowEmbeddedSigners !== true);
    const trustedValid = !requireTrustedSigners ||
      results.every((entry) => entry.verification.valid && entry.trusted);
    // Required identities and quorum are identity-policy constraints. They
    // must be satisfied by caller-trusted fingerprints, not merely by
    // signatures that verify against their own embedded keys.
    const trustedPolicyValid = policyEvaluation.trustedSatisfied;
    const sealTrusted = !options.requireTrustedSealer || sealIntegrity.trusted;
    const valid = cryptographicallyValid && policyIntegrity.valid && expectedPolicyHashMatches && policyEvaluation.satisfied &&
      trustedPolicyValid && trustedValid && sealTrusted && timestampRequirementSatisfied &&
      (!this.#seal || sealIntegrity.valid) &&
      (!(options.requireSealed || options.requireTrustedSealer || options.expectedSealer !== undefined) || this.#seal !== undefined);
    const reason = this.#signatures.length === 0
      ? "V3 envelope contains no signatures"
      : !policyIntegrity.valid
      ? policyIntegrity.reason
      : !expectedPolicyHashMatches
      ? "V3 envelope policy hash does not match the caller-pinned expectedPolicyHash"
      : signingOrderIntegrity === false
      ? "V3 signature predecessor chain is invalid; the signed order of participants has been altered"
      : results.find((entry) => !entry.verification.valid)?.verification.reason
      ?? results.find((entry) => entry.timestamp && !entry.timestamp.valid)?.timestamp?.reason
      ?? (!policyEvaluation.satisfied ? policyEvaluation.reason : undefined)
      ?? (!trustedPolicyValid ? policyEvaluation.trustedReason ??
        "V3 required signers or quorum are not satisfied by caller-trusted identities" : undefined)
      ?? (!sealIntegrity.valid ? sealIntegrity.reason : undefined)
      ?? (!trustedValid ? "One or more V3 signers are not caller-trusted" : undefined)
      ?? (!sealTrusted ? "V3 seal is not caller-trusted" : undefined)
      ?? (!timestampRequirementSatisfied
        ? "One or more V3 signers lack a valid, caller-trusted signature-scope timestamp"
        : undefined);
    return {
      valid,
      cryptographicallyValid,
      timestampTrustSatisfied,
      timestampCount,
      trustedTimestampCount,
      contentVerified: options.content !== undefined,
      verificationMode: options.content !== undefined ? "content" : "commitment",
      trusted: this.#signatures.length > 0 &&
        results.every((entry) => entry.trusted) && sealIntegrity.trusted,
      results,
      policyIntegrity,
      policyEvaluation,
      sealIntegrity,
      ...(options.expectedPolicyHash !== undefined ? { expectedPolicyHashMatches } : {}),
      ...(signingOrderIntegrity !== undefined ? { signingOrderIntegrity } : {}),
      ...(reason ? { reason } : {}),
    };
  }

  /** Serializes this V3 object to its json representation. */
  toJSON(): MultiSigEnvelopeV3JSON {
    return {
      ...envelopeSnapshot(this.#policy, this.#signatures),
      ...(this.#seal ? { seal: {
        version: 3,
        timestamp: this.#seal.timestamp,
        sealedBy: this.#seal.sealedBy,
        snapshotHash: { ...this.#seal.snapshotHash },
        signature: { ...this.#seal.signature },
      } } : {}),
    };
  }

  /** Encode the deterministic V3 envelope inside the shared CBOR MJKSIG container framing. */
  toMJKSIGBytes(): Uint8Array {
    const payload = this.toCBOR();
    if (payload.byteLength === 0 || payload.byteLength > MAX_ENVELOPE_BYTES) {
      throw new RangeError("MJKSIG V3 payload is empty or exceeds the configured envelope limit");
    }
    const output = new Uint8Array(MJKSIG_HEADER_LEN + payload.byteLength);
    output.set(MJKSIG_MAGIC, 0);
    output[MJKSIG_MAGIC_LEN] = MJKSIG_VERSION;
    output[MJKSIG_MAGIC_LEN + 1] = 0;
    const view = new DataView(output.buffer, output.byteOffset, output.byteLength);
    view.setUint32(MJKSIG_MAGIC_LEN + 2, payload.byteLength, false);
    output.set(payload, MJKSIG_HEADER_LEN);
    return output;
  }

  /** Browser/Node Blob representation using the standard MJKSIG media type. */
  toMJKSIG(): Blob {
    const bytes = this.toMJKSIGBytes();
    const owned = Uint8Array.from(bytes).buffer as ArrayBuffer;
    return new Blob([owned], { type: MJKSIG_MEDIA_TYPE });
  }

  /** Parse only the shared CBOR container with an explicitly declared V3 inner envelope. */
  static async fromMJKSIG(input: Blob | Uint8Array | ArrayBuffer): Promise<MajikSignatureEnvelopeV3> {
    let raw: Uint8Array;
    if (input instanceof Uint8Array) {
      raw = Uint8Array.from(input);
    } else if (input instanceof ArrayBuffer) {
      raw = new Uint8Array(input.slice(0));
    } else if (typeof Blob !== "undefined" && input instanceof Blob) {
      if (input.size > MAX_ENVELOPE_BYTES + MJKSIG_HEADER_LEN) {
        throw new RangeError("MJKSIG input exceeds the configured envelope limit");
      }
      raw = new Uint8Array(await input.arrayBuffer());
    } else {
      throw new TypeError("fromMJKSIG requires a Blob, Uint8Array, or ArrayBuffer");
    }
    if (raw.byteLength > MAX_ENVELOPE_BYTES + MJKSIG_HEADER_LEN ||
        raw.byteLength < MJKSIG_HEADER_LEN + 1) {
      throw new TypeError("MJKSIG input length is outside the supported range");
    }
    for (let index = 0; index < MJKSIG_MAGIC_LEN; index++) {
      if (raw[index] !== MJKSIG_MAGIC[index]) {
        throw new TypeError('Malformed MJKSIG: missing "MJKSIG" magic bytes');
      }
    }
    const containerVersion = raw[MJKSIG_MAGIC_LEN];
    if (containerVersion !== MJKSIG_CBOR_VERSION) {
      throw new TypeError("V3 requires the CBOR MJKSIG container encoding");
    }
    if (raw[MJKSIG_MAGIC_LEN + 1] !== 0) {
      throw new TypeError("Malformed MJKSIG: reserved header byte must be zero");
    }
    const view = new DataView(raw.buffer, raw.byteOffset, raw.byteLength);
    const payloadLength = view.getUint32(MJKSIG_MAGIC_LEN + 2, false);
    if (payloadLength === 0 || payloadLength > MAX_ENVELOPE_BYTES) {
      throw new TypeError("Malformed MJKSIG: invalid payload length");
    }
    const end = MJKSIG_HEADER_LEN + payloadLength;
    if (end !== raw.byteLength) {
      throw new TypeError("Malformed MJKSIG: payload length does not match the complete input");
    }
    return MajikSignatureEnvelopeV3.fromCBOR(raw.subarray(MJKSIG_HEADER_LEN, end));
  }

  /** Serializes this V3 object to its cbor representation. */
  toCBOR(): Uint8Array {
    const json = this.toJSON();
    return encodeDeterministicCBOR({
      version: 3,
      alg: [...json.alg],
      policy: json.policy,
      signatures: json.signatures.map((entry) => MajikSignatureRecordV3.fromJSON(entry).toCBOR()).map((entry) => decodeDeterministicCBOR(entry)),
      ...(json.seal ? { seal: {
        version: 3,
        timestamp: json.seal.timestamp,
        sealedBy: json.seal.sealedBy,
        snapshotHash: MajikHash.fromJSON(json.seal.snapshotHash).toCBOR(),
        signature: decodeDeterministicCBOR(MajikSignatureRecordV3.fromJSON(json.seal.signature).toCBOR()),
      } } : {}),
    });
  }

  /** Creates a V3 object from the supplied json representation after validating its structure. */
  static fromJSON(input: unknown): MajikSignatureEnvelopeV3 {
    if (!isRecord(input) || input.version !== 3 ||
        !isDenseDataArray(input.alg, 32) ||
        !isDenseDataArray(input.signatures, MAX_SIGNATURES_PER_ENVELOPE) ||
        !isRecord(input.policy)) {
      throw new TypeError("Invalid Majik Signature V3 envelope JSON");
    }
    const allowed = new Set(["version", "alg", "policy", "signatures", "seal"]);
    if (Object.keys(input).some((key) => !allowed.has(key))) {
      throw new TypeError("V3 envelope contains unsupported fields");
    }
    const policy = canonicalPolicy(input.policy);
    const signatures = input.signatures.map((entry) => MajikSignatureRecordV3.fromJSON(entry));
    if (new Set(signatures.map((entry) => entry.signerId)).size !== signatures.length) {
      throw new TypeError("V3 envelope signer identities must be unique");
    }
    const derivedAlg = unionIds(signatures.flatMap((entry) => entry.algorithms));
    const suppliedAlg = input.alg as unknown[];
    if (suppliedAlg.length !== derivedAlg.length ||
        suppliedAlg.some((entry, index) => entry !== derivedAlg[index])) {
      throw new TypeError("V3 envelope algorithm union does not match its signature records");
    }

    let seal: EnvelopeSealV3 | undefined;
    if (input.seal !== undefined) {
      if (!isRecord(input.seal) || input.seal.version !== 3 ||
          typeof input.seal.timestamp !== "string" || typeof input.seal.sealedBy !== "string" ||
          !isRecord(input.seal.signature)) {
        throw new TypeError("V3 authenticated seal is malformed");
      }
      assertExactKeys(input.seal, ["version", "timestamp", "sealedBy", "snapshotHash", "signature"], "V3 seal");
      if (!Number.isFinite(Date.parse(input.seal.timestamp)) ||
          new Date(Date.parse(input.seal.timestamp)).toISOString() !== input.seal.timestamp) {
        throw new TypeError("V3 seal timestamp must be canonical ISO 8601");
      }
      const signature = MajikSignatureRecordV3.fromJSON(input.seal.signature);
      const snapshotHash = MajikHash.fromJSON(input.seal.snapshotHash);
      canonicalFingerprint(input.seal.sealedBy, "seal.sealedBy");
      if (signature.signerId !== input.seal.sealedBy ||
          signature.timestamp !== input.seal.timestamp ||
          signature.contentType !== SEAL_CONTENT_TYPE) {
        throw new TypeError("V3 seal signer, timestamp, or content type does not match the authenticated seal");
      }
      seal = {
        version: 3,
        timestamp: input.seal.timestamp,
        sealedBy: input.seal.sealedBy,
        snapshotHash: snapshotHash.toJSON(),
        signature: signature.toJSON(),
      };
    }
    const envelope = new MajikSignatureEnvelopeV3({
      policy,
      signatures,
      ...(seal ? { seal } : {}),
    }, ENVELOPE_TOKEN);
    // Parsing establishes structural validity, not semantic trust. Preserve
    // structurally valid but policy/order-invalid envelopes so verification
    // can return an explicit invalid result instead of throwing before the
    // caller can inspect the failed predecessor chain or issuer position.
    for (const signature of signatures) {
      envelope.assertCanSign(expectedSigner(signature.toJSON()), signature.algorithms);
      if (!signature.policyHash.equals(envelope.createPolicyHash(signature.policyHash.alg))) {
        throw new TypeError("Every V3 signer must authenticate the canonical issuer policy hash");
      }
    }
    if (seal && !signatures.some((entry) => entry.signerId === seal!.sealedBy)) {
      throw new TypeError("V3 envelope sealer must be one of its participants");
    }
    return envelope;
  }

  /** Creates a V3 object from the supplied cbor representation after validating its structure. */
  static fromCBOR(input: Uint8Array | ArrayBuffer): MajikSignatureEnvelopeV3 {
    const value = decodeDeterministicCBOR(input);
    if (!isRecord(value) || value.version !== 3 ||
        !isDenseDataArray(value.alg, 32) ||
        !isDenseDataArray(value.signatures, MAX_SIGNATURES_PER_ENVELOPE) ||
        !isRecord(value.policy)) {
      throw new TypeError("Invalid deterministic-CBOR V3 envelope");
    }
    assertExactKeys(value, ["version", "alg", "policy", "signatures", "seal"], "V3 CBOR envelope");
    const signatures = value.signatures.map((entry) =>
      MajikSignatureRecordV3.fromCBOR(encodeDeterministicCBOR(entry)),
    );
    let seal: EnvelopeSealV3 | undefined;
    if (value.seal !== undefined) {
      if (!isRecord(value.seal) || value.seal.version !== 3 ||
          typeof value.seal.timestamp !== "string" || typeof value.seal.sealedBy !== "string") {
        throw new TypeError("Malformed V3 CBOR seal");
      }
      assertExactKeys(value.seal, ["version", "timestamp", "sealedBy", "snapshotHash", "signature"], "V3 CBOR seal");
      if (!Number.isFinite(Date.parse(value.seal.timestamp)) ||
          new Date(Date.parse(value.seal.timestamp)).toISOString() !== value.seal.timestamp) {
        throw new TypeError("V3 CBOR seal timestamp must be canonical ISO 8601");
      }
      canonicalFingerprint(value.seal.sealedBy, "V3 CBOR seal.sealedBy");
      const sealSignature = MajikSignatureRecordV3.fromCBOR(
        encodeDeterministicCBOR(value.seal.signature),
      );
      seal = {
        version: 3,
        timestamp: value.seal.timestamp,
        sealedBy: value.seal.sealedBy,
        snapshotHash: MajikHash.fromCBOR(value.seal.snapshotHash).toJSON(),
        signature: sealSignature.toJSON(),
      };
    }
    const json = {
      version: 3 as const,
      alg: value.alg as KeyId[],
      policy: value.policy as unknown as EnvelopePolicyV3,
      signatures: signatures.map((entry) => entry.toJSON()),
      ...(seal ? { seal } : {}),
    };
    return this.fromJSON(json);
  }

  /** Reports whether this V3 object is envelope instance. */
  static isEnvelopeInstance(value: unknown): value is MajikSignatureEnvelopeV3 {
    return value instanceof MajikSignatureEnvelopeV3;
  }
}

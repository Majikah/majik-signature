/**
 * Version-2 wire contracts for algorithm-agile Majik Signature records.
 *
 * These interfaces are additive: v1 interfaces remain readable for migration
 * and verification. Runtime parsers and serializers are implemented alongside
 * the v2 protocol work.
 */

import type { KeyId, MajikKeyFingerprint } from "@majikah/majik-key";
import type { HashEntry, HashAlgorithmId } from "../../core/hash/majik-hash.js";
import type { TSADigestScope } from "../v1/types.js";
import type { VerificationResultV2 } from "./signature.js";

/**
 * Who may append a signature to a V2 envelope. An allowlist binds both signer
 * identity and its complete public-key set.
 */
export type EnvelopeSignerRuleV2 =
  | { mode: "open" }
  | { mode: "allowlist"; allowedSigners: readonly ExpectedSignerV2[] };

/** Which registered algorithms may be used by envelope signers. */
export type EnvelopeAlgorithmRuleV2 =
  | { mode: "issuer" }
  | { mode: "allowlist"; allowedAlgorithms: readonly KeyId[] }
  | { mode: "open" };

/**
 * The complete issuer-authenticated envelope policy. Its version field versions
 * this policy schema independently from the enclosing signature protocol.
 */
export interface EnvelopePolicyV2 {
  /** Version 1 retains the original policy commitment; version 2 adds signer requirements. */
  version: 1 | 2;
  issuerSignerId: MajikKeyFingerprint;
  signers: EnvelopeSignerRuleV2;
  algorithms: EnvelopeAlgorithmRuleV2;
  /** Required signer fingerprints; v2 requires these to be bound by a signer allowlist. */
  requiredSigners?: readonly MajikKeyFingerprint[];
  /** Minimum number of distinct signers whose records must verify. */
  quorum?: EnvelopeQuorumV2;
}

/** Minimum distinct verified signers required by an envelope policy. */
export interface EnvelopeQuorumV2 {
  minimumSigners: number;
}

/** Policy settings supplied by the issuer before the first signature. */
export type EnvelopePolicyOptionsV2 = Pick<EnvelopePolicyV2, "signers" | "algorithms"> & {
  requiredSigners?: readonly MajikKeyFingerprint[];
  quorum?: EnvelopeQuorumV2;
};

/** Read-only compatibility representation for V2 envelopes with legacy allowlists. */
export interface LegacyEnvelopePolicyV2 {
  version: 0;
  issuerSignerId: MajikKeyFingerprint;
  signers: { mode: "allowlist"; allowedSigners: readonly ExpectedSignerV2[] };
  algorithms: { mode: "open" };
}

/** Active V2 policy or the read-only legacy allowlist representation. */
export type EnvelopePolicyDataV2 = EnvelopePolicyV2 | LegacyEnvelopePolicyV2;

/** Result of validating the complete issuer-authenticated envelope policy. */
export interface PolicyIntegrityV2 {
  valid: boolean;
  policyVersion?: number;
  issuerSignerId?: MajikKeyFingerprint;
  issuerAlgorithms?: readonly KeyId[];
  reason?: string;
}

/** Result of applying committed and caller-supplied signer/quorum requirements. */
export interface PolicyEvaluationV2 {
  /** Required signer and minimum-count conditions are met by verified signatures. */
  satisfied: boolean;
  /** The same conditions are met using independently caller-trusted signer keys. */
  trustedSatisfied: boolean;
  requiredSigners: readonly MajikKeyFingerprint[];
  missingRequiredSigners: readonly MajikKeyFingerprint[];
  missingTrustedRequiredSigners: readonly MajikKeyFingerprint[];
  minimumSigners?: number;
  verifiedSignerCount: number;
  trustedSignerCount: number;
  quorumSatisfied: boolean;
  trustedQuorumSatisfied: boolean;
  reason?: string;
  trustedReason?: string;
}

/** Presence-only policy requirement snapshot; this is not a verification result. */
export interface PolicyRequirementsInfoV2 {
  requiredSigners: readonly MajikKeyFingerprint[];
  quorum: EnvelopeQuorumV2 | null;
  presentRequiredSigners: readonly MajikKeyFingerprint[];
  missingRequiredSigners: readonly MajikKeyFingerprint[];
  observedSignerCount: number;
  quorumCurrentlyMet: boolean;
}

/** Public key material associated with one registered signature algorithm. */
export interface SignerKeyEntry {
  id: KeyId;
  /** Base64-encoded public key bytes for the algorithm identified by id. */
  publicKey: string;
}

/** One algorithm-specific signature over the same canonical v2 payload. */
export interface SignatureEntry {
  alg: KeyId;
  /** Base64-encoded signature bytes. */
  signature: string;
}

/** Signer identity and its complete algorithm-specific verification key set. */
export interface ExpectedSignerV2 {
  signerId: MajikKeyFingerprint;
  keys: readonly SignerKeyEntry[];
}

/** SignRoom v2 signing options; the context is bound as a typed MajikHash. */
export interface SessionFileSignOptionsV2 {
  sessionContext: import("../v1/session.js").MajikSessionSigningContext;
  algorithms?: readonly KeyId[];
  hashAlgorithm?: HashAlgorithmId;
  contentType?: string;
  timestamp?: string;
  mimeType?: string;
  /** Unified issuer policy; defaults to open signer admission + issuer-exact algorithms. */
  policy?: EnvelopePolicyOptionsV2;
  /** @deprecated Supply the signer allowlist through policy.signers instead. */
  expectedSigners?: readonly ExpectedSignerV2[];
  validUntil?: string;
  existingEnvelope?: import("./envelope.js").MajikSignatureEnvelopeV2 | MultiSigEnvelopeV2JSON | Blob | Uint8Array | ArrayBuffer;
  fileVersion?: Omit<FileVersionV2, "hashVersion">;
  message?: string;
  tsa?: MajikTimestampV2;
  trustedTsaSigner?: ExpectedSignerV2;
}

/** Trusted signer and context maps used to verify a v2 SignRoom file. */
export interface SessionFileVerifyOptionsV2 {
  expectedSessionContexts: Readonly<
    Record<string, import("../v1/session.js").MajikSessionSigningContext>
  >;
  expectedSignerPublicKeys: Readonly<Record<string, ExpectedSignerV2>>;
  mimeType?: string;
  now?: Date;
  trustedTsaPublicKeys?: ExpectedSignerV2;
  requireTSA?: boolean;
  requireTrustedTSA?: boolean;
  /** Additional caller-required signer identities; these cannot relax issuer policy. */
  requiredSigners?: readonly MajikKeyFingerprint[];
  /** Additional caller-required minimum of distinct valid signers. */
  quorum?: EnvelopeQuorumV2;
}

/** TSA result associated with a v2 SignRoom participant. */
export interface SessionFileTsaVerificationResultV2 {
  signerId: MajikKeyFingerprint;
  present: boolean;
  valid: boolean;
  trusted: boolean;
  reason?: string;
}

/** Per-signer verification result for a v2 SignRoom session. */
export interface SessionFileVerificationResultV2 {
  valid: boolean;
  results: VerificationResultV2[];
  tsaResults: SessionFileTsaVerificationResultV2[];
  policyIntegrity: PolicyIntegrityV2;
  policyEvaluation: PolicyEvaluationV2;
  versionChainIntegrity: { valid: boolean; reason?: string };
  sealIntegrity: { valid: boolean; authenticated: false; reason?: string };
  reason?: string;
}

/**
 * V2 per-signer signature record wire model.
 *
 * `version` identifies the serialized schema. `payloadVersion` identifies
 * the canonical payload that was signed; migrated V1 signatures retain
 * payloadVersion 1 and are not re-signed during normalization.
 */
export interface MajikSignatureV2JSON {
  version: 2;
  payloadVersion: 1 | 2;
  signerId: MajikKeyFingerprint;
  keys: SignerKeyEntry[];
  contentHash: HashEntry;
  contentType?: string;
  timestamp: string;
  signatures: SignatureEntry[];
  /** Legacy V1 allowlist commitment retained for exact migrated-payload verification. */
  allowlistHash?: HashEntry;
  validUntil?: string;
  versionChainHash?: HashEntry;
  sessionContextHash?: HashEntry;
  /** Single issuer-signed commitment to the complete versioned envelope policy. */
  policyHash?: HashEntry;
  tsa?: MajikTimestampV2;
}

/**
 * Compact V2 signature without signer public keys.
 *
 * Resolve the exact key set from a trusted registry and supply it to
 * fromCompact()/verifyCompact(). The v2 compact payload preserves the
 * algorithm list and every signed commitment while omitting key material.
 */
export interface MajikSignatureCompactV2JSON {
  v: 2;
  payloadVersion: 1 | 2;
  signerId: MajikKeyFingerprint;
  contentHash: HashEntry;
  contentType?: string;
  timestamp: string;
  signatures: SignatureEntry[];
  /** Legacy V1 allowlist commitment retained for exact migrated-payload verification. */
  allowlistHash?: HashEntry;
  validUntil?: string;
  versionChainHash?: HashEntry;
  sessionContextHash?: HashEntry;
  policyHash?: HashEntry;
}

/** V2 TSA digest and timestamp record; digest values use the common HashEntry type. */
export interface MajikTSAPayloadV2 {
  digest: HashEntry & { scope?: TSADigestScope };
  nonce: string;
  timestamp: string;
  tsa: {
    id: string;
    signerFingerprint: string;
  };
}

/** Digest request issued to a v2 Trusted Timestamp Authority. */
export interface MajikTSARequestV2 {
  digest: HashEntry & { scope?: TSADigestScope };
}

/** Result of validating a v2 TSA token. Trust is distinct from self-consistency. */
export interface TSAVerificationResultV2 {
  valid: boolean;
  trusted: boolean;
  tsaId?: string;
  signerId?: MajikKeyFingerprint;
  timestamp?: string;
  digest?: HashEntry & { scope?: TSADigestScope };
  reason?: string;
}

/** Options for issuing a v2 TSA token. */
export interface SignTSAOptionsV2 {
  timestamp?: string;
  nonce?: string;
  id?: string;
  algorithms?: readonly KeyId[];
  hashAlgorithm?: HashAlgorithmId;
}

/**
 * V2 timestamp-token wire model. The record version is independent of the
 * canonical TSA payload version retained for migrated tokens.
 */
export interface MajikTimestampV2 {
  /** V2 timestamp schema; independent from the canonical TSA payload version. */
  version: 2;
  /** Retains the original TSA canonical payload format for migrated tokens. */
  payloadVersion: 1 | 2;
  id: string;
  payload: MajikTSAPayloadV2;
  signature: MajikSignatureV2JSON;
}

/** Revision-history entry with algorithm-tagged digest commitments. */
export interface FileVersionV2 {
  /** Canonical revision-link payload version; v1 is retained for migrated history. */
  hashVersion: 1 | 2;
  version: number;
  timestamp: string;
  contentHash: HashEntry;
  previousVersionHash?: HashEntry;
  createdBy?: MajikKeyFingerprint;
  message?: string;
}

/** Input for appending a new v2 revision; the wire hashVersion is set by the builder. */
export type FileVersionV2Input = Omit<FileVersionV2, "hashVersion">;

/** Algorithm-agile integrity seal for a complete v2 envelope. */
export interface EnvelopeSealV2 {
  hash: HashEntry;
  timestamp: string;
  sealedBy: MajikKeyFingerprint;
  /** Retained for verification of seals migrated from v1. */
  payloadVersion: 1 | 2;
}

/**
 * V2 multi-signature envelope.
 *
 * alg is a derived, sorted union of the algorithms in signatures. Writers
 * calculate it; parsers must reject a supplied value that does not match.
 */
/** Stored v2 chain-anchor record associated with the current envelope seal. */
export interface ChainAnchorV2 {
  version: 2;
  id: string;
  chain: string;
  network: string;
  digest: HashEntry;
  memo: string;
  txSignature: string;
  slot: number | null;
  blockTime: number | null;
  confirmedAt: string | null;
  status: "pending" | "confirmed" | "finalized" | "failed";
}

/** Expected signer metadata combined with observed V2 signing state. */
export interface SignatoryInfoV2 extends ExpectedSignerV2 {
  hasSigned: boolean;
  signedAt?: string;
}

/** Complete expected/signed/pending breakdown for a V2 envelope. */
export interface SignatoriesResultV2 {
  all: SignatoryInfoV2[];
  signed: SignatoryInfoV2[];
  pending: SignatoryInfoV2[];
}

/** Filter selecting all expected signers, signers who have signed, or signers still pending in a V2 envelope. */
export type SignatoriesFilterV2 = "all" | "signed" | "pending";

/** Structural V2 seal metadata. This is not a verification result. */
export interface SealInfoV2 {
  /** Always false: legacy V2 seal digests do not authenticate a sealer. */
  authenticated: false;
  hash: HashEntry;
  timestamp: string;
  sealedBy: MajikKeyFingerprint;
}

/** One-call V2 envelope summary for signing-status and inspection UIs. */
export interface EnvelopeInfoV2 {
  isMultiSig: boolean;
  hasMultipleSignatories: boolean;
  isSealed: boolean;
  sealInfo: SealInfoV2 | null;
  issuer: SignatoryInfoV2 | null;
  signatories: SignatoriesResultV2 | null;
  allowlist: ExpectedSignerV2[] | null;
  signatureCount: number;
  policyIntegrity: PolicyIntegrityV2;
  policyRequirements: PolicyRequirementsInfoV2;
  versionChainIntegrity: { valid: boolean; reason?: string };
  sealIntegrity: { valid: boolean; authenticated: false; reason?: string };
}

/** Historical V2 signature result when only its signed commitment is checked. */
export interface RevisionCommitmentResultV2 extends VerificationResultV2 {
  commitmentOnly: true;
  revisionVersion?: number;
}

/** Tier-1 verification of the latest V2 file revision and historical commitments. */
export interface FileChainVerificationV2 {
  latest: VerificationResultV2;
  history: RevisionCommitmentResultV2[];
  chainValid: boolean;
  policyIntegrity: PolicyIntegrityV2;
  policyEvaluation: PolicyEvaluationV2;
  versionChainIntegrity: { valid: boolean; reason?: string };
  sealIntegrity: { valid: boolean; authenticated: false; reason?: string };
}

/** JSON representation of a historical V2 multi-signature envelope, including its policy, algorithm set, signatures, and optional seal. */
export interface MultiSigEnvelopeV2JSON {
  version: 2;
  alg: KeyId[];
  /** One versioned object contains signer admission and algorithm rules. */
  policy?: EnvelopePolicyDataV2;
  signatures: MajikSignatureV2JSON[];
  seal?: EnvelopeSealV2;
  chainAnchors?: ChainAnchorV2[];
  fileVersions?: FileVersionV2[];
}

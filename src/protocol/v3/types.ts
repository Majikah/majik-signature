/**
 * Version-3 protocol contracts.
 *
 * V3 uses deterministic CBOR for cryptographic preimages and envelopes.
 * V1/V2 records remain separate types and retain their historical payloads.
 */
import type { KeyId, MajikKeyFingerprint } from "@majikah/majik-key";
import type { HashAlgorithmId, MajikHashJSON } from "../../core/hash/majik-hash.js";
import type { TrustEvaluation, TrustProvider } from "../../core/trust/types.js";

export interface SignerKeyEntryV3 {
  id: KeyId;
  publicKey: string;
}

export interface SignatureEntryV3 {
  alg: KeyId;
  signature: string;
}

export interface ExpectedSignerV3 {
  signerId: MajikKeyFingerprint;
  keys: readonly SignerKeyEntryV3[];
}

export type EnvelopeSignerRuleV3 =
  | { mode: "open" }
  | { mode: "allowlist"; allowedSigners: readonly ExpectedSignerV3[] };

export type EnvelopeAlgorithmRuleV3 =
  | { mode: "issuer" }
  | { mode: "open" }
  | { mode: "allowlist"; allowedAlgorithms: readonly KeyId[] };

export interface EnvelopeQuorumV3 {
  minimumSigners: number;
}

/** Issuer-authenticated policy; the same commitment is signed by every V3 co-signer. */
export interface EnvelopePolicyV3 {
  version: 3;
  issuerSignerId: MajikKeyFingerprint;
  /** Sorted KeyIds chosen by the issuer and fixed for issuer-mode policy. */
  issuerAlgorithms: KeyId[];
  signers: EnvelopeSignerRuleV3;
  algorithms: EnvelopeAlgorithmRuleV3;
  requiredSigners?: readonly MajikKeyFingerprint[];
  quorum?: EnvelopeQuorumV3;
}

export type EnvelopePolicyOptionsV3 =
  Pick<EnvelopePolicyV3, "signers" | "algorithms"> & {
    requiredSigners?: readonly MajikKeyFingerprint[];
    quorum?: EnvelopeQuorumV3;
  };

export interface MajikSignatureV3JSON {
  version: 3;
  payloadVersion: 3;
  signerId: MajikKeyFingerprint;
  keys: SignerKeyEntryV3[];
  contentHash: MajikHashJSON;
  contentType?: string;
  timestamp: string;
  signatures: SignatureEntryV3[];
  /** Required on every V3 record; binds every signer to the same issuer policy. */
  policyHash: MajikHashJSON;
  validUntil?: string;
  versionChainHash?: MajikHashJSON;
  sessionContextHash?: MajikHashJSON;
}

export interface MajikSignatureCompactV3JSON {
  v: 3;
  payloadVersion: 3;
  signerId: MajikKeyFingerprint;
  contentHash: MajikHashJSON;
  contentType?: string;
  timestamp: string;
  signatures: SignatureEntryV3[];
  policyHash: MajikHashJSON;
  validUntil?: string;
  versionChainHash?: MajikHashJSON;
  sessionContextHash?: MajikHashJSON;
}

export interface EnvelopeSealV3 {
  version: 3;
  timestamp: string;
  sealedBy: MajikKeyFingerprint;
  snapshotHash: MajikHashJSON;
  /** A V3 signature over the domain-separated snapshot payload. */
  signature: MajikSignatureV3JSON;
}

export interface MultiSigEnvelopeV3JSON {
  version: 3;
  alg: KeyId[];
  policy: EnvelopePolicyV3;
  signatures: MajikSignatureV3JSON[];
  seal?: EnvelopeSealV3;
}

export interface SignOptionsV3 {
  algorithms?: readonly KeyId[];
  hashAlgorithm?: HashAlgorithmId;
  contentType?: string;
  timestamp?: string;
  validUntil?: string;
  policyHash: import("../../core/hash/majik-hash.js").MajikHash;
  versionChainHash?: import("../../core/hash/majik-hash.js").MajikHash;
  sessionContextHash?: import("../../core/hash/majik-hash.js").MajikHash;
}

export interface VerificationResultV3 {
  valid: boolean;
  signerId?: MajikKeyFingerprint;
  contentHash?: MajikHashJSON;
  policyHash?: MajikHashJSON;
  algorithms?: readonly KeyId[];
  timestamp: string;
  contentType?: string;
  expired?: boolean;
  reason?: string;
}

export interface PolicyIntegrityV3 {
  valid: boolean;
  policyHash?: MajikHashJSON;
  issuerSignerId?: MajikKeyFingerprint;
  reason?: string;
}

export interface PolicyEvaluationV3 {
  satisfied: boolean;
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

export interface SealVerificationV3 {
  valid: boolean;
  cryptographicallyValid: boolean;
  trusted: boolean;
  sealedBy?: MajikKeyFingerprint;
  timestamp?: string;
  snapshotHash?: MajikHashJSON;
  reason?: string;
  trustEvaluation?: TrustEvaluation;
}

export interface VerifyOptionsV3 {
  now?: Date;
}

export interface VerifyEnvelopeOptionsV3 {
  /** When supplied, every signer content digest is checked against these exact bytes. */
  content?: Uint8Array | string;
  expectedSigners?: readonly ExpectedSignerV3[];
  expectedSealer?: ExpectedSignerV3;
  /** Explicit caller-owned resolver used when a direct expected signer is not supplied. */
  trustProvider?: TrustProvider;
  requireTrustedSigners?: boolean;
  requireTrustedSealer?: boolean;
  requiredSigners?: readonly MajikKeyFingerprint[];
  quorum?: EnvelopeQuorumV3;
  now?: Date;
}

export interface EnvelopeVerificationV3 {
  valid: boolean;
  cryptographicallyValid: boolean;
  /** Whether original content bytes were supplied and checked against every signed digest. */
  contentVerified: boolean;
  /** Commitment-only verification checks signatures over the signed digests but not original bytes. */
  verificationMode: "content" | "commitment";
  trusted: boolean;
  results: Array<{
    verification: VerificationResultV3;
    trusted: boolean;
    keySource: "caller" | "embedded";
    trustEvaluation: TrustEvaluation;
  }>;
  policyIntegrity: PolicyIntegrityV3;
  policyEvaluation: PolicyEvaluationV3;
  sealIntegrity: SealVerificationV3 | { valid: true; cryptographicallyValid: true; trusted: true };
  reason?: string;
}


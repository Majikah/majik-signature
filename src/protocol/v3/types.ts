/**
 * Version-3 protocol contracts.
 *
 * V3 uses deterministic CBOR for cryptographic preimages and envelopes.
 * V1/V2 records remain separate types and retain their historical payloads.
 */
import type { KeyId, MajikKeyFingerprint } from "@majikah/majik-key";
import type { HashAlgorithmId, MajikHashJSON } from "../../core/hash/majik-hash.js";
import type { TrustEvaluation, TrustProvider } from "../../core/trust/types.js";
import type {
  SignatureAlgorithmPolicyEvaluation,
  SignatureAlgorithmPolicyProvider,
} from "../../core/algorithm-policy/types.js";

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

export type TSADigestScopeV3 = "content" | "signature";

export interface MajikTSARequestV3 {
  version: 3;
  requestId: string;
  digest: MajikHashJSON & { scope: TSADigestScopeV3 };
  /** Requester-generated 32-byte nonce, echoed unchanged by the TSA. */
  nonce: string;
  /** Timestamp asserted by the signature whose digest is requested. */
  signedAt: string;
}

export interface MajikTSAPayloadV3 {
  requestId: string;
  digest: MajikHashJSON & { scope: TSADigestScopeV3 };
  nonce: string;
  /** Timestamp asserted by the TSA signing operation. */
  timestamp: string;
  /** Optional TSA-declared accuracy; this is signed metadata, not independent clock proof. */
  accuracyMs?: number;
  tsa: {
    id: string;
    signerFingerprint: MajikKeyFingerprint;
    policyId?: string;
  };
}

export interface MajikTimestampPolicyV3 {
  version: 3;
  tsaId: string;
  signerId: MajikKeyFingerprint;
  /** Sorted signature KeyIds used by this timestamp authority. */
  algorithms: KeyId[];
}

export interface MajikTimestampV3 {
  version: 3;
  payloadVersion: 3;
  id: string;
  payload: MajikTSAPayloadV3;
  policy: MajikTimestampPolicyV3;
  /** A V3 signature over the domain-separated timestamp payload; nested TSA tokens are prohibited. */
  signature: Omit<MajikSignatureV3JSON, "tsa">;
}

export interface SignTSAOptionsV3 {
  timestamp?: string;
  id?: string;
  accuracyMs?: number;
  policyId?: string;
  algorithms?: readonly KeyId[];
  hashAlgorithm?: HashAlgorithmId;
  algorithmPolicyProvider?: SignatureAlgorithmPolicyProvider;
}

export interface TSAVerificationOptionsV3 {
  expectedTsa?: ExpectedSignerV3;
  trustProvider?: TrustProvider;
  expectedRequest?: MajikTSARequestV3;
  now?: Date;
  /** Reject tokens older than this many milliseconds; omitted means no maximum age. */
  maxAgeMs?: number;
  /** Reject a timestamp this far ahead of verification time; defaults to zero. */
  maxFutureSkewMs?: number;
  algorithmPolicyProvider?: SignatureAlgorithmPolicyProvider;
}

export interface TSAVerificationResultV3 {
  valid: boolean;
  cryptographicallyValid: boolean;
  trusted: boolean;
  requestMatched: boolean;
  fresh: boolean;
  tsaId?: string;
  signerId?: MajikKeyFingerprint;
  timestamp?: string;
  digest?: MajikHashJSON & { scope: TSADigestScopeV3 };
  accuracyMs?: number;
  trustEvaluation?: TrustEvaluation;
  reason?: string;
}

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
  /** Optional V3-native timestamp attestation over the content or canonical signature record. */
  tsa?: MajikTimestampV3;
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

/** One V3 batch-manifest entry. The nested envelope signs the exact file bytes. */
export interface MjksMapEntryV3 {
  path: string;
  contentHash: MajikHashJSON;
  size?: number;
  mimeType?: string;
  envelope: MultiSigEnvelopeV3JSON;
}

/** Canonical payload committed by the V3 MJKSMAP root digest and root envelope. */
export interface MjksMapV3HashPayload {
  version: 3;
  createdAt: string;
  count: number;
  entries: MjksMapEntryV3[];
}

/** JSON model for a V3 MJKSMAP manifest; rootEnvelope authenticates the path/digest index. */
export interface MjksMapV3JSON {
  version: 3;
  createdAt: string;
  entries: MjksMapEntryV3[];
  rootHash: MajikHashJSON;
  rootEnvelope: MultiSigEnvelopeV3JSON;
}

export type MjksMapResolveStatusV3 =
  | "path_match"
  | "path_tampered"
  | "relocated"
  | "not_found";

export interface MjksMapResolveResultV3 {
  status: MjksMapResolveStatusV3;
  entry?: MjksMapEntryV3;
  originalPath?: string;
}

export interface MjksMapEntryVerificationV3 {
  valid: boolean;
  status: MjksMapResolveStatusV3;
  rootVerification: EnvelopeVerificationV3;
  entryVerification?: EnvelopeVerificationV3;
  entry?: MjksMapEntryV3;
  originalPath?: string;
  reason?: string;
}

/** V3 SignRoom context is independently supplied by the session service. */
export interface MajikSessionSigningContextV3 {
  version: 3;
  sessionId: string;
  challengeId: string;
  policyHash: MajikHashJSON;
}

/** Trusted signer and authoritative context maps used by V3 SignRoom verification. */
export interface SessionFileVerifyOptionsV3 extends Omit<VerifyEnvelopeOptionsV3, "content"> {
  expectedSessionContexts: Readonly<Record<string, MajikSessionSigningContextV3>>;
  expectedSigners: readonly ExpectedSignerV3[];
}

/** Combined V3 SignRoom outcome keeps context, envelope, and timestamp outcomes distinct. */
export interface SessionFileVerificationResultV3 {
  valid: boolean;
  contextValid: boolean;
  sessionId?: string;
  policyHash?: MajikHashJSON;
  envelope: EnvelopeVerificationV3;
  reason?: string;
}

export interface SignOptionsV3 {
  algorithms?: readonly KeyId[];
  hashAlgorithm?: HashAlgorithmId;
  contentType?: string;
  timestamp?: string;
  validUntil?: string;
  /** Optional caller-owned policy controlling algorithm use for new signatures. */
  algorithmPolicyProvider?: SignatureAlgorithmPolicyProvider;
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
  algorithmPolicy?: readonly SignatureAlgorithmPolicyEvaluation[];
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
  /** Optional caller-owned policy for verifying algorithms, including verify-only states. */
  algorithmPolicyProvider?: SignatureAlgorithmPolicyProvider;
}

export interface VerifyEnvelopeOptionsV3 {
  /** When supplied, every signer content digest is checked against these exact bytes. */
  content?: Uint8Array | string;
  expectedSigners?: readonly ExpectedSignerV3[];
  expectedSealer?: ExpectedSignerV3;
  expectedTsa?: ExpectedSignerV3;
  /** Explicit caller-owned resolver used when a direct expected signer is not supplied. */
  trustProvider?: TrustProvider;
  /** Require attached V3 timestamp tokens to be trusted by the caller's timestamp-authority source. */
  requireTrustedTimestamps?: boolean;
  /** Maximum age applied to attached timestamp tokens; omitted means no maximum age. */
  maxTimestampAgeMs?: number;
  /** Maximum accepted future timestamp skew; defaults to zero. */
  maxTimestampFutureSkewMs?: number;
  /** Optional caller-owned lifecycle policy for signer, sealer, and TSA algorithms. */
  algorithmPolicyProvider?: SignatureAlgorithmPolicyProvider;
  requireTrustedSigners?: boolean;
  requireTrustedSealer?: boolean;
  requiredSigners?: readonly MajikKeyFingerprint[];
  quorum?: EnvelopeQuorumV3;
  now?: Date;
}

export interface EnvelopeVerificationV3 {
  valid: boolean;
  cryptographicallyValid: boolean;
  /** Whether all present V3 timestamp tokens are trusted; false when no token is attached. */
  timestampTrustSatisfied: boolean;
  timestampCount: number;
  trustedTimestampCount: number;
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
    timestamp?: TSAVerificationResultV3;
  }>;
  policyIntegrity: PolicyIntegrityV3;
  policyEvaluation: PolicyEvaluationV3;
  sealIntegrity: SealVerificationV3;
  reason?: string;
}


/**
 * Version-2 wire contracts for algorithm-agile Majik Signature records.
 *
 * These interfaces are additive: v1 interfaces remain readable for migration
 * and verification. Runtime parsers and serializers are implemented alongside
 * the v2 protocol work.
 */

import type { KeyId, MajikKeyFingerprint } from "@majikah/majik-key";
import type { HashEntry, HashAlgorithmId } from "../../core/majik-hash.js";
import type { TSADigestScope } from "../v1/types.js";
import type { VerificationResultV2 } from "./majik-signature-v2.js";

/**
 * Issuer-authenticated V2 envelope algorithm policy.
 * "issuer" requires every signer to use the exact algorithm set selected by
 * the issuer (the default for new envelopes). "allowlist" permits any subset
 * of an issuer-defined registered set. "open" permits any registered set.
 * Legacy V2 envelopes without a policy retain their unrestricted behavior.
 */
export type EnvelopeAlgorithmPolicyV2 =
  | { mode: "issuer" }
  | { mode: "allowlist"; algorithms: readonly KeyId[] }
  | { mode: "open" };

export interface AlgorithmPolicyIntegrityV2 {
  valid: boolean;
  issuerSignerId?: MajikKeyFingerprint;
  issuerAlgorithms?: readonly KeyId[];
  reason?: string;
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

/**
 * V2 per-signer signature record.
 *
 * version is the serialized schema version. payloadVersion records the
 * canonical payload version that was actually signed; migrated v1 signatures
 * retain payloadVersion=1 and are never re-signed during normalization.
 */
/** SignRoom v2 signing options; the context is bound as a typed MajikHash. */
export interface SessionFileSignOptionsV2 {
  sessionContext: import("../../core/session-context.js").MajikSessionSigningContext;
  algorithms?: readonly KeyId[];
  hashAlgorithm?: HashAlgorithmId;
  contentType?: string;
  timestamp?: string;
  mimeType?: string;
  expectedSigners?: readonly ExpectedSignerV2[];
  validUntil?: string;
  existingEnvelope?: import("./majik-signature-envelope-v2.js").MajikSignatureEnvelopeV2 | MultiSigEnvelopeV2JSON | Blob | Uint8Array | ArrayBuffer;
  fileVersion?: Omit<FileVersionV2, "hashVersion">;
  message?: string;
  algorithmPolicy?: EnvelopeAlgorithmPolicyV2;
  tsa?: MajikTimestampV2;
  trustedTsaSigner?: ExpectedSignerV2;
}

/** Trusted signer and context maps used to verify a v2 SignRoom file. */
export interface SessionFileVerifyOptionsV2 {
  expectedSessionContexts: Readonly<
    Record<string, import("../../core/session-context.js").MajikSessionSigningContext>
  >;
  expectedSignerPublicKeys: Readonly<Record<string, ExpectedSignerV2>>;
  mimeType?: string;
  now?: Date;
  trustedTsaPublicKeys?: ExpectedSignerV2;
  requireTSA?: boolean;
  requireTrustedTSA?: boolean;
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
  allowlistIntegrity: { valid: boolean; reason?: string };
  versionChainIntegrity: { valid: boolean; reason?: string };
  sealIntegrity: { valid: boolean; reason?: string };
  algorithmPolicyIntegrity: AlgorithmPolicyIntegrityV2;
  reason?: string;
}

export interface MajikSignatureV2JSON {
  version: 2;
  payloadVersion: 1 | 2;
  signerId: MajikKeyFingerprint;
  keys: SignerKeyEntry[];
  contentHash: HashEntry;
  contentType?: string;
  timestamp: string;
  signatures: SignatureEntry[];
  allowlistHash?: HashEntry;
  validUntil?: string;
  versionChainHash?: HashEntry;
  sessionContextHash?: HashEntry;
  /** Signed digest of the immutable envelope algorithm policy, when issuer. */
  algorithmPolicyHash?: HashEntry;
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
  allowlistHash?: HashEntry;
  validUntil?: string;
  versionChainHash?: HashEntry;
  sessionContextHash?: HashEntry;
  algorithmPolicyHash?: HashEntry;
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
export interface MultiSigEnvelopeV2JSON {
  version: 2;
  alg: KeyId[];
  allowlist?: ExpectedSignerV2[];
  allowlistSignerId?: MajikKeyFingerprint;
  signatures: MajikSignatureV2JSON[];
  seal?: EnvelopeSealV2;
  algorithmPolicy?: EnvelopeAlgorithmPolicyV2;
  algorithmPolicyIssuerId?: MajikKeyFingerprint;
  chainAnchors?: Array<{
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
  }>;
  fileVersions?: FileVersionV2[];
}

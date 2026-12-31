import type { KeyId, MajikKeyFingerprint } from "@majikah/majik-key";

/** Purpose for which a caller-configured trust source evaluates a signer. */
export type TrustPurpose =
  | "signer"
  | "sealer"
  | "policy-issuer"
  | "timestamp-authority";

/** Trust state supplied by an independently configured trust source. */
export type IdentityTrustStatus = "trusted" | "untrusted" | "unknown";

/** Current lifecycle state of one public key in a trust source. */
export type TrustedKeyStatus = "active" | "retired" | "revoked" | "unknown";

/** Subject represented by a signature record, without asserting that it is trusted. */
export interface TrustSubject {
  signerId: MajikKeyFingerprint;
  keys: readonly {
    id: KeyId;
    publicKey: string;
  }[];
}

/** A key lifecycle assertion returned by the caller's trust source. */
export interface TrustedKeyResolution {
  id: KeyId;
  publicKey: string;
  status: TrustedKeyStatus;
}

/** A trust-source resolution for a signer identity and its complete key set. */
export interface TrustedSignerResolution {
  signerId: MajikKeyFingerprint;
  identityStatus: IdentityTrustStatus;
  authorizedPurposes: readonly TrustPurpose[];
  keys: readonly TrustedKeyResolution[];
  /** Stable caller-defined identifier for the trust source; not a trust proof by itself. */
  sourceId?: string;
}

/** Request made only when an application explicitly supplies a TrustProvider. */
export interface TrustProviderRequest {
  signerId: MajikKeyFingerprint;
  purpose: TrustPurpose;
  algorithms: readonly KeyId[];
}

/**
 * Caller-supplied identity and key-lifecycle resolver.
 *
 * The SDK never creates a provider or performs implicit network discovery.
 * A provider may use local or remote sources; that behavior remains under the
 * application's control. Return undefined when no authoritative record exists.
 */
export interface TrustProvider {
  resolveSigner(
    request: TrustProviderRequest,
  ): TrustedSignerResolution | null | undefined | Promise<TrustedSignerResolution | null | undefined>;
}

export type TrustEvaluationStatus = "trusted" | "untrusted" | "unknown";

export type TrustReasonCode =
  | "provider-not-found"
  | "provider-response-invalid"
  | "identity-untrusted"
  | "identity-unknown"
  | "purpose-not-authorized"
  | "key-set-mismatch"
  | "key-revoked"
  | "key-retired"
  | "key-status-unknown";

/** Structured trust result. It is independent from cryptographic verification. */
export interface TrustEvaluation {
  status: TrustEvaluationStatus;
  identityTrusted: boolean;
  authorized: boolean;
  keySetMatched: boolean;
  keyStatuses: readonly {
    id: KeyId;
    status: TrustedKeyStatus;
  }[];
  reasonCodes: readonly TrustReasonCode[];
  sourceId?: string;
}

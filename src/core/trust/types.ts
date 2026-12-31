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

/**
 * A key lifecycle assertion returned by the caller's trust source.
 *
 * All optional times are canonical ISO 8601 UTC timestamps. validFrom and
 * validUntil bound the key's signing-validity interval. retiredAt and
 * revokedAt are the effective instants at which historical signing use stops
 * being acceptable. A retired/revoked key can remain acceptable for an older
 * signature only when the provider supplies the corresponding effective time
 * and the signature's asserted timestamp predates it.
 */
export interface TrustedKeyResolution {
  id: KeyId;
  publicKey: string;
  status: TrustedKeyStatus;
  validFrom?: string;
  validUntil?: string;
  retiredAt?: string;
  revokedAt?: string;
}

/** A trust-source resolution for a signer identity and its complete key set. */
export interface TrustedSignerResolution {
  signerId: MajikKeyFingerprint;
  identityStatus: IdentityTrustStatus;
  authorizedPurposes: readonly TrustPurpose[];
  keys: readonly TrustedKeyResolution[];
  /** Optional validity bounds for this purpose-specific authorization result. */
  authorizationValidFrom?: string;
  authorizationValidUntil?: string;
  /** Stable caller-defined identifier for the trust source; not a trust proof by itself. */
  sourceId?: string;
}

/** Request made only when an application explicitly supplies a TrustProvider. */
export interface TrustProviderRequest {
  signerId: MajikKeyFingerprint;
  purpose: TrustPurpose;
  algorithms: readonly KeyId[];
  /** Timestamp asserted by the signed record; not itself proof of trusted time. */
  signedAt?: string;
  /** Time at which the caller is evaluating trust and resolving current status. */
  verificationTime?: string;
}

/**
 * Caller-supplied identity and key-lifecycle resolver.
 *
 * The SDK never creates a provider or performs implicit network discovery.
 * A provider may use local or remote sources; that behavior remains under the
 * application's control. Return undefined when no authoritative record exists.
 */
export interface TrustProvider {
  /** Performs the resolve signer operation for this V3 implementation. */
  resolveSigner(
    request: TrustProviderRequest,
  ): TrustedSignerResolution | null | undefined | Promise<TrustedSignerResolution | null | undefined>;
}

/** Time context used when evaluating a provider resolution for a signed record. */
export interface TrustEvaluationContext {
  /** Signed record/seal timestamp being evaluated against lifecycle boundaries. */
  signedAt?: string;
  /** Caller-selected verification time; useful to provider implementations for freshness checks. */
  verificationTime?: string;
}

/** Overall trust result assigned by the caller-configured trust evaluation process. */
export type TrustEvaluationStatus = "trusted" | "untrusted" | "unknown";

/** Stable reason identifiers explaining why a signer or key trust evaluation produced its outcome. */
export type TrustReasonCode =
  | "provider-not-found"
  | "provider-response-invalid"
  | "identity-untrusted"
  | "identity-unknown"
  | "purpose-not-authorized"
  | "authorization-not-yet-valid"
  | "authorization-expired"
  | "authorization-time-unknown"
  | "key-set-mismatch"
  | "key-not-yet-valid"
  | "key-expired"
  | "key-revoked"
  | "key-retired"
  | "key-status-unknown"
  | "key-lifecycle-time-unknown"
  | "signing-time-not-attested";

/** Structured trust result. It is independent from cryptographic verification. */
export interface TrustEvaluation {
  status: TrustEvaluationStatus;
  identityTrusted: boolean;
  authorized: boolean;
  keySetMatched: boolean;
  keyStatuses: readonly {
    id: KeyId;
    /** Current state reported by the provider. */
    status: TrustedKeyStatus;
    /** Whether the key was within its permitted signing lifecycle at signedAt. */
    validAtSigning: "valid" | "invalid" | "unknown";
  }[];
  reasonCodes: readonly TrustReasonCode[];
  /** True when historical lifecycle acceptance depends on a signing time not independently attested. */
  timeEvidenceRequired: boolean;
  signedAt?: string;
  evaluatedAt?: string;
  /** Independently verified timestamp used for historical key/authorization lifecycle evaluation. */
  timeEvidenceTimestamp?: string;
  sourceId?: string;
}

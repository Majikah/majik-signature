import type { KeyId } from "@majikah/majik-key";

/** Current deployment policy for an algorithm independently of its registry maturity. */
export type SignatureAlgorithmLifecycleStatus =
  | "active"
  | "verify-only"
  | "disabled"
  | "unknown";

/** Operation for which algorithm availability is being evaluated. */
export type SignatureAlgorithmOperation = "sign" | "verify";

/** Caller-owned algorithm policy lookup. */
export interface SignatureAlgorithmPolicyRequest {
  algorithm: KeyId;
  operation: SignatureAlgorithmOperation;
}

/** Resolution returned by an application-controlled algorithm policy source. */
export interface SignatureAlgorithmPolicyResolution {
  algorithm: KeyId;
  status: SignatureAlgorithmLifecycleStatus;
  /** Stable caller-defined policy identifier; descriptive metadata, not a proof. */
  sourceId?: string;
  /** Optional reason safe for logs and diagnostics. */
  reason?: string;
}

/**
 * Caller-supplied algorithm lifecycle policy.
 *
 * The SDK performs no implicit network lookup. The application may implement
 * this provider using a local allowlist, governance policy, remote policy
 * service, or a time-aware archival policy.
 */
export interface SignatureAlgorithmPolicyProvider {
  resolveAlgorithm(
    request: SignatureAlgorithmPolicyRequest,
  ):
    | SignatureAlgorithmPolicyResolution
    | null
    | undefined
    | Promise<SignatureAlgorithmPolicyResolution | null | undefined>;
}

/** Machine-readable result from one lifecycle policy lookup. */
export interface SignatureAlgorithmPolicyEvaluation {
  algorithm: KeyId;
  operation: SignatureAlgorithmOperation;
  status: SignatureAlgorithmLifecycleStatus;
  allowed: boolean;
  sourceId?: string;
  reason?: string;
}

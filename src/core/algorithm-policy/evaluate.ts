import { isPlainDataRecord } from "../security/untrusted-input.js";
import type {
  SignatureAlgorithmLifecycleStatus,
  SignatureAlgorithmPolicyEvaluation,
  SignatureAlgorithmPolicyProvider,
  SignatureAlgorithmPolicyRequest,
  SignatureAlgorithmPolicyResolution,
} from "./types.js";

const MAX_SOURCE_ID_CHARS = 128;
const MAX_REASON_CHARS = 512;

function isLifecycleStatus(value: unknown): value is SignatureAlgorithmLifecycleStatus {
  return value === "active" || value === "verify-only" ||
    value === "disabled" || value === "unknown";
}

function denied(
  request: SignatureAlgorithmPolicyRequest,
  status: SignatureAlgorithmLifecycleStatus,
  reason: string,
  sourceId?: string,
): SignatureAlgorithmPolicyEvaluation {
  return {
    algorithm: request.algorithm,
    operation: request.operation,
    status,
    allowed: false,
    ...(sourceId !== undefined ? { sourceId } : {}),
    reason,
  };
}

/**
 * Evaluate a single algorithm operation against an optional external provider.
 * Without a provider, existing registry/local policy behavior is preserved.
 */
export async function evaluateSignatureAlgorithmPolicy(
  request: SignatureAlgorithmPolicyRequest,
  provider?: SignatureAlgorithmPolicyProvider,
): Promise<SignatureAlgorithmPolicyEvaluation> {
  if (request.operation !== "sign" && request.operation !== "verify") {
    throw new TypeError("Algorithm policy operation must be sign or verify");
  }
  if (!provider) {
    return {
      algorithm: request.algorithm,
      operation: request.operation,
      status: "active",
      allowed: true,
      sourceId: "local-registry-default",
    };
  }

  let resolution: SignatureAlgorithmPolicyResolution | null | undefined;
  try {
    resolution = await provider.resolveAlgorithm(request);
  } catch (error) {
    return denied(
      request,
      "unknown",
      error instanceof Error
        ? "Algorithm policy provider failed: " + error.message.slice(0, MAX_REASON_CHARS)
        : "Algorithm policy provider failed",
    );
  }
  if (resolution === null || resolution === undefined) {
    return denied(request, "unknown", "Algorithm lifecycle policy was not found");
  }
  if (
    !isPlainDataRecord(resolution) ||
    resolution.algorithm !== request.algorithm ||
    !isLifecycleStatus(resolution.status) ||
    (resolution.sourceId !== undefined &&
      (typeof resolution.sourceId !== "string" || resolution.sourceId.length === 0 ||
       resolution.sourceId.length > MAX_SOURCE_ID_CHARS)) ||
    (resolution.reason !== undefined &&
      (typeof resolution.reason !== "string" || resolution.reason.length > MAX_REASON_CHARS))
  ) {
    return denied(request, "unknown", "Algorithm lifecycle provider returned a malformed or mismatched resolution");
  }

  const allowed = request.operation === "sign"
    ? resolution.status === "active"
    : resolution.status === "active" || resolution.status === "verify-only";
  if (allowed) {
    return {
      algorithm: request.algorithm,
      operation: request.operation,
      status: resolution.status,
      allowed: true,
      ...(resolution.sourceId !== undefined ? { sourceId: resolution.sourceId } : {}),
      ...(resolution.reason !== undefined ? { reason: resolution.reason } : {}),
    };
  }

  const reason = resolution.reason ?? (
    resolution.status === "verify-only"
      ? "Algorithm is verify-only; new signatures are prohibited"
      : resolution.status === "disabled"
        ? "Algorithm is disabled by caller policy"
        : "Algorithm lifecycle status is unknown"
  );
  return denied(request, resolution.status, reason, resolution.sourceId);
}

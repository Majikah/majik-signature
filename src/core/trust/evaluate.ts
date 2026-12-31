import { isDenseDataArray, isPlainDataRecord } from "../security/untrusted-input.js";
import type {
  TrustEvaluation,
  TrustEvaluationContext,
  TrustPurpose,
  TrustReasonCode,
  TrustSubject,
  TrustedKeyResolution,
  TrustedKeyStatus,
  TrustedSignerResolution,
} from "./types.js";

const MAX_TRUST_KEYS = 32;
const MAX_SOURCE_ID_CHARS = 128;
const MAX_TIMESTAMP_CHARS = 64;

type InternalTrustEvaluationContext = TrustEvaluationContext & { trustedTime?: string };
type TimeDecision = "valid" | "invalid" | "unknown";

function isIdentityTrustStatus(value: unknown): value is "trusted" | "untrusted" | "unknown" {
  return value === "trusted" || value === "untrusted" || value === "unknown";
}

function isKeyStatus(value: unknown): value is TrustedKeyStatus {
  return value === "active" || value === "retired" || value === "revoked" || value === "unknown";
}

function isCanonicalTimestamp(value: unknown): value is string {
  if (typeof value !== "string" || value.length === 0 || value.length > MAX_TIMESTAMP_CHARS) {
    return false;
  }
  const milliseconds = Date.parse(value);
  return Number.isFinite(milliseconds) && new Date(milliseconds).toISOString() === value;
}

function validOptionalTimestamp(value: unknown): boolean {
  return value === undefined || isCanonicalTimestamp(value);
}

function validateTimeRange(start: unknown, end: unknown): boolean {
  if (!validOptionalTimestamp(start) || !validOptionalTimestamp(end)) return false;
  if (typeof start === "string" && typeof end === "string") {
    return Date.parse(start) <= Date.parse(end);
  }
  return true;
}

function result(
  status: TrustEvaluation["status"],
  identityTrusted: boolean,
  authorized: boolean,
  keySetMatched: boolean,
  keyStatuses: TrustEvaluation["keyStatuses"],
  reasonCodes: readonly TrustReasonCode[],
  context: InternalTrustEvaluationContext,
  sourceId?: string,
  timeEvidenceRequired = false,
): TrustEvaluation {
  return Object.freeze({
    status,
    identityTrusted,
    authorized,
    keySetMatched,
    keyStatuses: Object.freeze(keyStatuses.map((entry) => Object.freeze({ ...entry }))),
    reasonCodes: Object.freeze([...new Set(reasonCodes)]),
    timeEvidenceRequired,
    ...(context.signedAt !== undefined ? { signedAt: context.signedAt } : {}),
    ...(context.verificationTime !== undefined ? { evaluatedAt: context.verificationTime } : {}),
    ...(context.trustedTime !== undefined ? { timeEvidenceTimestamp: context.trustedTime } : {}),
    ...(sourceId !== undefined ? { sourceId } : {}),
  });
}

function evaluateAuthorizationTime(
  resolution: TrustedSignerResolution,
  signedAt: string | undefined,
  verificationTime: string | undefined,
  trustedTime: string | undefined,
): { decision: TimeDecision; reason?: TrustReasonCode; requiresTrustedTime?: boolean } {
  const { authorizationValidFrom: validFrom, authorizationValidUntil: validUntil } = resolution;
  if (validFrom === undefined && validUntil === undefined) return { decision: "valid" };
  const lifecycleTime = trustedTime ?? signedAt;
  if (lifecycleTime === undefined) return { decision: "unknown", reason: "authorization-time-unknown" };
  const lifecycleMs = Date.parse(lifecycleTime);
  if (validFrom !== undefined && lifecycleMs < Date.parse(validFrom)) {
    return { decision: "invalid", reason: "authorization-not-yet-valid" };
  }
  if (validUntil !== undefined && lifecycleMs > Date.parse(validUntil)) {
    return { decision: "invalid", reason: "authorization-expired" };
  }
  if (!trustedTime && validUntil !== undefined && (
    verificationTime === undefined || Date.parse(verificationTime) > Date.parse(validUntil)
  )) {
    return { decision: "valid", requiresTrustedTime: true };
  }
  return { decision: "valid" };
}

function evaluateKeyAtSigningTime(
  key: TrustedKeyResolution,
  signedAt: string | undefined,
  verificationTime: string | undefined,
  trustedTime: string | undefined,
): { validAtSigning: TimeDecision; reason?: TrustReasonCode; requiresTrustedTime?: boolean } {
  if (key.status === "unknown") {
    return { validAtSigning: "unknown", reason: "key-status-unknown" };
  }
  const lifecycleTime = trustedTime ?? signedAt;
  if (lifecycleTime === undefined && (
    key.validFrom !== undefined ||
    key.validUntil !== undefined ||
    key.retiredAt !== undefined ||
    key.revokedAt !== undefined
  )) {
    return { validAtSigning: "unknown", reason: "key-lifecycle-time-unknown" };
  }

  if (lifecycleTime !== undefined) {
    const signedAtMs = Date.parse(lifecycleTime);
    if (key.validFrom !== undefined && signedAtMs < Date.parse(key.validFrom)) {
      return { validAtSigning: "invalid", reason: "key-not-yet-valid" };
    }
    if (key.validUntil !== undefined && signedAtMs > Date.parse(key.validUntil)) {
      return { validAtSigning: "invalid", reason: "key-expired" };
    }
    const expiredNow = key.validUntil !== undefined && (
      verificationTime === undefined || Date.parse(verificationTime) > Date.parse(key.validUntil)
    );
    if (key.revokedAt !== undefined && signedAtMs >= Date.parse(key.revokedAt)) {
      return { validAtSigning: "invalid", reason: "key-revoked" };
    }
    if (key.retiredAt !== undefined && signedAtMs >= Date.parse(key.retiredAt)) {
      return { validAtSigning: "invalid", reason: "key-retired" };
    }
    // The asserted record timestamp is not proof that a signature predates
    // retirement/revocation. Preserve the temporal result, but require a
    // separately verified trusted-time attestation before calling it trusted.
    if (key.status === "revoked") {
      return key.revokedAt === undefined
        ? { validAtSigning: "invalid", reason: "key-revoked" }
        : trustedTime
          ? { validAtSigning: "valid" }
          : { validAtSigning: "valid", requiresTrustedTime: true };
    }
    if (key.status === "retired") {
      return key.retiredAt === undefined
        ? { validAtSigning: "invalid", reason: "key-retired" }
        : trustedTime
          ? { validAtSigning: "valid" }
          : { validAtSigning: "valid", requiresTrustedTime: true };
    }
    return { validAtSigning: "valid", ...(!trustedTime && expiredNow ? { requiresTrustedTime: true } : {}) };
  }

  if (key.status === "revoked") {
    return { validAtSigning: "invalid", reason: "key-revoked" };
  }
  if (key.status === "retired") {
    return { validAtSigning: "invalid", reason: "key-retired" };
  }
  return { validAtSigning: "valid" };
}

/**
 * Evaluate a record's identity, purpose authorization, and exact public-key
 * set against one caller-supplied trust resolution.
 *
 * Lifecycle windows are evaluated against the record's asserted signing time.
 * Historical acceptance of a retired/revoked key requires an explicit
 * retiredAt/revokedAt effective time. This does not prove that signedAt is
 * trustworthy: trusted-time evidence is a separate protocol result.
 */
export function evaluateSignerTrust(
  subject: TrustSubject,
  resolution: TrustedSignerResolution | null | undefined,
  purpose: TrustPurpose,
  context: TrustEvaluationContext = {},
): TrustEvaluation {
  return evaluateSignerTrustInternal(subject, resolution, purpose, context);
}

/**
 * Internal-only entry point. It is deliberately not re-exported from the public
 * trust index; the V3 envelope calls it only after verifying a trusted,
 * signature-scope TSA token.
 */
export function evaluateSignerTrustWithTrustedTime(
  subject: TrustSubject,
  resolution: TrustedSignerResolution | null | undefined,
  purpose: TrustPurpose,
  context: TrustEvaluationContext,
  trustedTime: string,
): TrustEvaluation {
  if (!isCanonicalTimestamp(trustedTime)) {
    throw new TypeError("Trusted time evidence must be a canonical ISO 8601 UTC timestamp");
  }
  return evaluateSignerTrustInternal(subject, resolution, purpose, { ...context, trustedTime });
}

function evaluateSignerTrustInternal(
  subject: TrustSubject,
  resolution: TrustedSignerResolution | null | undefined,
  purpose: TrustPurpose,
  context: InternalTrustEvaluationContext,
): TrustEvaluation {
  if (
    (context.signedAt !== undefined && !isCanonicalTimestamp(context.signedAt)) ||
    (context.verificationTime !== undefined && !isCanonicalTimestamp(context.verificationTime)) ||
    (context.trustedTime !== undefined && !isCanonicalTimestamp(context.trustedTime))
  ) {
    throw new TypeError("Trust evaluation times must be canonical ISO 8601 UTC timestamps");
  }

  if (resolution === null || resolution === undefined) {
    return result("unknown", false, false, false, [], ["provider-not-found"], context);
  }

  if (
    !isPlainDataRecord(resolution) ||
    typeof resolution.signerId !== "string" ||
    !isIdentityTrustStatus(resolution.identityStatus) ||
    !Array.isArray(resolution.authorizedPurposes) ||
    !isDenseDataArray(resolution.authorizedPurposes, 8) ||
    !isDenseDataArray(resolution.keys, MAX_TRUST_KEYS) ||
    !validateTimeRange(resolution.authorizationValidFrom, resolution.authorizationValidUntil) ||
    (resolution.sourceId !== undefined &&
      (typeof resolution.sourceId !== "string" || resolution.sourceId.length === 0 ||
        resolution.sourceId.length > MAX_SOURCE_ID_CHARS))
  ) {
    return result("unknown", false, false, false, [], ["provider-response-invalid"], context);
  }

  const sourceId = resolution.sourceId;
  const reasons: TrustReasonCode[] = [];
  const identityTrusted = resolution.identityStatus === "trusted";
  if (!identityTrusted) {
    reasons.push(resolution.identityStatus === "untrusted" ? "identity-untrusted" : "identity-unknown");
  }

  const purposeAuthorized = resolution.authorizedPurposes.includes(purpose);
  const authorizationTime = purposeAuthorized
    ? evaluateAuthorizationTime(resolution, context.signedAt, context.verificationTime, context.trustedTime)
    : { decision: "invalid" as const, reason: "purpose-not-authorized" as const };
  const authorized = purposeAuthorized && authorizationTime.decision === "valid";
  if (!purposeAuthorized) reasons.push("purpose-not-authorized");
  else if (authorizationTime.reason) reasons.push(authorizationTime.reason);
  let timeEvidenceRequired = authorizationTime.requiresTrustedTime === true;
  if (timeEvidenceRequired) reasons.push("signing-time-not-attested");

  if (resolution.signerId !== subject.signerId) {
    reasons.push("key-set-mismatch");
  }

  const resolvedKeys = new Map<string, TrustedKeyResolution>();
  let malformedKeys = false;
  for (const entry of resolution.keys) {
    if (
      !isPlainDataRecord(entry) ||
      typeof entry.id !== "string" ||
      typeof entry.publicKey !== "string" ||
      !isKeyStatus(entry.status) ||
      resolvedKeys.has(entry.id) ||
      !validateTimeRange(entry.validFrom, entry.validUntil) ||
      !validOptionalTimestamp(entry.retiredAt) ||
      !validOptionalTimestamp(entry.revokedAt)
    ) {
      malformedKeys = true;
      break;
    }
    resolvedKeys.set(entry.id, entry);
  }

  if (malformedKeys) {
    return result("unknown", identityTrusted, authorized, false, [], [
      ...reasons,
      "provider-response-invalid",
    ], context, sourceId);
  }

  const keyStatuses: Array<TrustEvaluation["keyStatuses"][number]> = [];
  let keySetMatched = resolvedKeys.size === subject.keys.length &&
    resolution.keys.length === subject.keys.length;

  for (const key of subject.keys) {
    const resolved = resolvedKeys.get(key.id);
    if (!resolved || resolved.publicKey !== key.publicKey) {
      keySetMatched = false;
      keyStatuses.push({ id: key.id, status: "unknown", validAtSigning: "unknown" });
      continue;
    }
    const temporal = evaluateKeyAtSigningTime(resolved, context.signedAt, context.verificationTime, context.trustedTime);
    keyStatuses.push({
      id: key.id,
      status: resolved.status,
      validAtSigning: temporal.validAtSigning,
    });
    if (temporal.reason) reasons.push(temporal.reason);
    if (temporal.requiresTrustedTime) timeEvidenceRequired = true;
  }

  if (timeEvidenceRequired) reasons.push("signing-time-not-attested");

  if (!keySetMatched && !reasons.includes("key-set-mismatch")) {
    reasons.push("key-set-mismatch");
  }

  const explicitlyUntrusted = reasons.some((code) =>
    code === "identity-untrusted" ||
    code === "purpose-not-authorized" ||
    code === "authorization-not-yet-valid" ||
    code === "authorization-expired" ||
    code === "key-set-mismatch" ||
    code === "key-not-yet-valid" ||
    code === "key-expired" ||
    code === "key-revoked" ||
    code === "key-retired",
  );
  const indeterminate = reasons.length > 0;
  const status = explicitlyUntrusted ? "untrusted" : indeterminate ? "unknown" : "trusted";

  return result(
    status,
    identityTrusted,
    authorized,
    keySetMatched,
    keyStatuses,
    reasons,
    context,
    sourceId,
    timeEvidenceRequired,
  );
}

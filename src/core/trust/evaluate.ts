import { isDenseDataArray, isPlainDataRecord } from "../security/untrusted-input.js";
import type {
  TrustEvaluation,
  TrustPurpose,
  TrustReasonCode,
  TrustSubject,
  TrustedKeyStatus,
  TrustedSignerResolution,
} from "./types.js";

const MAX_TRUST_KEYS = 32;
const MAX_SOURCE_ID_CHARS = 128;

function isIdentityTrustStatus(value: unknown): value is "trusted" | "untrusted" | "unknown" {
  return value === "trusted" || value === "untrusted" || value === "unknown";
}

function isKeyStatus(value: unknown): value is TrustedKeyStatus {
  return value === "active" || value === "retired" || value === "revoked" || value === "unknown";
}

function result(
  status: TrustEvaluation["status"],
  identityTrusted: boolean,
  authorized: boolean,
  keySetMatched: boolean,
  keyStatuses: TrustEvaluation["keyStatuses"],
  reasonCodes: readonly TrustReasonCode[],
  sourceId?: string,
): TrustEvaluation {
  return Object.freeze({
    status,
    identityTrusted,
    authorized,
    keySetMatched,
    keyStatuses: Object.freeze(keyStatuses.map((entry) => Object.freeze({ ...entry }))),
    reasonCodes: Object.freeze([...new Set(reasonCodes)]),
    ...(sourceId !== undefined ? { sourceId } : {}),
  });
}

/**
 * Evaluate a record's identity, authorization purpose, and exact public-key
 * set against one caller-supplied trust resolution.
 *
 * Active keys may be trusted for the requested purpose. Retired and unknown
 * key states remain indeterminate until a separately verified historical-time
 * policy is available. Revoked keys are untrusted. This function never treats
 * an embedded key or a signed timestamp string as an external trust source.
 */
export function evaluateSignerTrust(
  subject: TrustSubject,
  resolution: TrustedSignerResolution | null | undefined,
  purpose: TrustPurpose,
): TrustEvaluation {
  if (resolution === null || resolution === undefined) {
    return result("unknown", false, false, false, [], ["provider-not-found"]);
  }

  if (
    !isPlainDataRecord(resolution) ||
    typeof resolution.signerId !== "string" ||
    !isIdentityTrustStatus(resolution.identityStatus) ||
    !Array.isArray(resolution.authorizedPurposes) ||
    !isDenseDataArray(resolution.authorizedPurposes, 8) ||
    !isDenseDataArray(resolution.keys, MAX_TRUST_KEYS) ||
    (resolution.sourceId !== undefined &&
      (typeof resolution.sourceId !== "string" || resolution.sourceId.length === 0 ||
        resolution.sourceId.length > MAX_SOURCE_ID_CHARS))
  ) {
    return result("unknown", false, false, false, [], ["provider-response-invalid"]);
  }

  const sourceId = resolution.sourceId;
  const reasons: TrustReasonCode[] = [];
  const identityTrusted = resolution.identityStatus === "trusted";
  if (!identityTrusted) {
    reasons.push(resolution.identityStatus === "untrusted" ? "identity-untrusted" : "identity-unknown");
  }

  const authorized = resolution.authorizedPurposes.includes(purpose);
  if (!authorized) reasons.push("purpose-not-authorized");

  if (resolution.signerId !== subject.signerId) {
    reasons.push("key-set-mismatch");
  }

  const resolvedKeys = new Map<string, { publicKey: string; status: TrustedKeyStatus }>();
  let malformedKeys = false;
  for (const entry of resolution.keys) {
    if (
      !isPlainDataRecord(entry) ||
      typeof entry.id !== "string" ||
      typeof entry.publicKey !== "string" ||
      !isKeyStatus(entry.status) ||
      resolvedKeys.has(entry.id)
    ) {
      malformedKeys = true;
      break;
    }
    resolvedKeys.set(entry.id, { publicKey: entry.publicKey, status: entry.status });
  }

  if (malformedKeys) {
    return result("unknown", identityTrusted, authorized, false, [], [
      ...reasons,
      "provider-response-invalid",
    ], sourceId);
  }

  const keyStatuses: Array<TrustEvaluation["keyStatuses"][number]> = [];
  let keySetMatched = resolvedKeys.size === subject.keys.length &&
    resolution.keys.length === subject.keys.length;

  for (const key of subject.keys) {
    const resolved = resolvedKeys.get(key.id);
    if (!resolved || resolved.publicKey !== key.publicKey) {
      keySetMatched = false;
      keyStatuses.push({ id: key.id, status: "unknown" });
      continue;
    }
    keyStatuses.push({ id: key.id, status: resolved.status });
    if (resolved.status === "revoked") reasons.push("key-revoked");
    else if (resolved.status === "retired") reasons.push("key-retired");
    else if (resolved.status === "unknown") reasons.push("key-status-unknown");
  }

  if (!keySetMatched && !reasons.includes("key-set-mismatch")) {
    reasons.push("key-set-mismatch");
  }

  const explicitlyUntrusted = reasons.some((code) =>
    code === "identity-untrusted" ||
    code === "purpose-not-authorized" ||
    code === "key-set-mismatch" ||
    code === "key-revoked",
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
    sourceId,
  );
}

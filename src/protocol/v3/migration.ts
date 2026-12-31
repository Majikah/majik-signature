/**
 * Explicit V1/V2 evidence preservation for V3 migrations.
 *
 * This helper does not upgrade, translate, or re-sign legacy signatures. It
 * wraps the exact original bytes and their digest so applications can retain
 * them while invoking the historical version-specific verifier.
 */
import { base64ToBytes, bytesToBase64, HASH_ALGORITHM_ID, MajikHash, type MajikHashJSON } from "../../core/hash/index.js";
import { MAX_ENVELOPE_BYTES } from "../../core/constants.js";
import { isPlainDataRecord } from "../../core/security/untrusted-input.js";

/** Encoding label for preserved V1/V2 source artifacts. This identifies the original representation; it does not convert or re-sign the artifact. */
export type LegacyArtifactEncodingV3 = "json" | "cbor" | "mjksig";

/** Evidence record describing the source version and encoding of a preserved legacy artifact. It explicitly records that legacy signatures were not reissued. */
export interface LegacyArtifactEvidenceV3 {
  sourceVersion: 1 | 2;
  sourceEncoding: LegacyArtifactEncodingV3;
  sourceBytes: string;
  sourceHash: MajikHashJSON;
  importedAt: string;
  requiresLegacyVerification: true;
  legacySignaturesReissued: false;
}

/** Result of checking that preserved legacy bytes match their recorded evidence. A successful byte check is not a substitute for V1/V2 signature verification. */
export interface LegacyMigrationVerificationV3 {
  valid: boolean;
  sourceVersion: 1 | 2;
  sourceHash: MajikHashJSON;
  reason?: string;
}

function exactBytes(input: Uint8Array | string): Uint8Array {
  const bytes = typeof input === "string" ? new TextEncoder().encode(input) : input;
  if (!(bytes instanceof Uint8Array) || bytes.byteLength === 0 || bytes.byteLength > MAX_ENVELOPE_BYTES) {
    throw new TypeError("Legacy artifact must be non-empty bytes within the envelope size limit");
  }
  return Uint8Array.from(bytes);
}

function assertExactKeys(value: Record<string, unknown>, allowed: readonly string[], field: string): void {
  const keys = new Set(allowed);
  const unexpected = Object.keys(value).filter((key) => !keys.has(key));
  if (unexpected.length > 0) {
    throw new TypeError(`${field} contains unsupported field(s): ${unexpected.join(", ")}`);
  }
}

/** Preserve exact legacy artifact bytes without changing their declared protocol version. */
export function preserveLegacyArtifactForV3(
  input: Uint8Array | string,
  options: {
    sourceVersion: 1 | 2;
    sourceEncoding: LegacyArtifactEncodingV3;
    importedAt?: string;
  },
): LegacyArtifactEvidenceV3 {
  if (!isPlainDataRecord(options)) {
    throw new TypeError("Legacy preservation options must be a plain data object");
  }
  assertExactKeys(options as unknown as Record<string, unknown>, ["sourceVersion", "sourceEncoding", "importedAt"], "legacy preservation options");
  if (options.sourceVersion !== 1 && options.sourceVersion !== 2) {
    throw new TypeError("Only V1 and V2 artifacts can be preserved by this migration helper");
  }
  if (!["json", "cbor", "mjksig"].includes(options.sourceEncoding)) {
    throw new TypeError("Unsupported legacy artifact encoding");
  }
  const bytes = exactBytes(input);
  const importedAt = options.importedAt ?? new Date().toISOString();
  if (!Number.isFinite(Date.parse(importedAt)) || new Date(Date.parse(importedAt)).toISOString() !== importedAt) {
    throw new TypeError("importedAt must be a canonical ISO 8601 timestamp");
  }
  return {
    sourceVersion: options.sourceVersion,
    sourceEncoding: options.sourceEncoding,
    sourceBytes: bytesToBase64(bytes),
    sourceHash: MajikHash.digest(bytes, HASH_ALGORITHM_ID.SHA_256).toJSON(),
    importedAt,
    requiresLegacyVerification: true,
    legacySignaturesReissued: false,
  };
}

/**
 * Check byte-preservation integrity only. A true result is not a signature
 * verification; the original V1/V2 verifier must still validate the artifact.
 */
export function verifyLegacyArtifactEvidenceV3(
  evidence: LegacyArtifactEvidenceV3,
): LegacyMigrationVerificationV3 {
  if (!isPlainDataRecord(evidence)) {
    throw new TypeError("Legacy migration evidence must be a plain data object");
  }
  assertExactKeys(
    evidence as unknown as Record<string, unknown>,
    ["sourceVersion", "sourceEncoding", "sourceBytes", "sourceHash", "importedAt", "requiresLegacyVerification", "legacySignaturesReissued"],
    "legacy migration evidence",
  );
  if ((evidence.sourceVersion !== 1 && evidence.sourceVersion !== 2) ||
      (evidence.sourceEncoding !== "json" && evidence.sourceEncoding !== "cbor" && evidence.sourceEncoding !== "mjksig") ||
      typeof evidence.importedAt !== "string" ||
      !Number.isFinite(Date.parse(evidence.importedAt)) ||
      new Date(Date.parse(evidence.importedAt)).toISOString() !== evidence.importedAt ||
      evidence.requiresLegacyVerification !== true ||
      evidence.legacySignaturesReissued !== false ||
      typeof evidence.sourceBytes !== "string" ||
      evidence.sourceBytes.length === 0 ||
      evidence.sourceBytes.length > Math.ceil(MAX_ENVELOPE_BYTES / 3) * 4) {
    throw new TypeError("Legacy migration evidence metadata is malformed");
  }
  const bytes = base64ToBytes(evidence.sourceBytes);
  if (bytesToBase64(bytes) !== evidence.sourceBytes || bytes.byteLength === 0 || bytes.byteLength > MAX_ENVELOPE_BYTES) {
    throw new TypeError("Legacy source bytes are not canonical Base64 or exceed the size limit");
  }
  const expected = MajikHash.fromJSON(evidence.sourceHash);
  if (expected.alg !== HASH_ALGORITHM_ID.SHA_256) {
    throw new TypeError("Legacy source integrity hashes must use SHA-256");
  }
  const actual = MajikHash.digest(bytes, HASH_ALGORITHM_ID.SHA_256);
  return {
    valid: actual.equals(expected),
    sourceVersion: evidence.sourceVersion,
    sourceHash: expected.toJSON(),
    ...(!actual.equals(expected) ? { reason: "Legacy source bytes do not match the retained source hash" } : {}),
  };
}

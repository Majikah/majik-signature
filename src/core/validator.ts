/**
 * validator.ts
 * Input validation and assertion helpers for MajikSignature.
 */

import { ISODateString } from "@majikah/majik-key";
import { isDenseDataArray, isPlainDataRecord } from "./security/untrusted-input.js";
import { base64ToBytes, bytesToBase64 } from "./hash/index.js";
import { HashValidator } from "./hash/validator.js";
import { HASH_ALGORITHM_ID } from "./hash/registry.js";
import { SignatureValidator } from "./signature/validator.js";
import {
  MAJIK_SIGNATURE_VERSION,
  MAJIK_ENVELOPE_VERSION,
  SEAL_HASH_HEX_LEN,
  SHA256_DIGEST_BYTES,
  MAX_SIGNER_ID_CHARS,
  MAX_CONTENT_TYPE_CHARS,
  MAX_TIMESTAMP_CHARS,
  MAX_TSA_FIELD_CHARS,
  MAX_SIGNATURES_PER_ENVELOPE,
  MAX_ALLOWLIST_ENTRIES,
  MAX_TSA_SIGNATURE_NESTING,
} from "../core/constants.js";
import {
  MajikSignatureValidationError,
} from "../core/errors.js";
import type {
  ExpectedSigner,
  MajikSignatureJSON,
  MajikSignerPublicKeys,
  MajikTimestamp,
  MajikTSAPayload,
  MultiSigEnvelope,
} from "../protocol/v1/types.js";

/**
 * Shared structural and cryptographic-input validation rules for the public API.
 * These helpers validate shape and bounds; they do not establish trust in a
 * signer or independently verify a signature.
 */
export class MajikSignatureValidator {
  // ── Assertions ──────────────────────────────────────────────────────────────

  /** Throw a field-aware validation error when an arbitrary condition is false. */
  static assert(
    condition: unknown,
    message: string,
    field?: string,
  ): asserts condition {
    if (!condition) throw new MajikSignatureValidationError(message, field);
  }

  /** Assert that a required value is neither `null` nor `undefined`. */
  static assertDefined<T>(
    value: T | undefined | null,
    field: string,
  ): asserts value is T {
    if (value === undefined || value === null)
      throw new MajikSignatureValidationError(
        `${field} is required and must not be null or undefined`,
        field,
      );
  }

  /** Assert that a value is a non-empty string after trimming. */
  static assertNonEmptyString(
    value: unknown,
    field: string,
  ): asserts value is string {
    if (typeof value !== "string" || value.trim().length === 0)
      throw new MajikSignatureValidationError(
        `${field} must be a non-empty string`,
        field,
      );
  }

  /** Assert that a value is a Uint8Array and, when supplied, has the exact byte length. */
  static assertUint8Array(
    value: unknown,
    field: string,
    expectedLen?: number,
  ): asserts value is Uint8Array {
    if (!(value instanceof Uint8Array))
      throw new MajikSignatureValidationError(
        `${field} must be a Uint8Array`,
        field,
      );
    if (expectedLen !== undefined && value.length !== expectedLen)
      throw new MajikSignatureValidationError(
        `${field} must be exactly ${expectedLen} bytes (got ${value.length})`,
        field,
      );
  }

  /** Validate that an untrusted string is non-empty, within its character limit, and safe for metadata use. */
  static validateBoundedString(
    value: unknown,
    field: string,
    maxLength: number,
  ): asserts value is string {
    if (
      typeof value !== "string" ||
      value.trim().length === 0 ||
      value.length > maxLength ||
      /[\u0000-\u001f\u007f]/.test(value)
    ) {
      throw new MajikSignatureValidationError(
        `${field} must be a non-empty string of at most ${maxLength} characters without control characters`,
        field,
      );
    }
  }

  /** Validate canonical padded Base64 text and its expected decoded byte length. */
  static validateCanonicalBase64(
    value: unknown,
    field: string,
    expectedBytes: number,
  ): asserts value is string {
    const expectedChars = Math.ceil(expectedBytes / 3) * 4;
    if (typeof value !== "string" || value.length !== expectedChars) {
      throw new MajikSignatureValidationError(
        `${field} must be canonical base64 encoding of exactly ${expectedBytes} bytes`,
        field,
      );
    }

    try {
      const decoded = base64ToBytes(value);
      if (
        decoded.length !== expectedBytes ||
        bytesToBase64(decoded) !== value
      ) {
        throw new Error("non-canonical base64");
      }
    } catch (err) {
      throw new MajikSignatureValidationError(
        `${field} must be canonical base64 encoding of exactly ${expectedBytes} bytes`,
        field,
        err,
      );
    }
  }

  /** Validate the canonical timestamp representation accepted by the protocol. */
  static validateTimestamp(
    value: unknown,
    field = "timestamp",
  ): asserts value is string {
    if (
      typeof value !== "string" ||
      value.length === 0 ||
      value.length > MAX_TIMESTAMP_CHARS ||
      Number.isNaN(Date.parse(value))
    ) {
      throw new MajikSignatureValidationError(
        `${field} must be a valid ISO 8601 timestamp of at most ${MAX_TIMESTAMP_CHARS} characters`,
        field,
      );
    }
  }

  // ── Content validators ───────────────────────────────────────────────────────

  /** Validate raw signable content and reject unsupported or empty input. */
  static validateContent(
    content: Uint8Array | string,
    field = "content",
  ): void {
    if (typeof content === "string") {
      if (content.length === 0)
        throw new MajikSignatureValidationError(
          `${field} string must not be empty`,
          field,
        );
      return;
    }
    if (content instanceof Uint8Array) {
      if (content.length === 0)
        throw new MajikSignatureValidationError(
          `${field} Uint8Array must not be empty`,
          field,
        );
      return;
    }
    throw new MajikSignatureValidationError(
      `${field} must be a string or Uint8Array`,
      field,
    );
  }

  /** Validate an optional advisory content-type string; it is not an access-control policy. */
  static validateContentType(
    contentType: unknown,
    field = "contentType",
  ): void {
    if (contentType === undefined || contentType === null) return;
    if (
      typeof contentType !== "string" ||
      contentType.trim().length === 0 ||
      contentType.length > MAX_CONTENT_TYPE_CHARS ||
      /[\u0000-\u001f\u007f]/.test(contentType)
    )
      throw new MajikSignatureValidationError(
        `${field} must be a non-empty string of at most ${MAX_CONTENT_TYPE_CHARS} characters without control characters`,
        field,
      );
  }

  // ── Key validators ───────────────────────────────────────────────────────────

  /** Validate the signer fingerprint and exact Ed25519/ML-DSA-87 public-key sizes. */
  /** Validate signer fingerprint and registered Ed25519/ML-DSA-87 public-key sizes. */
  static validateSignerPublicKeys(keys: MajikSignerPublicKeys): void {
    MajikSignatureValidator.assertNonEmptyString(keys.signerId, "signerId");
    SignatureValidator.validatePublicKey("classic:ed25519", keys.edPublicKey, "edPublicKey");
    SignatureValidator.validatePublicKey("pq:ml-dsa-87", keys.mlDsaPublicKey, "mlDsaPublicKey");
  }

  /** Validate the Ed25519 private-key size registered for this implementation. */
  static validateEdSecretKey(key: Uint8Array): void {
    SignatureValidator.validatePrivateKey("classic:ed25519", key, "edSecretKey");
  }

  /** Validate the ML-DSA-87 private-key size registered for this implementation. */
  static validateMlDsaSecretKey(key: Uint8Array): void {
    SignatureValidator.validatePrivateKey("pq:ml-dsa-87", key, "mlDsaSecretKey");
  }

  // ── Per-signer envelope validator ────────────────────────────────────────────

  /** Validate the required and optional fields of a per-signer JSON record, including nested TSA limits. */
  static validateJSON(
    json: unknown,
    depth = 0,
  ): asserts json is MajikSignatureJSON {
    if (depth > MAX_TSA_SIGNATURE_NESTING) {
      throw new MajikSignatureValidationError(
        `TSA signature nesting exceeds the maximum depth of ${MAX_TSA_SIGNATURE_NESTING}`,
        "tsa",
      );
    }
    if (!isPlainDataRecord(json))
      throw new MajikSignatureValidationError(
        "Signature JSON must be a plain data object without accessors",
      );

    const j = json;

    if (j.version !== MAJIK_SIGNATURE_VERSION)
      throw new MajikSignatureValidationError(
        "Unsupported signature version",
        "version",
      );

    const requiredStrings: (keyof MajikSignatureJSON)[] = [
      "signerId",
      "signerEdPublicKey",
      "signerMlDsaPublicKey",
      "contentHash",
      "timestamp",
      "edSignature",
      "mlDsaSignature",
    ];

    for (const field of requiredStrings) {
      if (
        typeof j[field] !== "string" ||
        (j[field] as string).trim().length === 0
      )
        throw new MajikSignatureValidationError(
          `${field} must be a non-empty string`,
          field,
        );
    }

    MajikSignatureValidator.validateCanonicalBase64(
      j.signerId,
      "signerId",
      SHA256_DIGEST_BYTES,
    );
    SignatureValidator.validatePublicKey("classic:ed25519", j.signerEdPublicKey, "signerEdPublicKey");
    SignatureValidator.validatePublicKey("pq:ml-dsa-87", j.signerMlDsaPublicKey, "signerMlDsaPublicKey");
    HashValidator.validateBase64(j.contentHash, HASH_ALGORITHM_ID.SHA_256, "contentHash");
    SignatureValidator.validateSignature("classic:ed25519", j.edSignature, "edSignature");
    SignatureValidator.validateSignature("pq:ml-dsa-87", j.mlDsaSignature, "mlDsaSignature");
    MajikSignatureValidator.validateTimestamp(j.timestamp);

    if (j.contentType !== undefined) {
      if (j.contentType === null) {
        throw new MajikSignatureValidationError(
          "contentType must be a string if present",
          "contentType",
        );
      }
      MajikSignatureValidator.validateContentType(j.contentType);
    }
    if (j.validUntil !== undefined) {
      MajikSignatureValidator.validateValidUntil(j.validUntil as ISODateString);
    }
    if (j.versionChainHash !== undefined) {
      HashValidator.validateBase64(j.versionChainHash, HASH_ALGORITHM_ID.SHA_256, "versionChainHash");
    }
    if (j.sessionContextHash !== undefined) {
      MajikSignatureValidator.validateSessionContextHash(j.sessionContextHash);
    }
    if (j.allowlistHash !== undefined) {
      HashValidator.validateBase64(j.allowlistHash, HASH_ALGORITHM_ID.SHA_256, "allowlistHash");
    }
    if (j.tsa !== undefined) {
      MajikSignatureValidator.validateMajikTimestamp(j.tsa, depth + 1);
    }
  }

  // ── ExpectedSigner validator ─────────────────────────────────────────────────

  /** Validate one allowlist entry and its encoded signer public keys. */
  static validateExpectedSigner(
    entry: unknown,
    index?: number,
  ): asserts entry is ExpectedSigner {
    const label =
      index !== undefined ? `allowlist[${index}]` : "allowlist entry";

    if (!isPlainDataRecord(entry))
      throw new MajikSignatureValidationError(
        `${label} must be a plain data object without accessors`,
        label,
      );

    const e = entry;

    MajikSignatureValidator.validateCanonicalBase64(
      e.signerId,
      `${label}.signerId`,
      SHA256_DIGEST_BYTES,
    );
    SignatureValidator.validatePublicKey(
      "classic:ed25519",
      e.edPublicKey,
      `${label}.edPublicKey`,
    );
    SignatureValidator.validatePublicKey(
      "pq:ml-dsa-87",
      e.mlDsaPublicKey,
      `${label}.mlDsaPublicKey`,
    );
  }

  // ── Seal validator ───────────────────────────────────────────────────────────

  /**
   * Validate that a seal is structurally complete.
   * All three seal fields must be present together — partial seals are invalid.
   * Does NOT verify the seal hash cryptographically — call verifySeal() for that.
   */
  static validateSeal(env: MultiSigEnvelope): void {
    const hasSealHash = env.sealHash !== undefined;
    const hasSealTimestamp = env.sealTimestamp !== undefined;
    const hasSealedBy = env.sealedBy !== undefined;

    // All three must be present or all three must be absent
    const count = [hasSealHash, hasSealTimestamp, hasSealedBy].filter(
      Boolean,
    ).length;

    if (count > 0 && count < 3)
      throw new MajikSignatureValidationError(
        "Seal is incomplete — sealHash, sealTimestamp, and sealedBy must all be present together",
        "seal",
      );

    if (!hasSealHash) return; // no seal — nothing more to check

    if (
      typeof env.sealHash !== "string" ||
      env.sealHash.length !== SEAL_HASH_HEX_LEN ||
      !/^[0-9a-fA-F]+$/.test(env.sealHash)
    )
      throw new MajikSignatureValidationError(
        `sealHash must be exactly ${SEAL_HASH_HEX_LEN} hex chars (SHA3-512)`,
        "sealHash",
      );

    if (
      typeof env.sealTimestamp !== "string" ||
      env.sealTimestamp.length > MAX_TIMESTAMP_CHARS ||
      isNaN(new Date(env.sealTimestamp).getTime())
    )
      throw new MajikSignatureValidationError(
        "sealTimestamp must be a valid ISO 8601 date string",
        "sealTimestamp",
      );

    if (
      typeof env.sealedBy !== "string" ||
      env.sealedBy.trim().length === 0 ||
      env.sealedBy.length > MAX_SIGNER_ID_CHARS ||
      /[\u0000-\u001f\u007f]/.test(env.sealedBy)
    )
      throw new MajikSignatureValidationError(
        "sealedBy must be a non-empty string",
        "sealedBy",
      );
  }

  /** Validate the expected 128-character hexadecimal SHA3-512 seal digest. */
  static validateSealHash(hash: string): void {
    if (
      typeof hash !== "string" ||
      hash.length !== SEAL_HASH_HEX_LEN ||
      !/^[0-9a-fA-F]+$/.test(hash)
    )
      throw new MajikSignatureValidationError(
        `sealHash must be exactly ${SEAL_HASH_HEX_LEN} hex chars (SHA3-512)`,
        "sealHash",
      );
  }

  /** Assert that a supplied SignRoom session-context commitment is canonical Base64 SHA-256. */
  static validateSessionContextHash(value: unknown): asserts value is string {
    MajikSignatureValidator.validateCanonicalBase64(
      value,
      "sessionContextHash",
      SHA256_DIGEST_BYTES,
    );
  }

  /** Validate an optional ISO 8601 expiry timestamp before it enters the signed payload. */
  static validateValidUntil(value: ISODateString | undefined): void {
    if (value === undefined) return;
    if (
      typeof value !== "string" ||
      value.length > MAX_TIMESTAMP_CHARS ||
      Number.isNaN(Date.parse(value))
    ) {
      throw new MajikSignatureValidationError(
        "validUntil must be a valid ISO 8601 timestamp string",
        "validUntil",
      );
    }
  }

  // ── MultiSigEnvelope validator ───────────────────────────────────────────────

  /** Validate an entire envelope, including signature/allowlist counts and optional metadata consistency. */
  static validateMultiSigEnvelope(
    env: unknown,
  ): asserts env is MultiSigEnvelope {
    if (!isPlainDataRecord(env))
      throw new MajikSignatureValidationError(
        "MultiSigEnvelope must be a plain data object without accessors",
      );

    const e = env;

    if (e.version !== MAJIK_ENVELOPE_VERSION)
      throw new MajikSignatureValidationError(
        `Unsupported envelope version: ${e.version}`,
        "version",
      );

    if (!Array.isArray(e.signatures))
      throw new MajikSignatureValidationError(
        "MultiSigEnvelope.signatures must be an array",
        "signatures",
      );
    if (e.signatures.length > MAX_SIGNATURES_PER_ENVELOPE)
      throw new MajikSignatureValidationError(
        `MultiSigEnvelope.signatures exceeds the limit of ${MAX_SIGNATURES_PER_ENVELOPE}`,
        "signatures",
      );
    if (!isDenseDataArray(e.signatures, MAX_SIGNATURES_PER_ENVELOPE))
      throw new MajikSignatureValidationError(
        "MultiSigEnvelope.signatures must be a dense array without accessors or holes",
        "signatures",
      );

    for (let i = 0; i < (e.signatures as unknown[]).length; i++) {
      try {
        MajikSignatureValidator.validateJSON((e.signatures as unknown[])[i]);
      } catch (err) {
        throw new MajikSignatureValidationError(
          `signatures[${i}] is invalid: ${(err as Error).message}`,
          `signatures[${i}]`,
          err,
        );
      }
    }

    const hasAllowlist = e.allowlist !== undefined;
    const hasAllowlistSignerId = e.allowlistSignerId !== undefined;
    if (hasAllowlist !== hasAllowlistSignerId) {
      throw new MajikSignatureValidationError(
        "allowlist and allowlistSignerId must be set together",
        "allowlist",
      );
    }

    if (hasAllowlist) {
      if (!Array.isArray(e.allowlist))
        throw new MajikSignatureValidationError(
          "MultiSigEnvelope.allowlist must be an array",
          "allowlist",
        );

      // Preserve the specific size-limit diagnostic before checking holes,
      // accessors, or other malformed array structure.
      if (e.allowlist.length > MAX_ALLOWLIST_ENTRIES)
        throw new MajikSignatureValidationError(
          `MultiSigEnvelope.allowlist exceeds the limit of ${MAX_ALLOWLIST_ENTRIES}`,
          "allowlist",
        );

      if (e.allowlist.length === 0)
        throw new MajikSignatureValidationError(
          "MultiSigEnvelope.allowlist must not be empty if present — omit the field for open signing",
          "allowlist",
        );

      if (!isDenseDataArray(e.allowlist, MAX_ALLOWLIST_ENTRIES))
        throw new MajikSignatureValidationError(
          "MultiSigEnvelope.allowlist must be a dense array without accessors or holes",
          "allowlist",
        );

      for (let i = 0; i < (e.allowlist as unknown[]).length; i++) {
        MajikSignatureValidator.validateExpectedSigner(
          (e.allowlist as unknown[])[i],
          i,
        );
      }

      MajikSignatureValidator.validateCanonicalBase64(
        e.allowlistSignerId,
        "allowlistSignerId",
        SHA256_DIGEST_BYTES,
      );
    }

    // Validate seal fields if any are present
    MajikSignatureValidator.validateSeal(env as unknown as MultiSigEnvelope);
  }

  /** Validate the payload inside a trusted-timestamp token, including digest scope and signer metadata. */
  static validateMajikTSAPayload(
    payload: unknown,
  ): asserts payload is MajikTSAPayload {
    if (!isPlainDataRecord(payload))
      throw new MajikSignatureValidationError("TSA payload must be a plain data object without accessors");
    const p = payload;
    if (!isPlainDataRecord(p.digest))
      throw new MajikSignatureValidationError("TSA payload missing a valid digest object");
    const d = p.digest;
    if (d.algorithm !== "SHA-256")
      throw new MajikSignatureValidationError(
        "TSA payload digest algorithm must be SHA-256",
      );
    if (
      d.scope !== undefined &&
      d.scope !== "content" &&
      d.scope !== "signature"
    ) {
      throw new MajikSignatureValidationError(
        "TSA payload digest scope must be content or signature",
      );
    }
    MajikSignatureValidator.validateCanonicalBase64(
      d.value,
      "digest.value",
      SHA256_DIGEST_BYTES,
    );
    MajikSignatureValidator.validateCanonicalBase64(p.nonce, "nonce", 32);
    MajikSignatureValidator.validateTimestamp(p.timestamp, "timestamp");
    if (!isPlainDataRecord(p.tsa))
      throw new MajikSignatureValidationError("TSA payload missing a valid tsa object");
    const t = p.tsa;
    if (
      typeof t.id !== "string" ||
      t.id.length === 0 ||
      t.id.length > MAX_TSA_FIELD_CHARS ||
      /[\u0000-\u001f\u007f]/.test(t.id)
    )
      throw new MajikSignatureValidationError(
        "TSA payload tsa.id is invalid or too long",
      );
    MajikSignatureValidator.validateCanonicalBase64(
      t.signerFingerprint,
      "tsa.signerFingerprint",
      SHA256_DIGEST_BYTES,
    );
  }

  /** Validate a timestamp token recursively while enforcing the configured nesting ceiling. */
  static validateMajikTimestamp(
    tsa: unknown,
    depth = 0,
  ): asserts tsa is MajikTimestamp {
    if (depth > MAX_TSA_SIGNATURE_NESTING) {
      throw new MajikSignatureValidationError(
        `TSA signature nesting exceeds the maximum depth of ${MAX_TSA_SIGNATURE_NESTING}`,
        "tsa",
      );
    }
    if (!isPlainDataRecord(tsa))
      throw new MajikSignatureValidationError(
        "MajikTimestamp must be a plain data object without accessors",
      );
    const t = tsa;
    if (t.version !== 1)
      throw new MajikSignatureValidationError(
        "MajikTimestamp version must be 1",
      );
    MajikSignatureValidator.validateBoundedString(
      t.id,
      "timestamp.id",
      MAX_TSA_FIELD_CHARS,
    );
    MajikSignatureValidator.validateMajikTSAPayload(t.payload);
    MajikSignatureValidator.validateJSON(t.signature, depth + 1); // bounded nested TSA validation
  }
}

// Freeze static methods
Object.freeze(MajikSignatureValidator);

// Freeze instance methods
Object.freeze(MajikSignatureValidator.prototype);

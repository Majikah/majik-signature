import type { MajikSignatureRecordContract } from "../../core/implementations/contracts/signature-record.contract.js";
/**
 * Immutable V3 signature record.
 *
 * V3 signatures bind the algorithm/key set and a mandatory issuer policy hash
 * into a deterministic-CBOR payload. Legacy V1/V2 records are never normalized
 * into this class because their original payload bytes are protocol-significant.
 */
import type { KeyId, MajikKey, MajikKeyFingerprint } from "@majikah/majik-key";
import {
  DEFAULT_SIGNATURE_ALGORITHMS,
  resolveSignatureAlgorithms,
} from "../../core/signature/index.js";
import { SignatureValidator } from "../../core/signature/validator.js";
import {
  base64ToBytes,
  bytesToBase64,
  HASH_ALGORITHM_ID,
  MajikHash,
  type HashAlgorithmId,
} from "../../core/hash/index.js";
import { isDenseDataArray, isPlainDataRecord } from "../../core/security/untrusted-input.js";
import { evaluateSignerTrust } from "../../core/trust/evaluate.js";
import { evaluateSignatureAlgorithmPolicy } from "../../core/algorithm-policy/evaluate.js";
import type { SignatureAlgorithmPolicyEvaluation } from "../../core/algorithm-policy/types.js";
import { MAX_ALGORITHM_ID_CHARS, MAX_CONTENT_TYPE_CHARS, MAX_SIGNATURE_ALGORITHMS_PER_RECORD, MAX_TIMESTAMP_CHARS, MAX_TSA_FIELD_CHARS } from "../../core/constants.js";
import {
  buildSigningPayloadV3,
  buildSignatureAttestationBytesV3,
  buildTimestampPolicyPayloadV3,
  buildTSACanonicalBytesV3,
} from "../../core/payload-v3.js";
import { encodeDeterministicCBOR, decodeDeterministicCBOR } from "../../core/cbor/deterministic.js";
import type {
  ExpectedSignerV3,
  MajikSignatureV3JSON,
  SignatureEntryV3,
  SignerKeyEntryV3,
  SignOptionsV3,
  VerificationResultV3,
  VerifyOptionsV3,
  MajikTimestampV3,
  MajikTSAPayloadV3,
  MajikTSARequestV3,
  MajikTimestampPolicyV3,
  SignTSAOptionsV3,
  TSADigestScopeV3,
  TSAVerificationOptionsV3,
  TSAVerificationResultV3,
} from "./types.js";
import type { TrustEvaluationContext, TrustedSignerResolution } from "../../core/trust/types.js";

const V3_RECORD_TOKEN = Symbol("Majik Signature V3 record");

function isRecord(value: unknown): value is Record<string, unknown> {
  return isPlainDataRecord(value);
}

function compareText(a: string, b: string): number {
  return a < b ? -1 : a > b ? 1 : 0;
}

function decodeCanonicalBase64(value: unknown, field: string, expectedBytes?: number): Uint8Array {
  if (typeof value !== "string" || value.length === 0) {
    throw new TypeError(`${field} must be a non-empty Base64 string`);
  }
  if (expectedBytes !== undefined && value.length !== Math.ceil(expectedBytes / 3) * 4) {
    throw new TypeError(`${field} must encode exactly ${expectedBytes} bytes`);
  }
  const bytes = base64ToBytes(value);
  if (bytesToBase64(bytes) !== value || (expectedBytes !== undefined && bytes.byteLength !== expectedBytes)) {
    throw new TypeError(`${field} must use canonical Base64 encoding`);
  }
  return bytes;
}

function validTimestamp(value: unknown, field: string): asserts value is string {
  if (
    typeof value !== "string" ||
    value.length > MAX_TIMESTAMP_CHARS ||
    !Number.isFinite(Date.parse(value)) ||
    new Date(Date.parse(value)).toISOString() !== value
  ) {
    throw new TypeError(`${field} must be a canonical ISO 8601 timestamp`);
  }
}

function assertExactKeys(value: Record<string, unknown>, allowed: readonly string[], field: string): void {
  const accepted = new Set(allowed);
  const extra = Object.keys(value).filter((key) => !accepted.has(key));
  if (extra.length) throw new TypeError(`${field} contains unsupported field(s): ${extra.join(", ")}`);
}

function expectedSignerMatches(record: MajikSignatureV3JSON, expected: ExpectedSignerV3): boolean {
  try {
    if (!isRecord(expected) || expected.signerId !== record.signerId ||
        !isDenseDataArray(expected.keys, MAX_SIGNATURE_ALGORITHMS_PER_RECORD) ||
        expected.keys.length !== record.keys.length) {
      return false;
    }
    assertExactKeys(expected as unknown as Record<string, unknown>, ["signerId", "keys"], "expectedSigner");
    decodeCanonicalBase64(expected.signerId, "expectedSigner.signerId", 32);
    const keyEntries = expected.keys.map((entry, index) => {
      if (!isRecord(entry) || typeof entry.id !== "string" || typeof entry.publicKey !== "string") {
        throw new TypeError(`expectedSigner.keys[${index}] is malformed`);
      }
      assertExactKeys(entry as unknown as Record<string, unknown>, ["id", "publicKey"], `expectedSigner.keys[${index}]`);
      SignatureValidator.validatePublicKey(entry.id, entry.publicKey, `expectedSigner.keys[${index}].publicKey`);
      decodeCanonicalBase64(entry.publicKey, `expectedSigner.keys[${index}].publicKey`);
      return [entry.id, entry.publicKey] as const;
    });
    if (new Set(keyEntries.map(([id]) => id)).size !== keyEntries.length) return false;
    const byId = new Map(keyEntries);
    return record.keys.every((entry) => byId.get(entry.id) === entry.publicKey);
  } catch {
    return false;
  }
}

function toHashCBOR(value: import("../../core/hash/majik-hash.js").MajikHashJSON): unknown {
  return MajikHash.fromJSON(value).toCBOR();
}

function hashFromCBOR(value: unknown): import("../../core/hash/majik-hash.js").MajikHashJSON {
  return MajikHash.fromCBOR(value).toJSON();
}

function signatureToCBORModel(value: MajikSignatureV3JSON): Record<string, unknown> {
  return {
    version: 3,
    payloadVersion: 3,
    signerId: decodeCanonicalBase64(value.signerId, "signerId", 32),
    keys: value.keys.map((entry) => ({
      id: entry.id,
      publicKey: decodeCanonicalBase64(entry.publicKey, `keys[${entry.id}].publicKey`),
    })),
    contentHash: toHashCBOR(value.contentHash),
    ...(value.contentType !== undefined ? { contentType: value.contentType } : {}),
    timestamp: value.timestamp,
    signatures: value.signatures.map((entry) => ({
      alg: entry.alg,
      signature: decodeCanonicalBase64(entry.signature, `signatures[${entry.alg}].signature`),
    })),
    policyHash: toHashCBOR(value.policyHash),
    ...(value.validUntil !== undefined ? { validUntil: value.validUntil } : {}),
    ...(value.versionChainHash !== undefined ? { versionChainHash: toHashCBOR(value.versionChainHash) } : {}),
    ...(value.sessionContextHash !== undefined ? { sessionContextHash: toHashCBOR(value.sessionContextHash) } : {}),
    ...(value.previousSignatureHash !== undefined ? { previousSignatureHash: toHashCBOR(value.previousSignatureHash) } : {}),
    ...(value.tsa !== undefined ? { tsa: timestampToCBORModel(value.tsa) } : {}),
  };
}

function signatureFromCBORModel(input: unknown): MajikSignatureRecordV3 {
  if (!isRecord(input) || input.version !== 3 || input.payloadVersion !== 3 ||
      !(input.signerId instanceof Uint8Array) || !isDenseDataArray(input.keys, MAX_SIGNATURE_ALGORITHMS_PER_RECORD) || !isDenseDataArray(input.signatures, MAX_SIGNATURE_ALGORITHMS_PER_RECORD)) {
    throw new TypeError("V3 CBOR signature record is malformed");
  }
  /** Performs the assert exact keys operation for this V3 implementation. */
  assertExactKeys(input, [
    "version", "payloadVersion", "signerId", "keys", "contentHash", "contentType",
    "timestamp", "signatures", "policyHash", "validUntil", "versionChainHash",
    "sessionContextHash", "previousSignatureHash", "tsa",
  ], "V3 CBOR signature record");
  const keys: SignerKeyEntryV3[] = input.keys.map((item, index) => {
    if (!isRecord(item) || typeof item.id !== "string" || !(item.publicKey instanceof Uint8Array)) {
      throw new TypeError(`V3 CBOR keys[${index}] is malformed`);
    }
    assertExactKeys(item, ["id", "publicKey"], `keys[${index}]`);
    return { id: item.id as KeyId, publicKey: bytesToBase64(item.publicKey) };
  });
  const signatures: SignatureEntryV3[] = input.signatures.map((item, index) => {
    if (!isRecord(item) || typeof item.alg !== "string" || !(item.signature instanceof Uint8Array)) {
      throw new TypeError(`V3 CBOR signatures[${index}] is malformed`);
    }
    assertExactKeys(item, ["alg", "signature"], `signatures[${index}]`);
    return { alg: item.alg as KeyId, signature: bytesToBase64(item.signature) };
  });
  return MajikSignatureRecordV3.fromJSON({
    version: 3,
    payloadVersion: 3,
    signerId: bytesToBase64(input.signerId),
    keys,
    contentHash: hashFromCBOR(input.contentHash),
    ...(input.contentType !== undefined ? { contentType: input.contentType as string } : {}),
    timestamp: input.timestamp as string,
    signatures,
    policyHash: hashFromCBOR(input.policyHash),
    ...(input.validUntil !== undefined ? { validUntil: input.validUntil as string } : {}),
    ...(input.versionChainHash !== undefined ? { versionChainHash: hashFromCBOR(input.versionChainHash) } : {}),
    ...(input.sessionContextHash !== undefined ? { sessionContextHash: hashFromCBOR(input.sessionContextHash) } : {}),
    ...(input.previousSignatureHash !== undefined ? { previousSignatureHash: hashFromCBOR(input.previousSignatureHash) } : {}),
    ...(input.tsa !== undefined ? { tsa: timestampFromCBORModel(input.tsa) } : {}),
  });
}

function timestampToCBORModel(value: MajikTimestampV3): Record<string, unknown> {
  const parsed = parseTimestampV3(value);
  return {
    version: 3,
    payloadVersion: 3,
    id: parsed.id,
    payload: {
      requestId: parsed.payload.requestId,
      digest: toHashCBOR(parsed.payload.digest),
      scope: parsed.payload.digest.scope,
      nonce: decodeCanonicalBase64(parsed.payload.nonce, "timestamp.nonce", 32),
      timestamp: parsed.payload.timestamp,
      ...(parsed.payload.accuracyMs !== undefined ? { accuracyMs: parsed.payload.accuracyMs } : {}),
      tsa: {
        id: parsed.payload.tsa.id,
        signerFingerprint: decodeCanonicalBase64(parsed.payload.tsa.signerFingerprint, "timestamp.tsa.signerFingerprint", 32),
        ...(parsed.payload.tsa.policyId !== undefined ? { policyId: parsed.payload.tsa.policyId } : {}),
      },
    },
    policy: {
      version: 3,
      tsaId: parsed.policy.tsaId,
      signerId: decodeCanonicalBase64(parsed.policy.signerId, "timestamp.policy.signerId", 32),
      algorithms: [...parsed.policy.algorithms],
    },
    signature: signatureToCBORModel(parsed.signature as MajikSignatureV3JSON),
  };
}

function timestampFromCBORModel(input: unknown): MajikTimestampV3 {
  if (!isRecord(input) || input.version !== 3 || input.payloadVersion !== 3 ||
      typeof input.id !== "string" || !isRecord(input.payload) ||
      !isRecord(input.payload.tsa) || !isRecord(input.policy) || !isRecord(input.signature) ||
      !(input.payload.nonce instanceof Uint8Array) ||
      !(input.payload.tsa.signerFingerprint instanceof Uint8Array) ||
      !(input.policy.signerId instanceof Uint8Array)) {
    throw new TypeError("V3 CBOR timestamp token is malformed");
  }
  assertExactKeys(input, ["version", "payloadVersion", "id", "payload", "policy", "signature"], "V3 CBOR timestamp");
  assertExactKeys(input.payload, ["requestId", "digest", "scope", "nonce", "timestamp", "accuracyMs", "tsa"], "V3 CBOR timestamp.payload");
  assertExactKeys(input.payload.tsa, ["id", "signerFingerprint", "policyId"], "V3 CBOR timestamp.payload.tsa");
  assertExactKeys(input.policy, ["version", "tsaId", "signerId", "algorithms"], "V3 CBOR timestamp.policy");
  const signature = signatureFromCBORModel(input.signature);
  return parseTimestampV3({
    version: 3,
    payloadVersion: 3,
    id: input.id,
    payload: {
      requestId: input.payload.requestId,
      digest: {
        ...hashFromCBOR(input.payload.digest),
        scope: input.payload.scope,
      },
      nonce: bytesToBase64(input.payload.nonce),
      timestamp: input.payload.timestamp,
      ...(input.payload.accuracyMs !== undefined ? { accuracyMs: input.payload.accuracyMs } : {}),
      tsa: {
        id: input.payload.tsa.id,
        signerFingerprint: bytesToBase64(input.payload.tsa.signerFingerprint),
        ...(input.payload.tsa.policyId !== undefined ? { policyId: input.payload.tsa.policyId } : {}),
      },
    },
    policy: {
      version: input.policy.version,
      tsaId: input.policy.tsaId,
      signerId: bytesToBase64(input.policy.signerId),
      algorithms: input.policy.algorithms,
    },
    signature: signature.toJSON(),
  });
}

function parseTimestampV3(input: unknown): MajikTimestampV3 {
  if (!isRecord(input) || input.version !== 3 || input.payloadVersion !== 3 ||
      typeof input.id !== "string" || input.id.length === 0 ||
      input.id.length > MAX_TSA_FIELD_CHARS || !isRecord(input.payload) ||
      !isRecord(input.payload.tsa) || !isRecord(input.policy) ||
      !isRecord(input.signature)) {
    throw new TypeError("V3 timestamp token is malformed");
  }
  assertExactKeys(input, ["version", "payloadVersion", "id", "payload", "policy", "signature"], "V3 timestamp");
  assertExactKeys(input.payload, ["requestId", "digest", "nonce", "timestamp", "accuracyMs", "tsa"], "V3 timestamp.payload");
  assertExactKeys(input.payload.tsa, ["id", "signerFingerprint", "policyId"], "V3 timestamp.payload.tsa");
  assertExactKeys(input.policy, ["version", "tsaId", "signerId", "algorithms"], "V3 timestamp.policy");

  const requestId = input.payload.requestId;
  if (typeof requestId !== "string" || requestId.length === 0 || requestId.length > MAX_TSA_FIELD_CHARS) {
    throw new TypeError("V3 timestamp requestId is malformed");
  }
  /** Performs the valid timestamp operation for this V3 implementation. */
  validTimestamp(input.payload.timestamp, "timestamp.payload.timestamp");
  const nonceBytes = decodeCanonicalBase64(input.payload.nonce, "timestamp.payload.nonce", 32);
  if (nonceBytes.byteLength !== 32) throw new TypeError("V3 timestamp nonce must encode 32 bytes");
  if (typeof input.payload.tsa.id !== "string" || input.payload.tsa.id.trim().length === 0 ||
      input.payload.tsa.id.length > MAX_TSA_FIELD_CHARS) {
    throw new TypeError("V3 timestamp TSA identifier is malformed");
  }
  const signerFingerprintBytes = decodeCanonicalBase64(input.payload.tsa.signerFingerprint, "timestamp.payload.tsa.signerFingerprint", 32);
  if (input.payload.tsa.policyId !== undefined &&
      (typeof input.payload.tsa.policyId !== "string" || input.payload.tsa.policyId.length === 0 ||
       input.payload.tsa.policyId.length > MAX_TSA_FIELD_CHARS)) {
    throw new TypeError("V3 timestamp TSA policyId is malformed");
  }
  if (input.payload.accuracyMs !== undefined &&
      (typeof input.payload.accuracyMs !== "number" ||
       !Number.isSafeInteger(input.payload.accuracyMs) ||
       input.payload.accuracyMs < 0 ||
       input.payload.accuracyMs > 86_400_000)) {
    throw new TypeError("V3 timestamp accuracyMs must be an integer between 0 and 86400000");
  }
  const digestInput = input.payload.digest;
  if (!isRecord(digestInput)) throw new TypeError("V3 timestamp digest is malformed");
  assertExactKeys(digestInput, ["alg", "hash", "scope"], "V3 timestamp digest");
  const scope = digestInput.scope;
  if (scope !== "content" && scope !== "signature") {
    throw new TypeError("V3 timestamp digest scope must be content or signature");
  }
  const digest = MajikHash.fromJSON({ alg: digestInput.alg, hash: digestInput.hash });
  if (input.policy.version !== 3 || typeof input.policy.tsaId !== "string" ||
      typeof input.policy.signerId !== "string" || !isDenseDataArray(input.policy.algorithms, MAX_SIGNATURE_ALGORITHMS_PER_RECORD) ||
      input.policy.algorithms.length === 0) {
    throw new TypeError("V3 timestamp policy is malformed");
  }
  const policySignerId = decodeCanonicalBase64(input.policy.signerId, "timestamp.policy.signerId", 32);
  const tsaFingerprint = bytesToBase64(signerFingerprintBytes);
  if (input.policy.tsaId !== input.payload.tsa.id ||
      bytesToBase64(policySignerId) !== tsaFingerprint) {
    throw new TypeError("V3 timestamp policy identity does not match the payload TSA identity");
  }
  const algorithms = input.policy.algorithms.map((entry, index) => {
    if (typeof entry !== "string" || entry.length === 0 || entry.length > MAX_ALGORITHM_ID_CHARS) {
      throw new TypeError(`V3 timestamp policy algorithms[${index}] is malformed`);
    }
    return entry as KeyId;
  });
  if (new Set(algorithms).size !== algorithms.length ||
      algorithms.some((entry, index) => index > 0 && compareText(algorithms[index - 1]!, entry) >= 0)) {
    throw new TypeError("V3 timestamp policy algorithms must be unique and sorted");
  }
  /** Performs the resolve signature algorithms operation for this V3 implementation. */
  resolveSignatureAlgorithms(algorithms);

  if (input.signature.tsa !== undefined) {
    throw new TypeError("Nested V3 timestamp tokens are not permitted");
  }
  const tsaSignature = MajikSignatureRecordV3.fromJSON(input.signature);
  if (tsaSignature.signerId !== tsaFingerprint ||
      tsaSignature.timestamp !== input.payload.timestamp ||
      tsaSignature.algorithms.length !== algorithms.length ||
      tsaSignature.algorithms.some((entry, index) => entry !== algorithms[index])) {
    throw new TypeError("V3 timestamp signature identity, timestamp, or algorithm set does not match its policy");
  }
  if (!tsaSignature.policyHash.equals(
    MajikHash.digest(
      buildTimestampPolicyPayloadV3({
        version: 3,
        tsaId: input.policy.tsaId,
        signerId: tsaFingerprint as MajikKeyFingerprint,
        algorithms,
      }),
      tsaSignature.policyHash.alg,
    ),
  )) {
    throw new TypeError("V3 timestamp signature does not authenticate the declared timestamp policy");
  }

  return {
    version: 3,
    payloadVersion: 3,
    id: input.id,
    payload: {
      requestId,
      digest: { ...digest.toJSON(), scope },
      nonce: bytesToBase64(nonceBytes),
      timestamp: input.payload.timestamp,
      ...(input.payload.accuracyMs !== undefined ? { accuracyMs: input.payload.accuracyMs as number } : {}),
      tsa: {
        id: input.payload.tsa.id,
        signerFingerprint: tsaFingerprint as MajikKeyFingerprint,
        ...(input.payload.tsa.policyId !== undefined ? { policyId: input.payload.tsa.policyId as string } : {}),
      },
    },
    policy: {
      version: 3,
      tsaId: input.policy.tsaId,
      signerId: tsaFingerprint as MajikKeyFingerprint,
      algorithms,
    },
    signature: tsaSignature.toJSON() as Omit<MajikSignatureV3JSON, "tsa">,
  };
}

function cloneTimestampV3(value: MajikTimestampV3): MajikTimestampV3 {
  return {
    version: 3,
    payloadVersion: 3,
    id: value.id,
    payload: {
      requestId: value.payload.requestId,
      digest: { ...value.payload.digest },
      nonce: value.payload.nonce,
      timestamp: value.payload.timestamp,
      ...(value.payload.accuracyMs !== undefined ? { accuracyMs: value.payload.accuracyMs } : {}),
      tsa: { ...value.payload.tsa },
    },
    policy: { ...value.policy, algorithms: [...value.policy.algorithms] },
    signature: {
      ...value.signature,
      keys: value.signature.keys.map((entry) => ({ ...entry })),
      signatures: value.signature.signatures.map((entry) => ({ ...entry })),
      contentHash: { ...value.signature.contentHash },
      policyHash: { ...value.signature.policyHash },
      ...(value.signature.versionChainHash ? { versionChainHash: { ...value.signature.versionChainHash } } : {}),
      ...(value.signature.sessionContextHash ? { sessionContextHash: { ...value.signature.sessionContextHash } } : {}),
      ...(value.signature.previousSignatureHash ? { previousSignatureHash: { ...value.signature.previousSignatureHash } } : {}),
    },
  };
}

function freezeTimestampV3(value: MajikTimestampV3): MajikTimestampV3 {
  const clone = cloneTimestampV3(value);
  Object.freeze(clone.payload.digest);
  Object.freeze(clone.payload.tsa);
  Object.freeze(clone.payload);
  Object.freeze(clone.policy.algorithms);
  Object.freeze(clone.policy);
  clone.signature.keys.forEach((entry) => Object.freeze(entry));
  clone.signature.signatures.forEach((entry) => Object.freeze(entry));
  Object.freeze(clone.signature.keys);
  Object.freeze(clone.signature.signatures);
  Object.freeze(clone.signature.contentHash);
  Object.freeze(clone.signature.policyHash);
  if (clone.signature.versionChainHash) Object.freeze(clone.signature.versionChainHash);
  if (clone.signature.sessionContextHash) Object.freeze(clone.signature.sessionContextHash);
  if (clone.signature.previousSignatureHash) Object.freeze(clone.signature.previousSignatureHash);
  Object.freeze(clone.signature);
  return Object.freeze(clone);
}

async function evaluateAlgorithmPolicy(
  algorithms: readonly KeyId[],
  operation: "sign" | "verify",
  provider: SignOptionsV3["algorithmPolicyProvider"] | VerifyOptionsV3["algorithmPolicyProvider"],
): Promise<SignatureAlgorithmPolicyEvaluation[]> {
  return Promise.all(algorithms.map((algorithm) =>
    evaluateSignatureAlgorithmPolicy({ algorithm, operation }, provider),
  ));
}

/** Public V3 implementation responsible for majik signature record v3 operations. */
export class MajikSignatureRecordV3 implements MajikSignatureRecordContract<3, MajikKeyFingerprint, MajikHash, unknown> {
  readonly #data: MajikSignatureV3JSON;

  private constructor(data: MajikSignatureV3JSON, token: typeof V3_RECORD_TOKEN) {
    if (token !== V3_RECORD_TOKEN) throw new TypeError("Use V3 sign() or fromJSON() to create records");
    this.#data = Object.freeze({
      ...data,
      keys: Object.freeze(data.keys.map((entry) => Object.freeze({ ...entry }))) as unknown as SignerKeyEntryV3[],
      signatures: Object.freeze(data.signatures.map((entry) => Object.freeze({ ...entry }))) as unknown as SignatureEntryV3[],
      ...(data.tsa ? { tsa: freezeTimestampV3(data.tsa) } : {}),
    });
    Object.freeze(this);
  }

  /** Returns the protocol version represented by this object. */
  get version(): 3 { return 3; }
  /** Returns the payload version represented by this object. */
  get payloadVersion(): 3 { return 3; }
  /** Returns the signer identity associated with this record. */
  get signerId(): MajikKeyFingerprint { return this.#data.signerId; }
  /** Returns the keys recorded by this V3 object. */
  get keys(): readonly SignerKeyEntryV3[] { return this.#data.keys; }

  /** Builds the nonce-bound V3 timestamp request payload for this signature record. */
  buildTSARequestPayload(
    scope: TSADigestScopeV3 = "signature",
    signatureDigestAlgorithm: HashAlgorithmId = HASH_ALGORITHM_ID.SHA_256,
  ): MajikTSARequestV3 {
    if (scope !== "content" && scope !== "signature") throw new TypeError("V3 TSA scope must be content or signature");
    if (!globalThis.crypto?.getRandomValues || !globalThis.crypto.randomUUID) {
      throw new Error("A cryptographically secure random source is required for V3 TSA requests");
    }
    const digest = scope === "content" ? this.contentHash :
      MajikHash.digest(buildSignatureAttestationBytesV3(this.toJSON()), signatureDigestAlgorithm);
    return {
      version: 3,
      requestId: globalThis.crypto.randomUUID(),
      digest: { ...digest.toJSON(), scope },
      nonce: bytesToBase64(globalThis.crypto.getRandomValues(new Uint8Array(32))),
      signedAt: this.timestamp,
    };
  }

  /** Issues a V3 timestamp token over the supplied request payload. */
  static async signTSA(
    request: MajikTSARequestV3,
    key: MajikKey,
    tsa: { id: string; signerFingerprint: string; policyId?: string },
    options: SignTSAOptionsV3 = {},
  ): Promise<MajikTimestampV3> {
    if (!key || typeof key.getKeypair !== "function" || key.isLocked) {
      throw new Error("An unlocked MajikKey is required for V3 TSA signing");
    }
    if (!isRecord(request) || request.version !== 3 || typeof request.requestId !== "string" ||
        request.requestId.trim().length === 0 || request.requestId.length > MAX_TSA_FIELD_CHARS ||
        typeof request.signedAt !== "string" || !isRecord(request.digest)) {
      throw new TypeError("V3 TSA request is malformed");
    }
    assertExactKeys(request, ["version", "requestId", "digest", "nonce", "signedAt"], "V3 TSA request");
    assertExactKeys(request.digest as unknown as Record<string, unknown>, ["alg", "hash", "scope"], "V3 TSA request digest");
    validTimestamp(request.signedAt, "TSA request signedAt");
    const digest = MajikHash.fromJSON({ alg: request.digest.alg, hash: request.digest.hash });
    if (request.digest.scope !== "content" && request.digest.scope !== "signature") {
      throw new TypeError("V3 TSA request digest scope must be content or signature");
    }
    decodeCanonicalBase64(request.nonce, "TSA request nonce", 32);
    if (!tsa || typeof tsa.id !== "string" || tsa.id.trim().length === 0 ||
        tsa.id.length > MAX_TSA_FIELD_CHARS || tsa.signerFingerprint !== key.fingerprint) {
      throw new TypeError("V3 TSA identity must match the timestamp authority signing key");
    }
    if (tsa.policyId !== undefined && (typeof tsa.policyId !== "string" ||
        tsa.policyId.length === 0 || tsa.policyId.length > MAX_TSA_FIELD_CHARS)) {
      throw new TypeError("V3 TSA policyId is malformed");
    }
    const timestamp = options.timestamp ?? new Date().toISOString();
    validTimestamp(timestamp, "TSA timestamp");
    if (Date.parse(timestamp) < Date.parse(request.signedAt)) {
      throw new TypeError("V3 TSA timestamp cannot predate the signature's asserted timestamp");
    }
    if (options.accuracyMs !== undefined && (!Number.isSafeInteger(options.accuracyMs) ||
        options.accuracyMs < 0 || options.accuracyMs > 86_400_000)) {
      throw new TypeError("V3 TSA accuracyMs must be an integer between 0 and 86400000");
    }
    const id = options.id ?? globalThis.crypto?.randomUUID?.();
    if (typeof id !== "string" || id.trim().length === 0 || id.length > MAX_TSA_FIELD_CHARS) {
      throw new TypeError("V3 TSA token id must be a bounded non-empty string");
    }
    const algorithms = [...resolveSignatureAlgorithms(options.algorithms ?? DEFAULT_SIGNATURE_ALGORITHMS)]
      .map((entry) => entry.keyId).sort(compareText);
    const policy: MajikTimestampPolicyV3 = {
      version: 3, tsaId: tsa.id, signerId: key.fingerprint, algorithms,
    };
    const policyHash = MajikHash.digest(
      buildTimestampPolicyPayloadV3(policy),
      options.hashAlgorithm ?? HASH_ALGORITHM_ID.SHA_256,
    );
    const payload: MajikTSAPayloadV3 = {
      requestId: request.requestId,
      digest: { ...digest.toJSON(), scope: request.digest.scope },
      nonce: request.nonce,
      timestamp,
      ...(options.accuracyMs !== undefined ? { accuracyMs: options.accuracyMs } : {}),
      tsa: {
        id: tsa.id,
        signerFingerprint: key.fingerprint,
        ...(tsa.policyId !== undefined ? { policyId: tsa.policyId } : {}),
      },
    };
    const signature = await MajikSignatureRecordV3.sign(buildTSACanonicalBytesV3(payload), key, {
      algorithms,
      hashAlgorithm: options.hashAlgorithm ?? HASH_ALGORITHM_ID.SHA_256,
      policyHash,
      timestamp,
      ...(options.algorithmPolicyProvider ? { algorithmPolicyProvider: options.algorithmPolicyProvider } : {}),
    });
    return parseTimestampV3({ version: 3, payloadVersion: 3, id, payload, policy, signature: signature.toJSON() });
  }

  /** Returns a new signature record with the supplied V3 timestamp token attached. */
  async withTSA(timestamp: MajikTimestampV3, options: TSAVerificationOptionsV3 = {}): Promise<MajikSignatureRecordV3> {
    if (this.#data.tsa) throw new TypeError("A V3 TSA token is already attached to this signature");
    const parsed = parseTimestampV3(timestamp);
    const candidate = MajikSignatureRecordV3.fromJSON({ ...this.toJSON(), tsa: parsed });
    const result = await candidate.verifyTSA(options);
    if (!result.valid) throw new TypeError("V3 TSA token validation failed: " + (result.reason ?? "unknown error"));
    return candidate;
  }

  /** Verifies the timestamp token attached to this V3 signature record. */
  async verifyTSA(options: TSAVerificationOptionsV3 = {}): Promise<TSAVerificationResultV3> {
    const timestamp = this.#data.tsa;
    if (!timestamp) return {
      valid: false, cryptographicallyValid: false, trusted: false,
      requestMatched: false, fresh: false, reason: "No V3 timestamp token is attached",
    };
    const now = options.now ?? new Date();
    if (!Number.isFinite(now.getTime())) throw new TypeError("TSA verification now must be a valid Date");
    if (options.maxAgeMs !== undefined && (!Number.isSafeInteger(options.maxAgeMs) || options.maxAgeMs < 0)) {
      throw new TypeError("TSA maxAgeMs must be a non-negative safe integer");
    }
    const futureSkew = options.maxFutureSkewMs ?? 0;
    if (!Number.isSafeInteger(futureSkew) || futureSkew < 0) {
      throw new TypeError("TSA maxFutureSkewMs must be a non-negative safe integer");
    }
    const tokenSigner = MajikSignatureRecordV3.fromJSON(timestamp.signature);
    const base = {
      tsaId: timestamp.payload.tsa.id,
      signerId: tokenSigner.signerId,
      timestamp: timestamp.payload.timestamp,
      digest: { ...timestamp.payload.digest },
      ...(timestamp.payload.accuracyMs !== undefined ? { accuracyMs: timestamp.payload.accuracyMs } : {}),
    };
    const expectedDigest = timestamp.payload.digest.scope === "content" ? this.contentHash :
      MajikHash.digest(buildSignatureAttestationBytesV3(this.toJSON()), timestamp.payload.digest.alg);
    if (!expectedDigest.equals(MajikHash.fromJSON(timestamp.payload.digest))) return {
      ...base, valid: false, cryptographicallyValid: false, trusted: false,
      requestMatched: false, fresh: false,
      reason: timestamp.payload.digest.scope === "signature"
        ? "V3 TSA digest does not match the canonical V3 signature attestation"
        : "V3 TSA digest does not match the signed content hash",
    };

    let requestMatched = false;
    if (options.expectedRequest !== undefined) {
      const request = options.expectedRequest;
      try {
        if (!isRecord(request) || request.version !== 3 || !isRecord(request.digest)) {
          throw new TypeError("Expected V3 TSA request is malformed");
        }
        assertExactKeys(request, ["version", "requestId", "digest", "nonce", "signedAt"], "expected TSA request");
        const requestDigest = MajikHash.fromJSON({ alg: request.digest.alg, hash: request.digest.hash });
        requestMatched = request.requestId === timestamp.payload.requestId &&
          request.signedAt === this.#data.timestamp &&
          request.nonce === timestamp.payload.nonce &&
          request.digest.scope === timestamp.payload.digest.scope &&
          requestDigest.equals(MajikHash.fromJSON(timestamp.payload.digest));
      } catch {
        requestMatched = false;
      }
      if (!requestMatched) return {
        ...base, valid: false, cryptographicallyValid: false, trusted: false,
        requestMatched: false, fresh: false,
        reason: "V3 TSA token does not match the expected request ID, nonce, signedAt, scope, or digest",
      };
    }

    const ageMs = now.getTime() - Date.parse(timestamp.payload.timestamp);
    const fresh = ageMs >= -futureSkew &&
      (options.maxAgeMs === undefined || ageMs <= options.maxAgeMs) &&
      Date.parse(timestamp.payload.timestamp) >= Date.parse(this.#data.timestamp);
    const canonical = buildTSACanonicalBytesV3(timestamp.payload);
    const cryptoResult = await MajikSignatureRecordV3.verify(
      canonical,
      tokenSigner,
      { signerId: tokenSigner.signerId, keys: tokenSigner.keys.map((entry) => ({ ...entry })) },
      { now, ...(options.algorithmPolicyProvider ? { algorithmPolicyProvider: options.algorithmPolicyProvider } : {}) },
    );
    if (!fresh || !cryptoResult.valid) return {
      ...base,
      valid: false,
      cryptographicallyValid: cryptoResult.valid,
      trusted: false,
      requestMatched,
      fresh,
      reason: !fresh
        ? "V3 TSA token is stale or its timestamp is outside the allowed future skew"
        : (cryptoResult.reason ?? "V3 TSA signature verification failed"),
    };

    const verificationTime = now.toISOString();
    let resolution: TrustedSignerResolution | undefined;
    if (options.expectedTsa) {
      resolution = {
        signerId: options.expectedTsa.signerId,
        identityStatus: "trusted",
        authorizedPurposes: ["timestamp-authority"],
        keys: options.expectedTsa.keys.map((entry) => ({ ...entry, status: "active" as const })),
        sourceId: "explicit-expected-tsa",
      };
    } else if (options.trustProvider) {
      resolution = (await options.trustProvider.resolveSigner({
        signerId: tokenSigner.signerId,
        purpose: "timestamp-authority",
        algorithms: tokenSigner.algorithms,
        signedAt: timestamp.payload.timestamp,
        verificationTime,
      })) ?? undefined;
    }
    const trustEvaluation = evaluateSignerTrust(
      tokenSigner.toJSON(),
      resolution,
      "timestamp-authority",
      { signedAt: timestamp.payload.timestamp, verificationTime },
    );
    return {
      ...base,
      valid: true,
      cryptographicallyValid: true,
      trusted: trustEvaluation.status === "trusted",
      requestMatched,
      fresh: true,
      trustEvaluation,
    };
  }

  /** Returns the algorithms recorded by this V3 object. */
  get algorithms(): readonly KeyId[] { return this.#data.signatures.map((entry) => entry.alg); }
  /** Returns the contentHash commitment represented by this V3 object. */
  get contentHash(): MajikHash { return MajikHash.fromJSON(this.#data.contentHash); }
  /** Performs the content type operation for this V3 implementation. */
  get contentType(): string | undefined { return this.#data.contentType; }
  /** Performs the timestamp operation for this V3 implementation. */
  get timestamp(): string { return this.#data.timestamp; }
  /** Returns the signatures recorded by this V3 object. */
  get signatures(): readonly SignatureEntryV3[] { return this.#data.signatures; }
  /** Returns the policyHash commitment represented by this V3 object. */
  get policyHash(): MajikHash { return MajikHash.fromJSON(this.#data.policyHash); }
  /** Performs the valid until operation for this V3 implementation. */
  get validUntil(): string | undefined { return this.#data.validUntil; }
  /** Performs the version chain hash operation for this V3 implementation. */
  get versionChainHash(): MajikHash | undefined {
    return this.#data.versionChainHash ? MajikHash.fromJSON(this.#data.versionChainHash) : undefined;
  }
  /** Performs the session context hash operation for this V3 implementation. */
  get sessionContextHash(): MajikHash | undefined {
    return this.#data.sessionContextHash ? MajikHash.fromJSON(this.#data.sessionContextHash) : undefined;
  }
  /** Returns the signed hash of the immediately preceding V3 signature record. */
  get previousSignatureHash(): MajikHash | undefined {
    return this.#data.previousSignatureHash
      ? MajikHash.fromJSON(this.#data.previousSignatureHash)
      : undefined;
  }
  /** Performs the tsa operation for this V3 implementation. */
  get tsa(): MajikTimestampV3 | undefined { return this.#data.tsa ? cloneTimestampV3(this.#data.tsa) : undefined; }
  /** Reports whether this V3 object has t s a. */
  get hasTSA(): boolean { return this.#data.tsa !== undefined; }

  /** Reports whether this V3 object is record instance. */
  static isRecordInstance(value: unknown): value is MajikSignatureRecordV3 {
    return value instanceof MajikSignatureRecordV3;
  }

  /** Builds an expected-signer descriptor from the selected public keys in a Majik Key. */
  static expectedSignerFromKey(key: MajikKey, algorithms: readonly KeyId[] = DEFAULT_SIGNATURE_ALGORITHMS): ExpectedSignerV3 {
    const handlers = resolveSignatureAlgorithms(algorithms);
    return {
      signerId: key.fingerprint,
      keys: handlers.map((handler) => ({
        id: handler.keyId,
        publicKey: bytesToBase64(key.getPublicKey(handler.keyId)),
      })).sort((a, b) => compareText(a.id, b.id)),
    };
  }

  /** Creates a V3 signature for the supplied input using the provided signer and options. */
  static async sign(content: Uint8Array | string, key: MajikKey, options: SignOptionsV3): Promise<MajikSignatureRecordV3> {
    const bytes = typeof content === "string" ? new TextEncoder().encode(content) : content;
    if (!(bytes instanceof Uint8Array)) throw new TypeError("V3 signing content must be bytes or UTF-8 text");
    const hash = MajikHash.digest(bytes, options.hashAlgorithm ?? HASH_ALGORITHM_ID.SHA_256);
    return this.signHash(hash, key, options);
  }

  /** Creates a V3 signature for the supplied input using the provided signer and options. */
  static async signHash(contentHash: MajikHash, key: MajikKey, options: SignOptionsV3): Promise<MajikSignatureRecordV3> {
    if (!(contentHash instanceof MajikHash)) throw new TypeError("signHash() requires a validated MajikHash");
    if (!(options.policyHash instanceof MajikHash)) {
      throw new TypeError("V3 signatures require a validated policyHash");
    }
    if (options.hashAlgorithm !== undefined && options.hashAlgorithm !== contentHash.alg) {
      throw new TypeError("hashAlgorithm must match contentHash.alg");
    }
    if (!key || typeof key.getKeypair !== "function" || key.isLocked) {
      throw new Error("An unlocked MajikKey is required for V3 signing");
    }

    const handlers = [...resolveSignatureAlgorithms(options.algorithms ?? DEFAULT_SIGNATURE_ALGORITHMS)]
      .sort((a, b) => compareText(a.keyId, b.keyId));
    const algorithmPolicy = await evaluateAlgorithmPolicy(
      handlers.map((entry) => entry.keyId),
      "sign",
      options.algorithmPolicyProvider,
    );
    const deniedAlgorithm = algorithmPolicy.find((entry) => !entry.allowed);
    if (deniedAlgorithm) {
      throw new TypeError(
        deniedAlgorithm.reason ??
        "Algorithm " + deniedAlgorithm.algorithm + " is not permitted for new V3 signatures",
      );
    }
    const timestamp = options.timestamp ?? new Date().toISOString();
    validTimestamp(timestamp, "timestamp");
    if (options.validUntil !== undefined) validTimestamp(options.validUntil, "validUntil");

    const keys: SignerKeyEntryV3[] = [];
    const secrets: Uint8Array[] = [];
    try {
      for (const handler of handlers) {
        const pair = key.getKeypair(handler.keyId);
        if (pair.purpose !== "signature" || pair.algorithm !== handler.keyId) {
          throw new TypeError(`MajikKeypair purpose/ID mismatch for ${handler.keyId}`);
        }
        keys.push({ id: handler.keyId, publicKey: bytesToBase64(Uint8Array.from(pair.public)) });
        secrets.push(Uint8Array.from(pair.private));
      }
      const payload = buildSigningPayloadV3({
        signerId: key.fingerprint,
        algorithms: handlers.map((entry) => entry.keyId),
        keys,
        timestamp,
        contentHash: contentHash.toJSON(),
        ...(options.contentType !== undefined ? { contentType: options.contentType } : {}),
        policyHash: options.policyHash.toJSON(),
        ...(options.validUntil !== undefined ? { validUntil: options.validUntil } : {}),
        ...(options.versionChainHash !== undefined ? { versionChainHash: options.versionChainHash.toJSON() } : {}),
        ...(options.sessionContextHash !== undefined ? { sessionContextHash: options.sessionContextHash.toJSON() } : {}),
        ...(options.previousSignatureHash !== undefined ? { previousSignatureHash: options.previousSignatureHash.toJSON() } : {}),
      });
      const signatures: SignatureEntryV3[] = [];
      for (let index = 0; index < handlers.length; index++) {
        const signature = await handlers[index].sign({ message: payload, privateKey: secrets[index] });
        signatures.push({ alg: handlers[index].keyId, signature: bytesToBase64(signature) });
      }
      return this.fromJSON({
        version: 3,
        payloadVersion: 3,
        signerId: key.fingerprint,
        keys,
        contentHash: contentHash.toJSON(),
        ...(options.contentType !== undefined ? { contentType: options.contentType } : {}),
        timestamp,
        signatures,
        policyHash: options.policyHash.toJSON(),
        ...(options.validUntil !== undefined ? { validUntil: options.validUntil } : {}),
        ...(options.versionChainHash !== undefined ? { versionChainHash: options.versionChainHash.toJSON() } : {}),
        ...(options.sessionContextHash !== undefined ? { sessionContextHash: options.sessionContextHash.toJSON() } : {}),
        ...(options.previousSignatureHash !== undefined ? { previousSignatureHash: options.previousSignatureHash.toJSON() } : {}),
      });
    } finally {
      for (const secret of secrets) secret.fill(0);
    }
  }

  /** Creates a V3 object from the supplied json representation after validating its structure. */
  static fromJSON(input: unknown): MajikSignatureRecordV3 {
    if (this.isRecordInstance(input)) return input;
    if (!isRecord(input) || input.version !== 3 || input.payloadVersion !== 3 ||
        typeof input.signerId !== "string" || !Array.isArray(input.keys) || !Array.isArray(input.signatures)) {
      throw new TypeError("Invalid Majik Signature V3 JSON record");
    }
    assertExactKeys(input, [
      "version", "payloadVersion", "signerId", "keys", "contentHash", "contentType",
      "timestamp", "signatures", "policyHash", "validUntil", "versionChainHash",
      "sessionContextHash", "previousSignatureHash", "tsa",
    ], "V3 signature record");
    validTimestamp(input.timestamp, "timestamp");
    if (input.validUntil !== undefined) validTimestamp(input.validUntil, "validUntil");
    const signerBytes = decodeCanonicalBase64(input.signerId, "signerId", 32);
    if (signerBytes.byteLength !== 32) throw new TypeError("signerId must encode 32 bytes");
    const contentHash = MajikHash.fromJSON(input.contentHash);
    const policyHash = MajikHash.fromJSON(input.policyHash);
    const versionChainHash = input.versionChainHash === undefined ? undefined : MajikHash.fromJSON(input.versionChainHash);
    const sessionContextHash = input.sessionContextHash === undefined ? undefined : MajikHash.fromJSON(input.sessionContextHash);
    const previousSignatureHash = input.previousSignatureHash === undefined ? undefined : MajikHash.fromJSON(input.previousSignatureHash);
    const tsa = input.tsa === undefined ? undefined : parseTimestampV3(input.tsa);
    if (input.contentType !== undefined &&
        (typeof input.contentType !== "string" || input.contentType.length > MAX_CONTENT_TYPE_CHARS)) {
      throw new TypeError("contentType is malformed or oversized");
    }
    if (input.keys.length === 0 || input.keys.length > MAX_SIGNATURE_ALGORITHMS_PER_RECORD ||
        input.keys.length !== input.signatures.length) {
      throw new TypeError("V3 key/signature sets must be non-empty, bounded, and equal in length");
    }
    const keys: SignerKeyEntryV3[] = input.keys.map((value, index) => {
      if (!isRecord(value)) throw new TypeError(`keys[${index}] must be a plain object`);
      assertExactKeys(value, ["id", "publicKey"], `keys[${index}]`);
      if (typeof value.id !== "string" || value.id.length === 0 || value.id.length > MAX_ALGORITHM_ID_CHARS ||
          typeof value.publicKey !== "string") {
        throw new TypeError(`keys[${index}] is malformed`);
      }
      SignatureValidator.validatePublicKey(value.id, value.publicKey, `keys[${index}].publicKey`);
      decodeCanonicalBase64(value.publicKey, `keys[${index}].publicKey`);
      return { id: value.id as KeyId, publicKey: value.publicKey };
    });
    const signatures: SignatureEntryV3[] = input.signatures.map((value, index) => {
      if (!isRecord(value)) throw new TypeError(`signatures[${index}] must be a plain object`);
      assertExactKeys(value, ["alg", "signature"], `signatures[${index}]`);
      if (typeof value.alg !== "string" || value.alg.length === 0 || value.alg.length > MAX_ALGORITHM_ID_CHARS ||
          typeof value.signature !== "string") {
        throw new TypeError(`signatures[${index}] is malformed`);
      }
      SignatureValidator.validateSignature(value.alg, value.signature, `signatures[${index}].signature`);
      decodeCanonicalBase64(value.signature, `signatures[${index}].signature`);
      return { alg: value.alg as KeyId, signature: value.signature };
    });
    const ids = keys.map((entry) => entry.id);
    const signatureIds = signatures.map((entry) => entry.alg);
    if (new Set(ids).size !== ids.length || new Set(signatureIds).size !== signatureIds.length ||
        ids.some((id) => !signatureIds.includes(id)) || signatureIds.some((id) => !ids.includes(id))) {
      throw new TypeError("V3 key and signature algorithm IDs must match uniquely");
    }
    if (ids.some((id, index) => index > 0 && compareText(ids[index - 1], id) >= 0) ||
        signatureIds.some((id, index) => index > 0 && compareText(signatureIds[index - 1], id) >= 0)) {
      throw new TypeError("V3 key and signature entries must be sorted by KeyId");
    }
    if (typeof input.contentType === "string" && input.contentType.length > MAX_CONTENT_TYPE_CHARS) {
      throw new TypeError("contentType is oversized");
    }
    return new MajikSignatureRecordV3({
      version: 3,
      payloadVersion: 3,
      signerId: bytesToBase64(signerBytes) as MajikKeyFingerprint,
      keys,
      contentHash: contentHash.toJSON(),
      ...(input.contentType !== undefined ? { contentType: input.contentType as string } : {}),
      timestamp: input.timestamp,
      signatures,
      policyHash: policyHash.toJSON(),
      ...(input.validUntil !== undefined ? { validUntil: input.validUntil as string } : {}),
      ...(versionChainHash ? { versionChainHash: versionChainHash.toJSON() } : {}),
      ...(sessionContextHash ? { sessionContextHash: sessionContextHash.toJSON() } : {}),
      ...(previousSignatureHash ? { previousSignatureHash: previousSignatureHash.toJSON() } : {}),
      ...(tsa ? { tsa } : {}),
    }, V3_RECORD_TOKEN);
  }

  /** Creates a V3 object from the supplied cbor representation after validating its structure. */
  static fromCBOR(input: Uint8Array | ArrayBuffer): MajikSignatureRecordV3 {
    return signatureFromCBORModel(decodeDeterministicCBOR(input));
  }

  /** Serializes this V3 object to its json representation. */
  toJSON(): MajikSignatureV3JSON {
    return {
      version: 3,
      payloadVersion: 3,
      signerId: this.#data.signerId,
      keys: this.#data.keys.map((entry) => ({ ...entry })),
      contentHash: { ...this.#data.contentHash },
      ...(this.#data.contentType !== undefined ? { contentType: this.#data.contentType } : {}),
      timestamp: this.#data.timestamp,
      signatures: this.#data.signatures.map((entry) => ({ ...entry })),
      policyHash: { ...this.#data.policyHash },
      ...(this.#data.validUntil !== undefined ? { validUntil: this.#data.validUntil } : {}),
      ...(this.#data.versionChainHash ? { versionChainHash: { ...this.#data.versionChainHash } } : {}),
      ...(this.#data.sessionContextHash ? { sessionContextHash: { ...this.#data.sessionContextHash } } : {}),
      ...(this.#data.previousSignatureHash ? { previousSignatureHash: { ...this.#data.previousSignatureHash } } : {}),
      ...(this.#data.tsa ? { tsa: cloneTimestampV3(this.#data.tsa) } : {}),
    };
  }

  /** Canonical Base64 JSON serialization, compatible with the root version dispatcher. */
  serialize(): string {
    return bytesToBase64(new TextEncoder().encode(JSON.stringify(this.toJSON())));
  }

  /** Serializes this V3 object to its cbor representation. */
  toCBOR(): Uint8Array {
    return encodeDeterministicCBOR(signatureToCBORModel(this.toJSON()));
  }

  /** Verifies the  using the supplied V3 verification requirements. */
  static async verify(
    content: Uint8Array | string,
    input: MajikSignatureRecordV3 | MajikSignatureV3JSON,
    expectedSigner: ExpectedSignerV3,
    options: VerifyOptionsV3 = {},
  ): Promise<VerificationResultV3> {
    const record = this.fromJSON(input);
    const bytes = typeof content === "string" ? new TextEncoder().encode(content) : content;
    if (!(bytes instanceof Uint8Array)) throw new TypeError("V3 verification content must be bytes or UTF-8 text");
    const currentTime = options.now ?? new Date();
    if (!Number.isFinite(currentTime.getTime())) throw new TypeError("now must be a valid Date");
    const expired = record.validUntil !== undefined && currentTime.getTime() > Date.parse(record.validUntil);
    const algorithmPolicy = await evaluateAlgorithmPolicy(record.algorithms, "verify", options.algorithmPolicyProvider);
    const base = {
      algorithmPolicy,
      signerId: record.signerId,
      contentHash: record.contentHash.toJSON(),
      policyHash: record.policyHash.toJSON(),
      algorithms: record.algorithms,
      timestamp: record.timestamp,
      ...(record.contentType !== undefined ? { contentType: record.contentType } : {}),
    };
    const deniedAlgorithm = algorithmPolicy.find((entry) => !entry.allowed);
    if (deniedAlgorithm) {
      return { ...base, valid: false, reason: deniedAlgorithm.reason ?? "Algorithm " + deniedAlgorithm.algorithm + " is not permitted for verification" };
    }
    if (!expectedSignerMatches(record.toJSON(), expectedSigner)) {
      return { ...base, valid: false, reason: "Expected signer identity or public keys do not match the V3 record" };
    }
    const computed = MajikHash.digest(bytes, record.contentHash.alg);
    if (!computed.equals(record.contentHash)) {
      return { ...base, valid: false, reason: "Content hash does not match the V3 signature record" };
    }
    if (expired) return { ...base, valid: false, expired: true, reason: "V3 signature has expired" };
    const payload = buildSigningPayloadV3({
      signerId: record.signerId,
      algorithms: record.algorithms,
      keys: record.keys,
      timestamp: record.timestamp,
      contentHash: record.contentHash.toJSON(),
      ...(record.contentType !== undefined ? { contentType: record.contentType } : {}),
      policyHash: record.policyHash.toJSON(),
      ...(record.validUntil !== undefined ? { validUntil: record.validUntil } : {}),
      ...(record.versionChainHash ? { versionChainHash: record.versionChainHash.toJSON() } : {}),
      ...(record.sessionContextHash ? { sessionContextHash: record.sessionContextHash.toJSON() } : {}),
      ...(record.previousSignatureHash ? { previousSignatureHash: record.previousSignatureHash.toJSON() } : {}),
    });
    for (const entry of record.signatures) {
      const key = record.keys.find((candidate) => candidate.id === entry.alg);
      if (!key) return { ...base, valid: false, reason: `Missing public key for ${entry.alg}` };
      const valid = await SignatureValidator.verify({
        keyId: entry.alg,
        message: payload,
        signature: entry.signature,
        publicKey: key.publicKey,
      });
      if (!valid) return { ...base, valid: false, reason: `Invalid ${entry.alg} signature` };
    }
    return { ...base, valid: true };
  }

  /**
   * Hash the immutable V3 signature record for use as the next participant's
   * signed predecessor reference. Optional TSA metadata is excluded because
   * it may be attached later and is not part of the original signer statement.
   */
  static hashForChain(input: MajikSignatureRecordV3 | MajikSignatureV3JSON): MajikHash {
    const record = this.fromJSON(input).toJSON();
    delete record.tsa;
    const body = encodeDeterministicCBOR(signatureToCBORModel(record));
    const prefix = new TextEncoder().encode("majikah-signature-chain-v3:");
    const payload = new Uint8Array(prefix.byteLength + body.byteLength);
    payload.set(prefix);
    payload.set(body, prefix.byteLength);
    return MajikHash.digest(payload, HASH_ALGORITHM_ID.SHA_256);
  }

  /** Verifies a V3 signature record against a precomputed content hash. */
  static async verifyHash(
    contentHash: MajikHash,
    input: MajikSignatureRecordV3 | MajikSignatureV3JSON,
    expectedSigner: ExpectedSignerV3,
    options: VerifyOptionsV3 = {},
  ): Promise<VerificationResultV3> {
    const record = this.fromJSON(input);
    if (!(contentHash instanceof MajikHash) || !record.contentHash.equals(contentHash)) {
      return {
        valid: false,
        signerId: record.signerId,
        contentHash: record.contentHash.toJSON(),
        policyHash: record.policyHash.toJSON(),
        algorithms: record.algorithms,
        timestamp: record.timestamp,
        reason: "Supplied digest does not match the V3 signature record",
      };
    }
    // The payload signs the digest, so a small helper verifies the same preimage.
    const currentTime = options.now ?? new Date();
    if (!Number.isFinite(currentTime.getTime())) throw new TypeError("now must be a valid Date");
    const algorithmPolicy = await evaluateAlgorithmPolicy(record.algorithms, "verify", options.algorithmPolicyProvider);
    const deniedAlgorithm = algorithmPolicy.find((entry) => !entry.allowed);
    if (deniedAlgorithm) {
      return { valid: false, signerId: record.signerId, timestamp: record.timestamp, algorithmPolicy, reason: deniedAlgorithm.reason ?? "Algorithm " + deniedAlgorithm.algorithm + " is not permitted for verification" };
    }
    if (!expectedSignerMatches(record.toJSON(), expectedSigner)) {
      return { valid: false, signerId: record.signerId, timestamp: record.timestamp, reason: "Expected signer does not match" };
    }
    if (record.validUntil !== undefined && currentTime.getTime() > Date.parse(record.validUntil)) {
      return { valid: false, signerId: record.signerId, timestamp: record.timestamp, expired: true, reason: "V3 signature has expired" };
    }
    const payload = buildSigningPayloadV3({
      signerId: record.signerId, algorithms: record.algorithms, keys: record.keys,
      timestamp: record.timestamp, contentHash: record.contentHash.toJSON(),
      ...(record.contentType !== undefined ? { contentType: record.contentType } : {}),
      policyHash: record.policyHash.toJSON(),
      ...(record.validUntil !== undefined ? { validUntil: record.validUntil } : {}),
      ...(record.versionChainHash ? { versionChainHash: record.versionChainHash.toJSON() } : {}),
      ...(record.sessionContextHash ? { sessionContextHash: record.sessionContextHash.toJSON() } : {}),
      ...(record.previousSignatureHash ? { previousSignatureHash: record.previousSignatureHash.toJSON() } : {}),
    });
    for (const entry of record.signatures) {
      const key = record.keys.find((candidate) => candidate.id === entry.alg)!;
      const valid = await SignatureValidator.verify({ keyId: entry.alg, message: payload, signature: entry.signature, publicKey: key.publicKey });
      if (!valid) return { valid: false, signerId: record.signerId, timestamp: record.timestamp, algorithmPolicy, reason: `Invalid ${entry.alg} signature` };
    }
    return {
      valid: true,
      signerId: record.signerId,
      contentHash: record.contentHash.toJSON(),
      policyHash: record.policyHash.toJSON(),
      algorithms: record.algorithms,
      timestamp: record.timestamp,
      algorithmPolicy,
    };
  }
}

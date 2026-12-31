import type { MajikSignatureRecordContract } from "../../core/implementations/contracts/signature-record.contract.js";
/**
 * majik-signature-v2.ts
 *
 * Algorithm-agile signature record implementation. This class is deliberately
 * separate from the frozen v1 implementation while envelope consumers migrate.
 * New v2 signing and verification always dispatch through SignatureHandler.
 */

import type { KeyId, MajikKey, MajikKeyFingerprint } from "@majikah/majik-key";

import {
  DEFAULT_SIGNATURE_ALGORITHMS,
  resolveSignatureAlgorithms,
  type SignatureHandler,
  type SignatureByteLength,
} from "../../core/signature/index.js";
import {
  base64ToBytes,
  bytesToBase64,
  HASH_ALGORITHM_ID,
  MajikHash,
  type HashAlgorithmId,
  type MajikHashJSON,
} from "../../core/hash/index.js";
import { hashSource } from "../../core/streaming/sha256-stream.js";
import type {
  StreamingByteSource,
  StreamingHashOptions,
} from "../../core/streaming/types.js";
import {
  buildSigningPayload,
  buildSigningPayloadV2,
  buildSignatureAttestationBytes,
  buildSignatureAttestationBytesV2,
  buildTSACanonicalBytes,
  buildTSACanonicalBytesV2,
} from "../../core/payload.js";
import { encodeCBOR, decodeCBOR } from "../../core/cbor/index.js";

import {
  MAX_TSA_FIELD_CHARS,
  MAX_TIMESTAMP_CHARS,
  MAX_SIGNATURE_ALGORITHMS_PER_RECORD,
  MAX_ALGORITHM_ID_CHARS,
  MAX_TSA_SIGNATURE_NESTING,
} from "../../core/constants.js";
import { isDenseDataArray, isPlainDataRecord } from "../../core/security/untrusted-input.js";
import type {
  MajikSignatureJSON,
  MajikSignerPublicKeys,
  MajikTimestamp,
  MajikTSAPayload,
  TSADigestScope,
} from "../v1/types.js";
import type {
  ExpectedSignerV2,
  MajikSignatureV2JSON,
  MajikTimestampV2,
  MajikTSARequestV2,
  MajikTSAPayloadV2,
  TSAVerificationResultV2,
  SignTSAOptionsV2,
  SignerKeyEntry,
  SignatureEntry,
  MajikSignatureCompactV2JSON,
} from "./types.js";
import { MajikSignatureValidator } from "../v1/validator.js";
import { HashValidator } from "../../core/hash/validator.js";
import { SignatureValidator } from "../../core/signature/validator.js";

/** Options for creating a V2 signature record. */
export interface SignOptionsV2 {
  /** Selected Majik Key signature IDs; defaults to Ed25519 + ML-DSA-87. */
  algorithms?: readonly KeyId[];
  /** Digest used for content and commitment hashes; defaults to SHA-256. */
  hashAlgorithm?: HashAlgorithmId;
  contentType?: string;
  timestamp?: string;
  validUntil?: string;
  allowlistHash?: MajikHash;
  versionChainHash?: MajikHash;
  sessionContextHash?: MajikHash;
  /** Issuer-authenticated envelope policy commitment; normally set by file orchestration. */
  policyHash?: MajikHash;
}

/** Caller policy options applied while verifying a V2 signature record. */
export interface VerifyOptionsV2 {
  now?: Date;
  /** Optional application policy requiring a particular algorithm set. */
  requiredAlgorithms?: readonly KeyId[];
}

/** Structured result for V2 record verification; a valid result has passed every required check. */
export interface VerificationResultV2 {
  valid: boolean;
  signerId?: MajikKeyFingerprint;
  contentHash?: MajikHashJSON;
  algorithms?: readonly KeyId[];
  timestamp: string;
  contentType?: string;
  expired?: boolean;
  reason?: string;
}

interface InternalTimestampV2 {
  version: 2;
  payloadVersion: 1 | 2;
  id: string;
  payload: {
    digest: MajikHash;
    scope?: TSADigestScope;
    nonce: string;
    timestamp: string;
    tsa: {
      id: string;
      signerFingerprint: string;
    };
  };
  signature: MajikSignatureRecordV2;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return isPlainDataRecord(value);
}

function assertExactKeys(
  value: Record<string, unknown>,
  allowed: readonly string[],
  field: string,
): void {
  const allowedSet = new Set(allowed);
  const unexpected = Object.keys(value).filter((key) => !allowedSet.has(key));
  if (unexpected.length > 0) {
    throw new TypeError(
      `${field} contains unsupported field(s): ${unexpected.join(", ")}`,
    );
  }
}

function decodeBase64(
  value: string,
  field: string,
  expectedBytes?: number,
): Uint8Array {
  if (
    typeof value !== "string" ||
    value.length === 0 ||
    (expectedBytes !== undefined &&
      value.length !== Math.ceil(expectedBytes / 3) * 4)
  ) {
    throw new TypeError(
      expectedBytes === undefined
        ? `${field} must be a non-empty Base64 string`
        : `${field} must encode exactly ${expectedBytes} bytes`,
    );
  }
  const bytes = base64ToBytes(value);
  if (bytesToBase64(bytes) !== value) {
    throw new TypeError(`${field} must use canonical Base64 encoding`);
  }
  return bytes;
}

function encodeUtf8Base64(value: Uint8Array): string {
  return bytesToBase64(value);
}

function compareIds(a: string, b: string): number {
  return a < b ? -1 : a > b ? 1 : 0;
}

function assertByteLength(
  bytes: Uint8Array,
  constraint: SignatureByteLength,
  field: string,
): void {
  const valid =
    typeof constraint === "number"
      ? bytes.byteLength === constraint
      : bytes.byteLength >= constraint.min &&
        bytes.byteLength <= constraint.max;
  if (!valid) {
    const expected =
      typeof constraint === "number"
        ? `${constraint} bytes`
        : `${constraint.min}–${constraint.max} bytes`;
    throw new TypeError(
      `${field} must be ${expected}; received ${bytes.byteLength} bytes`,
    );
  }
}

function validIsoTimestamp(
  value: unknown,
  field: string,
): asserts value is string {
  if (
    typeof value !== "string" ||
    value.length > MAX_TIMESTAMP_CHARS ||
    !Number.isFinite(Date.parse(value)) ||
    new Date(Date.parse(value)).toISOString() !== value
  ) {
    throw new TypeError(`${field} must be a canonical ISO 8601 timestamp`);
  }
}

function parseTimestampV2(value: unknown): MajikTimestampV2 {
  if (
    !isRecord(value) ||
    value.version !== 2 ||
    (value.payloadVersion !== 1 && value.payloadVersion !== 2) ||
    typeof value.id !== "string" ||
    value.id.trim().length === 0 ||
    value.id.length > MAX_TSA_FIELD_CHARS ||
    !isRecord(value.payload) ||
    !isRecord(value.payload.tsa) ||
    typeof value.payload.tsa.id !== "string" ||
    value.payload.tsa.id.trim().length === 0 ||
    value.payload.tsa.id.length > MAX_TSA_FIELD_CHARS ||
    typeof value.payload.tsa.signerFingerprint !== "string" ||
    value.payload.tsa.signerFingerprint.length > 64 ||
    typeof value.payload.nonce !== "string"
  ) {
    throw new TypeError("V2 TSA record is malformed");
  }
  if (!isRecord(value.payload.digest)) {
    throw new TypeError("tsa.payload.digest must be a hash entry");
  }
  assertExactKeys(value, ["version", "payloadVersion", "id", "payload", "signature"], "tsa");
  assertExactKeys(value.payload, ["digest", "nonce", "timestamp", "tsa"], "tsa.payload");
  assertExactKeys(value.payload.tsa, ["id", "signerFingerprint"], "tsa.payload.tsa");
  assertExactKeys(value.payload.digest, ["alg", "hash", "scope"], "tsa.payload.digest");
  validIsoTimestamp(value.payload.timestamp, "tsa.payload.timestamp");
  if (
    decodeBase64(value.payload.nonce, "tsa.payload.nonce", 32).byteLength !== 32
  ) {
    throw new TypeError("tsa.payload.nonce must encode exactly 32 bytes");
  }
  if (
    decodeBase64(
      value.payload.tsa.signerFingerprint,
      "tsa.payload.tsa.signerFingerprint",
      32,
    ).byteLength !== 32
  ) {
    throw new TypeError(
      "tsa.payload.tsa.signerFingerprint must encode a 32-byte fingerprint",
    );
  }

  const scope = value.payload.digest.scope;
  const digest = MajikHash.fromJSON({
    alg: value.payload.digest.alg,
    hash: value.payload.digest.hash,
  });
  if (scope !== undefined && scope !== "content" && scope !== "signature") {
    throw new TypeError("tsa.payload.scope must be content or signature");
  }
  if (value.payloadVersion === 1 && digest.alg !== HASH_ALGORITHM_ID.SHA_256) {
    throw new TypeError("Migrated v1 TSA payloads must retain SHA-256");
  }
  if (!isRecord(value.signature) || value.signature.version !== 2) {
    throw new TypeError("V2 TSA record must contain a v2 signature schema");
  }

  return {
    version: 2,
    payloadVersion: value.payloadVersion,
    id: value.id,
    payload: {
      digest: {
        ...digest.toJSON(),
        ...(scope !== undefined ? { scope } : {}),
      },
      nonce: value.payload.nonce,
      timestamp: value.payload.timestamp,
      tsa: {
        id: value.payload.tsa.id,
        signerFingerprint: value.payload.tsa.signerFingerprint,
      },
    },
    signature: value.signature as unknown as MajikSignatureV2JSON,
  };
}

function toLegacySignatureJSON(
  signature: MajikSignatureRecordV2,
): MajikSignatureJSON {
  if (signature.payloadVersion !== 1) {
    throw new TypeError(
      "Only migrated v1 signatures have a legacy payload representation",
    );
  }
  const edKey = signature.keys.find((entry) => entry.id === "classic:ed25519");
  const mlKey = signature.keys.find((entry) => entry.id === "pq:ml-dsa-87");
  const edSignature = signature.signatures.find(
    (entry) => entry.alg === "classic:ed25519",
  );
  const mlSignature = signature.signatures.find(
    (entry) => entry.alg === "pq:ml-dsa-87",
  );
  if (!edKey || !mlKey || !edSignature || !mlSignature) {
    throw new TypeError(
      "Migrated v1 signature is missing a legacy hybrid component",
    );
  }
  return {
    version: 1,
    signerId: signature.signerId,
    signerEdPublicKey: edKey.publicKey,
    signerMlDsaPublicKey: mlKey.publicKey,
    contentHash: signature.contentHash.toBase64(),
    ...(signature.contentType !== undefined
      ? { contentType: signature.contentType }
      : {}),
    timestamp: signature.timestamp,
    edSignature: edSignature.signature,
    mlDsaSignature: mlSignature.signature,
    ...(signature.allowlistHash
      ? { allowlistHash: signature.allowlistHash.toBase64() }
      : {}),
    ...(signature.validUntil !== undefined
      ? { validUntil: signature.validUntil }
      : {}),
    ...(signature.versionChainHash
      ? { versionChainHash: signature.versionChainHash.toBase64() }
      : {}),
    ...(signature.sessionContextHash
      ? { sessionContextHash: signature.sessionContextHash.toBase64() }
      : {}),
  };
}

function legacyTsaPayload(timestamp: InternalTimestampV2): MajikTSAPayload {
  if (
    timestamp.payloadVersion !== 1 ||
    timestamp.payload.digest.alg !== HASH_ALGORITHM_ID.SHA_256
  ) {
    throw new TypeError("Timestamp is not a migrated v1 TSA payload");
  }
  return {
    digest: {
      algorithm: "SHA-256",
      value: timestamp.payload.digest.toBase64(),
      ...(timestamp.payload.scope !== undefined
        ? { scope: timestamp.payload.scope }
        : {}),
    },
    nonce: timestamp.payload.nonce,
    timestamp: timestamp.payload.timestamp,
    tsa: { ...timestamp.payload.tsa },
  };
}

function legacyTimestampToV2(value: unknown, depth = 0): MajikTimestampV2 {
  if (!isRecord(value) || value.version !== 1 || !isRecord(value.payload)) {
    throw new TypeError("Legacy TSA record is malformed");
  }
  const digest = value.payload.digest;
  if (
    !isRecord(digest) ||
    digest.algorithm !== "SHA-256" ||
    typeof digest.value !== "string"
  ) {
    throw new TypeError("Legacy TSA digest must be SHA-256 Base64");
  }
  const tsa = value.payload.tsa;
  if (
    !isRecord(tsa) ||
    typeof tsa.id !== "string" ||
    typeof tsa.signerFingerprint !== "string"
  ) {
    throw new TypeError("Legacy TSA identity is malformed");
  }
  if (
    typeof value.id !== "string" ||
    typeof value.payload.nonce !== "string" ||
    typeof value.payload.timestamp !== "string" ||
    !isRecord(value.signature)
  ) {
    throw new TypeError("Legacy TSA record fields are malformed");
  }

  const legacySignature = MajikSignatureRecordV2.fromLegacyJSON(
    value.signature as unknown as MajikSignatureJSON,
    depth + 1,
  );
  return {
    version: 2,
    payloadVersion: 1,
    id: value.id,
    payload: {
      digest: {
        ...MajikHash.fromLegacyBase64(
          digest.value,
          HASH_ALGORITHM_ID.SHA_256,
        ).toJSON(),
        ...(digest.scope !== undefined
          ? { scope: digest.scope as TSADigestScope }
          : {}),
      },
      nonce: value.payload.nonce,
      timestamp: value.payload.timestamp,
      tsa: {
        id: tsa.id,
        signerFingerprint: tsa.signerFingerprint,
      },
    },
    signature: legacySignature.toJSON(),
  };
}

function hashJsonToCbor(value: MajikHashJSON): {
  alg: HashAlgorithmId;
  hash: Uint8Array;
} {
  return MajikHash.fromJSON(value).toCBOR();
}

function hashCborToJson(value: unknown): MajikHashJSON {
  return MajikHash.fromCBOR(value).toJSON();
}

function signatureToCborModel(
  value: MajikSignatureV2JSON,
): Record<string, unknown> {
  return {
    version: 2,
    payloadVersion: value.payloadVersion,
    signerId: decodeBase64(value.signerId, "signerId"),
    keys: value.keys.map((entry) => ({
      id: entry.id,
      publicKey: decodeBase64(entry.publicKey, `keys[${entry.id}].publicKey`),
    })),
    contentHash: hashJsonToCbor(value.contentHash),
    ...(value.contentType !== undefined
      ? { contentType: value.contentType }
      : {}),
    timestamp: value.timestamp,
    signatures: value.signatures.map((entry) => ({
      alg: entry.alg,
      signature: decodeBase64(entry.signature, `signatures[${entry.alg}]`),
    })),
    ...(value.allowlistHash !== undefined
      ? { allowlistHash: hashJsonToCbor(value.allowlistHash) }
      : {}),
    ...(value.validUntil !== undefined ? { validUntil: value.validUntil } : {}),
    ...(value.versionChainHash !== undefined
      ? { versionChainHash: hashJsonToCbor(value.versionChainHash) }
      : {}),
    ...(value.sessionContextHash !== undefined
      ? { sessionContextHash: hashJsonToCbor(value.sessionContextHash) }
      : {}),
    ...(value.policyHash !== undefined
      ? { policyHash: hashJsonToCbor(value.policyHash) }
      : {}),
    ...(value.tsa !== undefined
      ? {
          tsa: {
            version: 2,
            payloadVersion: value.tsa.payloadVersion,
            id: value.tsa.id,
            payload: {
              digest: hashJsonToCbor(value.tsa.payload.digest),
              ...(value.tsa.payload.digest.scope !== undefined
                ? { scope: value.tsa.payload.digest.scope }
                : {}),
              nonce: decodeBase64(value.tsa.payload.nonce, "tsa.payload.nonce"),
              timestamp: value.tsa.payload.timestamp,
              tsa: {
                id: value.tsa.payload.tsa.id,
                signerFingerprint: decodeBase64(
                  value.tsa.payload.tsa.signerFingerprint,
                  "tsa.payload.tsa.signerFingerprint",
                ),
              },
            },
            signature: signatureToCborModel(value.tsa.signature),
          },
        }
      : {}),
  };
}

function signatureFromCborModel(value: unknown): MajikSignatureV2JSON {
  if (
    !isRecord(value) ||
    value.version !== 2 ||
    !isDenseDataArray(value.keys, MAX_SIGNATURE_ALGORITHMS_PER_RECORD) ||
    !isDenseDataArray(value.signatures, MAX_SIGNATURE_ALGORITHMS_PER_RECORD) ||
    !(value.signerId instanceof Uint8Array)
  ) {
    throw new TypeError("V2 CBOR signature record is malformed");
  }
  assertExactKeys(
    value,
    [
      "version", "payloadVersion", "signerId", "keys", "contentHash",
      "contentType", "timestamp", "signatures", "allowlistHash",
      "validUntil", "versionChainHash", "sessionContextHash", "policyHash", "tsa",
    ],
    "CBOR signature record",
  );
  const keys = value.keys.map((entry, index) => {
    if (
      !isRecord(entry) ||
      typeof entry.id !== "string" ||
      !(entry.publicKey instanceof Uint8Array)
    ) {
      throw new TypeError(`CBOR keys[${index}] is malformed`);
    }
    assertExactKeys(entry, ["id", "publicKey"], `CBOR keys[${index}]`);
    return {
      id: entry.id as KeyId,
      publicKey: encodeUtf8Base64(entry.publicKey),
    };
  });
  const signatures = value.signatures.map((entry, index) => {
    if (
      !isRecord(entry) ||
      typeof entry.alg !== "string" ||
      !(entry.signature instanceof Uint8Array)
    ) {
      throw new TypeError(`CBOR signatures[${index}] is malformed`);
    }
    assertExactKeys(entry, ["alg", "signature"], `CBOR signatures[${index}]`);
    return {
      alg: entry.alg as KeyId,
      signature: encodeUtf8Base64(entry.signature),
    };
  });
  let tsa: MajikTimestampV2 | undefined;
  if (value.tsa !== undefined) {
    if (
      !isRecord(value.tsa) ||
      value.tsa.version !== 2 ||
      !isRecord(value.tsa.payload) ||
      !isRecord(value.tsa.payload.tsa) ||
      !isRecord(value.tsa.payload.digest)
    ) {
      throw new TypeError("CBOR TSA record is malformed");
    }
    assertExactKeys(
      value.tsa,
      ["version", "payloadVersion", "id", "payload", "signature"],
      "CBOR TSA record",
    );
    assertExactKeys(
      value.tsa.payload,
      ["digest", "scope", "nonce", "timestamp", "tsa"],
      "CBOR TSA payload",
    );
    assertExactKeys(
      value.tsa.payload.digest,
      ["alg", "hash"],
      "CBOR TSA digest",
    );
    assertExactKeys(
      value.tsa.payload.tsa,
      ["id", "signerFingerprint"],
      "CBOR TSA identity",
    );
    tsa = {
      version: 2,
      payloadVersion: value.tsa.payloadVersion as 1 | 2,
      id: String(value.tsa.id),
      payload: {
        digest: {
          ...hashCborToJson(value.tsa.payload.digest),
          ...(value.tsa.payload.scope !== undefined
            ? { scope: value.tsa.payload.scope as TSADigestScope }
            : {}),
        },
        nonce: encodeUtf8Base64(value.tsa.payload.nonce as Uint8Array),
        timestamp: String(value.tsa.payload.timestamp),
        tsa: {
          id: String(value.tsa.payload.tsa.id),
          signerFingerprint: encodeUtf8Base64(
            value.tsa.payload.tsa.signerFingerprint as Uint8Array,
          ),
        },
      },
      signature: signatureFromCborModel(value.tsa.signature),
    };
  }

  return {
    version: 2,
    payloadVersion: value.payloadVersion as 1 | 2,
    signerId: encodeUtf8Base64(value.signerId),
    keys,
    contentHash: hashCborToJson(value.contentHash),
    ...(typeof value.contentType === "string"
      ? { contentType: value.contentType }
      : {}),
    timestamp: String(value.timestamp),
    signatures,
    ...(value.allowlistHash !== undefined
      ? { allowlistHash: hashCborToJson(value.allowlistHash) }
      : {}),
    ...(typeof value.validUntil === "string"
      ? { validUntil: value.validUntil }
      : {}),
    ...(value.versionChainHash !== undefined
      ? { versionChainHash: hashCborToJson(value.versionChainHash) }
      : {}),
    ...(value.sessionContextHash !== undefined
      ? { sessionContextHash: hashCborToJson(value.sessionContextHash) }
      : {}),
    ...(value.policyHash !== undefined
      ? { policyHash: hashCborToJson(value.policyHash) }
      : {}),
    ...(tsa ? { tsa } : {}),
  };
}

/** Private construction capability; records are created through sign() or validated parsers. */
const V2_RECORD_CONSTRUCTION_TOKEN = Symbol("V2 record construction");

/**
 * Immutable V2 signature value object. Digest fields are represented as MajikHash
 * internally and encoded as canonical JSON hex or native CBOR byte strings.
 * Parsing validates structure only; use verify() with trusted signer keys to authenticate it.
 */
export class MajikSignatureRecordV2 implements MajikSignatureRecordContract<2, MajikKeyFingerprint, MajikHash, unknown> {
  readonly #version = 2 as const;
  readonly #payloadVersion: 1 | 2;
  readonly #signerId: MajikKeyFingerprint;
  readonly #keys: readonly SignerKeyEntry[];
  readonly #contentHash: MajikHash;
  readonly #contentType?: string;
  readonly #timestamp: string;
  readonly #signatures: readonly SignatureEntry[];
  readonly #allowlistHash?: MajikHash;
  readonly #validUntil?: string;
  readonly #versionChainHash?: MajikHash;
  readonly #sessionContextHash?: MajikHash;
  readonly #policyHash?: MajikHash;
  readonly #tsa?: InternalTimestampV2;

  /** Construct only after V2 input validation; use sign() or a validated parser. */
  private constructor(
    data: MajikSignatureV2JSON,
    depth: number,
    token: typeof V2_RECORD_CONSTRUCTION_TOKEN,
  ) {
    if (token !== V2_RECORD_CONSTRUCTION_TOKEN) {
      throw new TypeError("Use MajikSignatureRecordV2.sign() or fromJSON() to create records");
    }
    this.#payloadVersion = data.payloadVersion;
    this.#signerId = data.signerId;
    this.#keys = Object.freeze(
      data.keys.map((entry) =>
        Object.freeze({ id: entry.id, publicKey: entry.publicKey }),
      ),
    );
    this.#contentHash = MajikHash.fromJSON(data.contentHash);
    this.#contentType = data.contentType;
    this.#timestamp = data.timestamp;
    this.#signatures = Object.freeze(
      data.signatures.map((entry) =>
        Object.freeze({ alg: entry.alg, signature: entry.signature }),
      ),
    );
    this.#allowlistHash = data.allowlistHash
      ? MajikHash.fromJSON(data.allowlistHash)
      : undefined;
    this.#validUntil = data.validUntil;
    this.#versionChainHash = data.versionChainHash
      ? MajikHash.fromJSON(data.versionChainHash)
      : undefined;
    this.#sessionContextHash = data.sessionContextHash
      ? MajikHash.fromJSON(data.sessionContextHash)
      : undefined;
    this.#policyHash = data.policyHash
      ? MajikHash.fromJSON(data.policyHash)
      : undefined;
    if (data.tsa) {
      const tsaSignature = MajikSignatureRecordV2.fromJSON(
        data.tsa.signature,
        depth + 1,
      );
      if (tsaSignature.hasTSA) {
        throw new TypeError(
          "A TSA signing record must not contain a nested TSA token",
        );
      }
      this.#tsa = {
        version: 2,
        payloadVersion: data.tsa.payloadVersion,
        id: data.tsa.id,
        payload: {
          digest: MajikHash.fromJSON(data.tsa.payload.digest),
          ...(data.tsa.payload.digest.scope !== undefined
            ? { scope: data.tsa.payload.digest.scope }
            : {}),
          nonce: data.tsa.payload.nonce,
          timestamp: data.tsa.payload.timestamp,
          tsa: { ...data.tsa.payload.tsa },
        },
        signature: tsaSignature,
      };
    } else {
      this.#tsa = undefined;
    }
    Object.freeze(this);
  }

  /** Serialized record schema version. */
  get version(): 2 {
    return this.#version;
  }
  /** Canonical signing-payload version; may remain 1 for migrated V1 records. */
  get payloadVersion(): 1 | 2 {
    return this.#payloadVersion;
  }
  /** Majik Key fingerprint identifying the signer. */
  get signerId(): MajikKeyFingerprint {
    return this.#signerId;
  }
  /** Immutable public-key entries for every algorithm represented in this record. */
  get keys(): readonly SignerKeyEntry[] {
    return this.#keys;
  }
  /** Typed digest of the signed content, including its registered algorithm ID. */
  get contentHash(): MajikHash {
    return this.#contentHash;
  }
  /** Optional content/media type bound into the signed payload. */
  get contentType(): string | undefined {
    return this.#contentType;
  }
  /** Timestamp string included in the canonical signed payload. */
  get timestamp(): string {
    return this.#timestamp;
  }
  /** Immutable algorithm-tagged signatures over this record's canonical payload. */
  get signatures(): readonly SignatureEntry[] {
    return this.#signatures;
  }
  /** Legacy V1/V2 signer-allowlist commitment, when retained in the record. */
  get allowlistHash(): MajikHash | undefined {
    return this.#allowlistHash;
  }
  /** Optional expiry timestamp for application verification policy. */
  get validUntil(): string | undefined {
    return this.#validUntil;
  }
  /** Optional commitment to the associated file revision chain. */
  get versionChainHash(): MajikHash | undefined {
    return this.#versionChainHash;
  }
  /** Optional digest binding this record to a canonical signing-session context. */
  get sessionContextHash(): MajikHash | undefined {
    return this.#sessionContextHash;
  }
  /** Optional issuer-signed commitment to the envelope policy. */
  get policyHash(): MajikHash | undefined {
    return this.#policyHash;
  }

  /** Optional v2 or migrated v1 TSA record; presence alone does not establish trust. */
  get tsa(): MajikTimestampV2 | undefined {
    if (!this.#tsa) return undefined;
    return {
      version: 2,
      payloadVersion: this.#tsa.payloadVersion,
      id: this.#tsa.id,
      payload: {
        digest: {
          ...this.#tsa.payload.digest.toJSON(),
          ...(this.#tsa.payload.scope !== undefined
            ? { scope: this.#tsa.payload.scope }
            : {}),
        },
        nonce: this.#tsa.payload.nonce,
        timestamp: this.#tsa.payload.timestamp,
        tsa: { ...this.#tsa.payload.tsa },
      },
      signature: this.#tsa.signature.toJSON(),
    };
  }

  /** Whether a timestamp token is present; presence alone does not establish TSA trust. */
  get hasTSA(): boolean {
    return this.#tsa !== undefined;
  }

  /**
   * Build the digest request sent to a TSA.
   *
   * Content scope reuses the record's already-computed content hash. Signature
   * scope computes a separate digest over the canonical v2 signature
   * attestation, excluding any already attached TSA token.
   */
  buildTSARequestPayload(
    scope: TSADigestScope = "content",
    signatureDigestAlgorithm: HashAlgorithmId = HASH_ALGORITHM_ID.SHA_256,
  ): MajikTSARequestV2 {
    if (scope !== "content" && scope !== "signature") {
      throw new TypeError("TSA digest scope must be content or signature");
    }

    const digest =
      scope === "content"
        ? this.#contentHash
        : MajikHash.digest(
            buildSignatureAttestationBytesV2(this.toJSON()),
            signatureDigestAlgorithm,
          );
    return {
      digest: {
        ...digest.toJSON(),
        scope,
      },
    };
  }

  /**
   * Return a new signature value with a verified TSA token attached.
   * V2 tokens are supported; migrated V1 tokens are limited to their original
   * SHA-256 content-scope semantics. The original value is never mutated.
   */
  async withTSA(
    timestamp: MajikTimestampV2,
    trustedTsaSigner?: ExpectedSignerV2,
  ): Promise<MajikSignatureRecordV2> {
    if (this.#tsa) {
      throw new TypeError("A TSA token is already attached to this signature");
    }
    const parsed = parseTimestampV2(timestamp);
    if (
      parsed.payloadVersion === 1 &&
      (parsed.payload.digest.scope === "signature" ||
        this.#contentHash.alg !== HASH_ALGORITHM_ID.SHA_256)
    ) {
      throw new TypeError(
        "A migrated v1 TSA token can only attest SHA-256 content scope on a v2 signature",
      );
    }
    const candidate = MajikSignatureRecordV2.fromJSON({
      ...this.toJSON(),
      tsa: parsed,
    });
    const verification = await candidate.verifyTSA(trustedTsaSigner);
    if (!verification.valid) {
      throw new TypeError(
        `TSA token validation failed: ${verification.reason ?? "unknown error"}`,
      );
    }
    return candidate;
  }

  /**
   * Verify the TSA token's digest binding, canonical payload, and signature.
   *
   * When trustedTsaSigner is omitted, the token is checked against its own
   * embedded keys; valid then means internally consistent, not externally
   * trusted. Migrated v1 tokens reconstruct the original v1 TSA payload bytes.
   */
  async verifyTSA(
    trustedTsaSigner?: ExpectedSignerV2,
  ): Promise<TSAVerificationResultV2> {
    if (!this.#tsa) {
      return {
        valid: false,
        trusted: false,
        reason: "No TSA token is attached",
      };
    }

    const timestamp = this.#tsa;
    const tokenSigner = timestamp.signature;
    if (timestamp.payload.tsa.signerFingerprint !== tokenSigner.signerId) {
      return {
        valid: false,
        trusted: false,
        tsaId: timestamp.payload.tsa.id,
        signerId: tokenSigner.signerId,
        timestamp: timestamp.payload.timestamp,
        digest: {
          ...timestamp.payload.digest.toJSON(),
          ...(timestamp.payload.scope !== undefined
            ? { scope: timestamp.payload.scope }
            : {}),
        },
        reason:
          "TSA identity fingerprint does not match the embedded TSA signer",
      };
    }

    let expectedDigest: MajikHash;
    let canonicalBytes: Uint8Array;
    try {
      const scope = timestamp.payload.scope ?? "content";
      if (timestamp.payloadVersion === 1) {
        if (timestamp.payload.digest.alg !== HASH_ALGORITHM_ID.SHA_256) {
          throw new TypeError("Migrated v1 TSA records must retain SHA-256");
        }
        expectedDigest =
          scope === "signature"
            ? MajikHash.digest(
                buildSignatureAttestationBytes(toLegacySignatureJSON(this)),
                HASH_ALGORITHM_ID.SHA_256,
              )
            : this.#contentHash;
        canonicalBytes = buildTSACanonicalBytes(legacyTsaPayload(timestamp));
      } else {
        expectedDigest =
          scope === "signature"
            ? MajikHash.digest(
                buildSignatureAttestationBytesV2(this.toJSON()),
                timestamp.payload.digest.alg,
              )
            : this.#contentHash;
        const payload: MajikTSAPayloadV2 = {
          digest: {
            ...timestamp.payload.digest.toJSON(),
            ...(timestamp.payload.scope !== undefined
              ? { scope: timestamp.payload.scope }
              : {}),
          },
          nonce: timestamp.payload.nonce,
          timestamp: timestamp.payload.timestamp,
          tsa: { ...timestamp.payload.tsa },
        };
        canonicalBytes = buildTSACanonicalBytesV2(payload);
      }
    } catch (error) {
      return {
        valid: false,
        trusted: false,
        tsaId: timestamp.payload.tsa.id,
        signerId: tokenSigner.signerId,
        timestamp: timestamp.payload.timestamp,
        digest: {
          ...timestamp.payload.digest.toJSON(),
          ...(timestamp.payload.scope !== undefined
            ? { scope: timestamp.payload.scope }
            : {}),
        },
        reason:
          error instanceof Error
            ? error.message
            : "TSA digest validation failed",
      };
    }

    if (!expectedDigest.equals(timestamp.payload.digest)) {
      return {
        valid: false,
        trusted: false,
        tsaId: timestamp.payload.tsa.id,
        signerId: tokenSigner.signerId,
        timestamp: timestamp.payload.timestamp,
        digest: {
          ...timestamp.payload.digest.toJSON(),
          ...(timestamp.payload.scope !== undefined
            ? { scope: timestamp.payload.scope }
            : {}),
        },
        reason:
          timestamp.payload.scope === "signature"
            ? "TSA digest does not match the canonical signature attestation"
            : "TSA digest does not match the signed content hash",
      };
    }

    const expectedSigner = trustedTsaSigner ?? {
      signerId: tokenSigner.signerId,
      keys: tokenSigner.keys.map((entry) => ({ ...entry })),
    };
    const verification = await MajikSignatureRecordV2.verify(
      canonicalBytes,
      tokenSigner,
      expectedSigner,
    );
    return {
      valid: verification.valid,
      trusted: trustedTsaSigner !== undefined && verification.valid,
      tsaId: timestamp.payload.tsa.id,
      signerId: tokenSigner.signerId,
      timestamp: timestamp.payload.timestamp,
      digest: {
        ...timestamp.payload.digest.toJSON(),
        ...(timestamp.payload.scope !== undefined
          ? { scope: timestamp.payload.scope }
          : {}),
      },
      ...(!verification.valid
        ? { reason: verification.reason ?? "TSA signature verification failed" }
        : {}),
    };
  }

  /** Signature algorithm IDs, derived from the signed signature entries. */
  get algorithms(): readonly KeyId[] {
    return Object.freeze(this.#signatures.map((entry) => entry.alg));
  }

  /** Return a detached JSON representation with canonical hexadecimal digest values. */
  toJSON(): MajikSignatureV2JSON {
    return {
      version: 2,
      payloadVersion: this.#payloadVersion,
      signerId: this.#signerId,
      keys: this.#keys.map((entry) => ({ ...entry })),
      contentHash: this.#contentHash.toJSON(),
      ...(this.#contentType !== undefined
        ? { contentType: this.#contentType }
        : {}),
      timestamp: this.#timestamp,
      signatures: this.#signatures.map((entry) => ({ ...entry })),
      ...(this.#allowlistHash
        ? { allowlistHash: this.#allowlistHash.toJSON() }
        : {}),
      ...(this.#validUntil !== undefined
        ? { validUntil: this.#validUntil }
        : {}),
      ...(this.#versionChainHash
        ? { versionChainHash: this.#versionChainHash.toJSON() }
        : {}),
      ...(this.#sessionContextHash
        ? { sessionContextHash: this.#sessionContextHash.toJSON() }
        : {}),
      ...(this.#policyHash ? { policyHash: this.#policyHash.toJSON() } : {}),
      ...(this.#tsa
        ? {
            tsa: {
              version: 2,
              payloadVersion: this.#tsa.payloadVersion,
              id: this.#tsa.id,
              payload: {
                digest: {
                  ...this.#tsa.payload.digest.toJSON(),
                  ...(this.#tsa.payload.scope !== undefined
                    ? { scope: this.#tsa.payload.scope }
                    : {}),
                },
                nonce: this.#tsa.payload.nonce,
                timestamp: this.#tsa.payload.timestamp,
                tsa: { ...this.#tsa.payload.tsa },
              },
              signature: this.#tsa.signature.toJSON(),
            },
          }
        : {}),
    };
  }

  /** Return the signer identity and signed metadata without embedding public keys. */
  toCompact(): MajikSignatureCompactV2JSON {
    return {
      v: 2,
      payloadVersion: this.#payloadVersion,
      signerId: this.#signerId,
      contentHash: this.#contentHash.toJSON(),
      ...(this.#contentType !== undefined
        ? { contentType: this.#contentType }
        : {}),
      timestamp: this.#timestamp,
      signatures: this.#signatures.map((entry) => ({ ...entry })),
      ...(this.#allowlistHash
        ? { allowlistHash: this.#allowlistHash.toJSON() }
        : {}),
      ...(this.#validUntil !== undefined
        ? { validUntil: this.#validUntil }
        : {}),
      ...(this.#versionChainHash
        ? { versionChainHash: this.#versionChainHash.toJSON() }
        : {}),
      ...(this.#sessionContextHash
        ? { sessionContextHash: this.#sessionContextHash.toJSON() }
        : {}),
      ...(this.#policyHash ? { policyHash: this.#policyHash.toJSON() } : {}),
    };
  }

  /** Extract the exact public-key set needed to rehydrate or verify this record. */
  extractPublicKeys(): ExpectedSignerV2 {
    return {
      signerId: this.#signerId,
      keys: this.#keys.map((entry) => ({ ...entry })),
    };
  }

  /** Serialize the full JSON record as canonical Base64-encoded UTF-8 JSON. */
  serialize(): string {
    return bytesToBase64(
      new TextEncoder().encode(JSON.stringify(this.toJSON())),
    );
  }

  /** Alias for serialize(), matching the legacy record's string conversion. */
  toString(): string {
    return this.serialize();
  }

  /** Parse the Base64 JSON representation emitted by serialize(). */
  static deserialize(input: string): MajikSignatureRecordV2 {
    const bytes = decodeBase64(input, "base64 signature");
    const json = new TextDecoder("utf-8", { fatal: true }).decode(bytes);
    return MajikSignatureRecordV2.fromJSON(JSON.parse(json));
  }

  /** Re-run strict structural validation without performing signature math. */
  validate(): void {
    MajikSignatureRecordV2.fromJSON(this.toJSON());
  }

  /** Return whether this record passes structural validation. */
  isValid(): boolean {
    try {
      this.validate();
      return true;
    } catch {
      return false;
    }
  }

  /** Return whether the signed validity window has elapsed. */
  isExpired(now: Date = new Date()): boolean {
    if (!Number.isFinite(now.getTime())) {
      throw new TypeError("Expiry check time must be a valid Date");
    }
    return (
      this.#validUntil !== undefined &&
      now.getTime() > Date.parse(this.#validUntil)
    );
  }

  /**
   * Rehydrate a compact record using a trusted, externally resolved key set.
   * Public keys are never accepted from the compact payload itself.
   */
  static fromCompact(
    compact: MajikSignatureCompactV2JSON,
    expectedSigner: ExpectedSignerV2,
  ): MajikSignatureRecordV2 {
    if (
      !compact ||
      compact.v !== 2 ||
      !expectedSigner ||
      compact.signerId !== expectedSigner.signerId
    ) {
      throw new TypeError(
        "V2 compact signature signer identity does not match the trusted key set",
      );
    }
    if (
      !Array.isArray(expectedSigner.keys) ||
      expectedSigner.keys.length === 0
    ) {
      throw new TypeError(
        "fromCompact() requires the signer's complete public-key set",
      );
    }

    const keyIds = expectedSigner.keys
      .map((entry) => entry.id)
      .sort(compareIds);
    const signatureIds = compact.signatures
      ?.map((entry) => entry.alg)
      .sort(compareIds);
    if (
      !signatureIds ||
      keyIds.length !== signatureIds.length ||
      keyIds.some((id, index) => id !== signatureIds[index])
    ) {
      throw new TypeError(
        "V2 compact signature algorithms do not match the supplied trusted key set",
      );
    }

    return MajikSignatureRecordV2.fromJSON({
      version: 2,
      payloadVersion: compact.payloadVersion,
      signerId: compact.signerId,
      keys: expectedSigner.keys.map((entry) => ({ ...entry })),
      contentHash: compact.contentHash,
      ...(compact.contentType !== undefined
        ? { contentType: compact.contentType }
        : {}),
      timestamp: compact.timestamp,
      signatures: compact.signatures.map((entry) => ({ ...entry })),
      ...(compact.allowlistHash
        ? { allowlistHash: compact.allowlistHash }
        : {}),
      ...(compact.validUntil !== undefined
        ? { validUntil: compact.validUntil }
        : {}),
      ...(compact.versionChainHash
        ? { versionChainHash: compact.versionChainHash }
        : {}),
      ...(compact.sessionContextHash
        ? { sessionContextHash: compact.sessionContextHash }
        : {}),
      ...(compact.policyHash ? { policyHash: compact.policyHash } : {}),
    });
  }

  /** Verify compact data only after resolving the signer from a trusted source. */
  static async verifyCompact(
    content: Uint8Array | string,
    compact: MajikSignatureCompactV2JSON,
    expectedSigner: ExpectedSignerV2,
    options: VerifyOptionsV2 = {},
  ): Promise<VerificationResultV2> {
    if (compact?.signerId !== expectedSigner?.signerId) {
      return {
        valid: false,
        signerId: compact?.signerId,
        contentHash: compact?.contentHash,
        timestamp: compact?.timestamp ?? "",
        reason:
          "V2 compact signature signerId does not match the supplied trusted key set",
      };
    }
    const full = MajikSignatureRecordV2.fromCompact(compact, expectedSigner);
    return MajikSignatureRecordV2.verify(
      content,
      full,
      expectedSigner,
      options,
    );
  }

  /**
   * @deprecated Fixed Ed25519 + ML-DSA-87 compatibility projection.
   * Prefer ExpectedSignerV2 and expectedSignerFromKey() for new code.
   */
  static publicKeysFromMajikKey(key: MajikKey): MajikSignerPublicKeys {
    if (!key || !key.hasSigningKeys) {
      throw new TypeError(
        "MajikKey has no signing public keys. Re-import the key if its public keys are missing.",
      );
    }
    const edPublicKey = key.edPublicKey;
    const mlDsaPublicKey = key.mlDsaPublicKey;
    if (
      !(edPublicKey instanceof Uint8Array) ||
      edPublicKey.byteLength !== 32 ||
      !(mlDsaPublicKey instanceof Uint8Array) ||
      mlDsaPublicKey.byteLength !== 2592
    ) {
      throw new TypeError("MajikKey does not contain the legacy Ed25519 + ML-DSA-87 public-key pair");
    }
    return {
      signerId: key.fingerprint,
      edPublicKey,
      mlDsaPublicKey,
    };
  }

  /** Verify raw content using the public signing keys carried by a MajikKey. */
  static verifyWithKey(
    content: Uint8Array | string,
    signature: MajikSignatureRecordV2 | MajikSignatureV2JSON,
    key: MajikKey,
    options: VerifyOptionsV2 = {},
  ): Promise<VerificationResultV2> {
    const record = signature instanceof MajikSignatureRecordV2
      ? signature
      : MajikSignatureRecordV2.fromJSON(signature);
    const expectedSigner: ExpectedSignerV2 = {
      signerId: key.fingerprint,
      keys: record.keys.map((entry) => ({
        id: entry.id,
        publicKey: bytesToBase64(key.getPublicKey(entry.id)),
      })),
    };
    return MajikSignatureRecordV2.verify(content, record, expectedSigner, options);
  }

  /**
   * Build an algorithm-agile V2 signer descriptor from a MajikKey's public keys.
   * The key does not need to be unlocked; no private key material is accessed.
   */
  static expectedSignerFromKey(
    key: MajikKey,
    algorithms: readonly KeyId[] = DEFAULT_SIGNATURE_ALGORITHMS,
  ): ExpectedSignerV2 {
    if (!key || !key.hasSigningKeys) {
      throw new TypeError("MajikKey has no signing public keys");
    }
    const handlers = resolveSignatureAlgorithms(algorithms);
    return {
      signerId: key.fingerprint,
      keys: handlers.map((handler) => ({
        id: handler.keyId,
        publicKey: bytesToBase64(key.getPublicKey(handler.keyId)),
      })),
    };
  }

  /** Create a signature using selected registered handlers and MajikKey keypairs. */
  static async sign(
    content: Uint8Array | string,
    key: MajikKey,
    options: SignOptionsV2 = {},
  ): Promise<MajikSignatureRecordV2> {
    const input =
      typeof content === "string" ? new TextEncoder().encode(content) : content;
    if (!(input instanceof Uint8Array)) {
      throw new TypeError("Content must be a string or Uint8Array");
    }
    const hash = MajikHash.digest(
      input,
      options.hashAlgorithm ?? HASH_ALGORITHM_ID.SHA_256,
    );
    return MajikSignatureRecordV2.signDigest(hash, key, options);
  }

  /** Sign a bounded-memory source without materializing the complete content. */
  static async signStream(
    source: StreamingByteSource,
    key: MajikKey,
    options: SignOptionsV2 & { streaming?: StreamingHashOptions } = {},
  ): Promise<MajikSignatureRecordV2> {
    const result = await hashSource(source, {
      ...options.streaming,
      algorithm: options.hashAlgorithm ?? HASH_ALGORITHM_ID.SHA_256,
    });
    if (!result.hash) {
      throw new Error("Streaming hash pipeline did not return a MajikHash");
    }
    return MajikSignatureRecordV2.signDigest(result.hash, key, options);
  }

  /**
   * Create a V2 signature record from an already-computed, algorithm-tagged digest.
   *
   * @remarks
   * This avoids re-reading one-shot streaming sources after hashing when a
   * workflow must also commit the digest to an envelope or manifest.
   *
   * The caller is responsible for ensuring that the digest was computed from
   * the exact content being signed. This method signs the supplied digest; it
   * cannot establish that an external digest corresponds to any given file.
   */
  static async signHash(
    contentHash: MajikHash,
    key: MajikKey,
    options: SignOptionsV2 = {},
  ): Promise<MajikSignatureRecordV2> {
    if (!(contentHash instanceof MajikHash)) {
      throw new TypeError("signHash() requires a validated MajikHash instance");
    }
    if (
      options.hashAlgorithm !== undefined &&
      options.hashAlgorithm !== contentHash.alg
    ) {
      throw new TypeError("signHash() hashAlgorithm must match the supplied digest algorithm");
    }
    return MajikSignatureRecordV2.signDigest(contentHash, key, options);
  }

  /** Sign a precomputed content digest using the selected V2 algorithm handlers. */
  private static async signDigest(
    contentHash: MajikHash,
    key: MajikKey,
    options: SignOptionsV2,
  ): Promise<MajikSignatureRecordV2> {
    if (!key || typeof key.getKeypair !== "function") {
      throw new TypeError("A MajikKey instance is required");
    }
    if (key.isLocked) {
      throw new Error("MajikKey is locked. Unlock it before signing.");
    }

    const handlers = resolveSignatureAlgorithms(
      options.algorithms ?? DEFAULT_SIGNATURE_ALGORITHMS,
    );
    const timestamp = options.timestamp ?? new Date().toISOString();
    validIsoTimestamp(timestamp, "timestamp");
    if (options.validUntil !== undefined) {
      validIsoTimestamp(options.validUntil, "validUntil");
    }

    const keyEntries: SignerKeyEntry[] = [];
    const signatureBytes: Array<{
      handler: SignatureHandler;
      bytes: Uint8Array;
    }> = [];
    const secretCopies: Uint8Array[] = [];

    try {
      for (const handler of handlers) {
        const pair = key.getKeypair(handler.keyId);
        if (pair.purpose !== "signature" || pair.algorithm !== handler.keyId) {
          throw new TypeError(
            `MajikKeypair purpose/ID mismatch for ${handler.keyId}`,
          );
        }

        const publicKey = Uint8Array.from(pair.public);
        const secretKey = Uint8Array.from(pair.private);
        secretCopies.push(secretKey);
        keyEntries.push({
          id: handler.keyId,
          publicKey: bytesToBase64(publicKey),
        });
      }

      const algorithmIds = handlers.map((handler) => handler.keyId);
      const payload = buildSigningPayloadV2({
        signerId: key.fingerprint,
        algorithms: algorithmIds,
        keys: keyEntries,
        timestamp,
        contentHash: contentHash.toJSON(),
        contentType: options.contentType,
        allowlistHash: options.allowlistHash?.toJSON(),
        validUntil: options.validUntil,
        versionChainHash: options.versionChainHash?.toJSON(),
        sessionContextHash: options.sessionContextHash?.toJSON(),
        policyHash: options.policyHash?.toJSON(),
      });

      for (let i = 0; i < handlers.length; i++) {
        const handler = handlers[i];
        const signature = await handler.sign({
          message: payload,
          privateKey: secretCopies[i],
        });
        signatureBytes.push({ handler, bytes: signature });
      }

      const json: MajikSignatureV2JSON = {
        version: 2,
        payloadVersion: 2,
        signerId: key.fingerprint,
        keys: keyEntries,
        contentHash: contentHash.toJSON(),
        ...(options.contentType !== undefined
          ? { contentType: options.contentType }
          : {}),
        timestamp,
        signatures: signatureBytes.map(({ handler, bytes }) => ({
          alg: handler.keyId,
          signature: bytesToBase64(bytes),
        })),
        ...(options.allowlistHash
          ? { allowlistHash: options.allowlistHash.toJSON() }
          : {}),
        ...(options.validUntil !== undefined
          ? { validUntil: options.validUntil }
          : {}),
        ...(options.versionChainHash
          ? { versionChainHash: options.versionChainHash.toJSON() }
          : {}),
        ...(options.sessionContextHash
          ? { sessionContextHash: options.sessionContextHash.toJSON() }
          : {}),
        ...(options.policyHash
          ? { policyHash: options.policyHash.toJSON() }
          : {}),
      };
      return MajikSignatureRecordV2.fromJSON(json);
    } finally {
      for (const secret of secretCopies) secret.fill(0);
    }
  }

  /** Strictly parse a v2 record and instantiate every digest as MajikHash. */
  static isRecordInstance(value: unknown): value is MajikSignatureRecordV2 {
    return (
      typeof value === "object" &&
      value !== null &&
      #version in value
    );
  }

  /** Parse and structurally validate an untrusted V2 record, including bounded TSA nesting. */
  static fromJSON(input: unknown, depth = 0): MajikSignatureRecordV2 {
    if (
      !Number.isSafeInteger(depth) ||
      depth < 0 ||
      depth > MAX_TSA_SIGNATURE_NESTING
    ) {
      throw new TypeError(
        "TSA signature nesting exceeds the supported maximum",
      );
    }
    if (MajikSignatureRecordV2.isRecordInstance(input)) return input;
    if (
      !isRecord(input) ||
      input.version !== 2 ||
      (input.payloadVersion !== 1 && input.payloadVersion !== 2) ||
      typeof input.signerId !== "string" ||
      !isDenseDataArray(input.keys, MAX_SIGNATURE_ALGORITHMS_PER_RECORD) ||
      !isDenseDataArray(input.signatures, MAX_SIGNATURE_ALGORITHMS_PER_RECORD)
    ) {
      throw new TypeError("Invalid MajikSignature v2 JSON record");
    }

    const allowedFields = new Set([
      "version",
      "payloadVersion",
      "signerId",
      "keys",
      "contentHash",
      "contentType",
      "timestamp",
      "signatures",
      "allowlistHash",
      "validUntil",
      "versionChainHash",
      "sessionContextHash",
      "policyHash",
      "tsa",
    ]);
    const unexpectedFields = Object.keys(input).filter(
      (field) => !allowedFields.has(field),
    );
    if (unexpectedFields.length > 0) {
      throw new TypeError(
        `V2 signature record contains unsupported field(s): ${unexpectedFields.join(", ")}`,
      );
    }

    validIsoTimestamp(input.timestamp, "timestamp");
    if (input.validUntil !== undefined) {
      validIsoTimestamp(input.validUntil, "validUntil");
    }
    const contentHash = MajikHash.fromJSON(input.contentHash);
    const signerIdBytes = decodeBase64(input.signerId, "signerId", 32);
    if (signerIdBytes.byteLength !== 32) {
      throw new TypeError(
        "signerId must encode a 32-byte Majik Key fingerprint",
      );
    }
    if (input.contentType !== undefined) {
      MajikSignatureValidator.validateContentType(input.contentType);
    }
    const tsa =
      input.tsa === undefined ? undefined : parseTimestampV2(input.tsa);
    const keys = input.keys as SignerKeyEntry[];
    const signatures = input.signatures as SignatureEntry[];
    if (keys.length === 0 || keys.length !== signatures.length) {
      throw new TypeError(
        "V2 keys and signatures must be non-empty and have matching lengths",
      );
    }

    if (
      keys.some((entry) => !isRecord(entry)) ||
      signatures.some((entry) => !isRecord(entry))
    ) {
      throw new TypeError(
        "V2 key and signature entries must be plain data objects without accessors",
      );
    }
    for (const entry of keys) {
      assertExactKeys(
        entry as unknown as Record<string, unknown>,
        ["id", "publicKey"],
        `keys[${String(entry.id)}]`,
      );
    }
    for (const entry of signatures) {
      assertExactKeys(
        entry as unknown as Record<string, unknown>,
        ["alg", "signature"],
        `signatures[${String(entry.alg)}]`,
      );
    }

    if (
      keys.some(
        (entry) =>
          typeof entry.id !== "string" ||
          entry.id.length === 0 ||
          entry.id.length > MAX_ALGORITHM_ID_CHARS,
      ) ||
      signatures.some(
        (entry) =>
          typeof entry.alg !== "string" ||
          entry.alg.length === 0 ||
          entry.alg.length > MAX_ALGORITHM_ID_CHARS,
      )
    ) {
      throw new TypeError("V2 algorithm identifiers are malformed or oversized");
    }

    const keyIds = keys.map((entry) => entry.id);
    const signatureIds = signatures.map((entry) => entry.alg);
    if (
      new Set(keyIds).size !== keyIds.length ||
      new Set(signatureIds).size !== signatureIds.length
    ) {
      throw new TypeError("V2 key and signature algorithm IDs must be unique");
    }
    if (
      keyIds.some((id) => !signatureIds.includes(id)) ||
      signatureIds.some((id) => !keyIds.includes(id))
    ) {
      throw new TypeError(
        "V2 key IDs and signature algorithm IDs must match exactly",
      );
    }

    const sortedKeys = [...keys].sort((a, b) => compareIds(a.id, b.id));
    const sortedSignatures = [...signatures].sort((a, b) =>
      compareIds(a.alg, b.alg),
    );
    if (
      keys.some((entry, index) => entry.id !== sortedKeys[index].id) ||
      signatures.some(
        (entry, index) => entry.alg !== sortedSignatures[index].alg,
      )
    ) {
      throw new TypeError(
        "V2 key and signature entries must be in canonical KeyId order",
      );
    }

    for (const entry of keys) {
      if (
        !isRecord(entry) ||
        typeof entry.id !== "string" ||
        typeof entry.publicKey !== "string"
      ) {
        throw new TypeError(
          "Each v2 key entry must contain a KeyId and Base64 publicKey",
        );
      }
      SignatureValidator.validatePublicKey(
        entry.id,
        entry.publicKey,
        `keys[${entry.id}].publicKey`,
      );
    }
    for (const entry of signatures) {
      if (
        !isRecord(entry) ||
        typeof entry.alg !== "string" ||
        typeof entry.signature !== "string"
      ) {
        throw new TypeError(
          "Each v2 signature entry must contain a KeyId and Base64 signature",
        );
      }
      SignatureValidator.validateSignature(
        entry.alg,
        entry.signature,
        `signatures[${entry.alg}].signature`,
      );
    }

    if (input.payloadVersion === 1) {
      const required = ["classic:ed25519", "pq:ml-dsa-87"];
      if (
        required.length !== keys.length ||
        required.some((id) => !keyIds.includes(id as KeyId)) ||
        contentHash.alg !== HASH_ALGORITHM_ID.SHA_256
      ) {
        throw new TypeError(
          "Migrated v1 signature records must retain the original Ed25519 + ML-DSA-87 profile and SHA-256 content hash",
        );
      }
      for (const hash of [
        input.allowlistHash,
        input.versionChainHash,
        input.sessionContextHash,
      ]) {
        if (
          hash !== undefined &&
          MajikHash.fromJSON(hash).alg !== HASH_ALGORITHM_ID.SHA_256
        ) {
          throw new TypeError("Migrated v1 commitments must retain SHA-256");
        }
      }
    }

    if (input.allowlistHash !== undefined)
      MajikHash.fromJSON(input.allowlistHash);
    if (input.versionChainHash !== undefined)
      MajikHash.fromJSON(input.versionChainHash);
    if (input.sessionContextHash !== undefined)
      MajikHash.fromJSON(input.sessionContextHash);
    if (input.policyHash !== undefined) MajikHash.fromJSON(input.policyHash);
    if (input.payloadVersion === 1 && input.policyHash !== undefined) {
      throw new TypeError(
        "Migrated v1 signatures cannot contain a v2 envelope-policy commitment",
      );
    }

    const data = input as unknown as MajikSignatureV2JSON;
    return new MajikSignatureRecordV2(
      {
        ...data,
        contentHash: contentHash.toJSON(),
        ...(data.allowlistHash
          ? { allowlistHash: MajikHash.fromJSON(data.allowlistHash).toJSON() }
          : {}),
        ...(data.versionChainHash
          ? {
              versionChainHash: MajikHash.fromJSON(
                data.versionChainHash,
              ).toJSON(),
            }
          : {}),
        ...(data.sessionContextHash
          ? {
              sessionContextHash: MajikHash.fromJSON(
                data.sessionContextHash,
              ).toJSON(),
            }
          : {}),
        ...(data.policyHash
          ? { policyHash: MajikHash.fromJSON(data.policyHash).toJSON() }
          : {}),
        ...(tsa ? { tsa } : {}),
      },
      depth,
      V2_RECORD_CONSTRUCTION_TOKEN,
    );
  }

  /** Normalize a legacy V1 TSA token into the V2 runtime while retaining its original canonical payload version. */
  static fromLegacyTSA(input: MajikTimestamp): MajikTimestampV2 {
    MajikSignatureValidator.validateMajikTimestamp(input);
    return legacyTimestampToV2(input);
  }

  /**
   * Normalize a validated V1 signature record into the V2 schema without re-signing.
   * Historical payload semantics and digest algorithms remain unchanged.
   */
  static fromLegacyJSON(
    input: MajikSignatureJSON,
    depth = 0,
  ): MajikSignatureRecordV2 {
    MajikSignatureValidator.validateJSON(input);
    return MajikSignatureRecordV2.fromJSON(
      {
        version: 2,
        payloadVersion: 1,
        signerId: input.signerId,
        keys: [
          { id: "classic:ed25519", publicKey: input.signerEdPublicKey },
          { id: "pq:ml-dsa-87", publicKey: input.signerMlDsaPublicKey },
        ].sort((a, b) => compareIds(a.id, b.id)),
        contentHash: MajikHash.fromLegacyBase64(
          input.contentHash,
          HASH_ALGORITHM_ID.SHA_256,
        ).toJSON(),
        ...(input.contentType !== undefined
          ? { contentType: input.contentType }
          : {}),
        timestamp: input.timestamp,
        signatures: [
          { alg: "classic:ed25519", signature: input.edSignature },
          { alg: "pq:ml-dsa-87", signature: input.mlDsaSignature },
        ].sort((a, b) => compareIds(a.alg, b.alg)),
        ...(input.allowlistHash
          ? {
              allowlistHash: MajikHash.fromLegacyBase64(
                input.allowlistHash,
                HASH_ALGORITHM_ID.SHA_256,
              ).toJSON(),
            }
          : {}),
        ...(input.validUntil !== undefined
          ? { validUntil: input.validUntil }
          : {}),
        ...(input.versionChainHash
          ? {
              versionChainHash: MajikHash.fromLegacyBase64(
                input.versionChainHash,
                HASH_ALGORITHM_ID.SHA_256,
              ).toJSON(),
            }
          : {}),
        ...(input.sessionContextHash
          ? {
              sessionContextHash: MajikHash.fromLegacyBase64(
                input.sessionContextHash,
                HASH_ALGORITHM_ID.SHA_256,
              ).toJSON(),
            }
          : {}),
        ...(input.tsa ? { tsa: legacyTimestampToV2(input.tsa, depth) } : {}),
      },
      depth,
    );
  }

  /** Encode this record as CBOR using native byte strings for digest and signature fields. */
  toCBOR(): Uint8Array {
    return encodeCBOR(signatureToCborModel(this.toJSON()));
  }

  /** Decode and structurally validate a V2 record from CBOR; cryptographic verification is separate. */
  static fromCBOR(input: Uint8Array | ArrayBuffer): MajikSignatureRecordV2 {
    const decoded = decodeCBOR(input);
    return MajikSignatureRecordV2.fromJSON(signatureFromCborModel(decoded));
  }

  /**
   * Issue a v2 TSA token for a previously prepared digest request.
   * Intended for TSA services using their own unlocked MajikKey.
   */
  static async signTSA(
    request: MajikTSARequestV2,
    key: MajikKey,
    tsa: { id: string; signerFingerprint: string },
    options: SignTSAOptionsV2 = {},
  ): Promise<MajikTimestampV2> {
    if (!key || typeof key.getKeypair !== "function") {
      throw new TypeError("A MajikKey instance is required for TSA signing");
    }
    if (key.isLocked) {
      throw new Error("MajikKey is locked. Unlock it before TSA signing.");
    }
    if (
      !tsa ||
      typeof tsa.id !== "string" ||
      tsa.id.trim().length === 0 ||
      tsa.signerFingerprint !== key.fingerprint
    ) {
      throw new TypeError(
        "TSA identity must match the TSA signing key fingerprint",
      );
    }

    const digest = MajikHash.fromJSON(request?.digest);
    const scope = request.digest.scope;
    if (scope !== undefined && scope !== "content" && scope !== "signature") {
      throw new TypeError("TSA digest scope must be content or signature");
    }
    const nonce =
      options.nonce ??
      bytesToBase64(crypto.getRandomValues(new Uint8Array(32)));
    if (decodeBase64(nonce, "tsa.nonce").byteLength !== 32) {
      throw new TypeError("TSA nonce must encode exactly 32 bytes");
    }
    const timestamp = options.timestamp ?? new Date().toISOString();
    validIsoTimestamp(timestamp, "tsa.timestamp");
    const id = options.id ?? crypto.randomUUID();
    if (typeof id !== "string" || id.trim().length === 0) {
      throw new TypeError("TSA token id must be a non-empty string");
    }

    const payload: MajikTSAPayloadV2 = {
      digest: {
        ...digest.toJSON(),
        ...(scope !== undefined ? { scope } : {}),
      },
      nonce,
      timestamp,
      tsa: {
        id: tsa.id,
        signerFingerprint: tsa.signerFingerprint,
      },
    };
    const canonicalBytes = buildTSACanonicalBytesV2(payload);
    const signature = await MajikSignatureRecordV2.sign(canonicalBytes, key, {
      ...(options.algorithms ? { algorithms: options.algorithms } : {}),
      ...(options.hashAlgorithm
        ? { hashAlgorithm: options.hashAlgorithm }
        : {}),
      timestamp,
    });

    return {
      version: 2,
      payloadVersion: 2,
      id,
      payload,
      signature: signature.toJSON(),
    };
  }

  /** Verify content bytes, signer identity, and every declared algorithm. */
  static async verify(
    content: Uint8Array | string,
    signature: MajikSignatureRecordV2 | MajikSignatureV2JSON,
    expectedSigner: ExpectedSignerV2,
    options: VerifyOptionsV2 = {},
  ): Promise<VerificationResultV2> {
    const bytes =
      typeof content === "string" ? new TextEncoder().encode(content) : content;
    if (!(bytes instanceof Uint8Array)) {
      throw new TypeError("Content must be a string or Uint8Array");
    }

    const record =
      signature instanceof MajikSignatureRecordV2
        ? signature
        : MajikSignatureRecordV2.fromJSON(signature);
    if (!HashValidator.verify(bytes, record.#contentHash.toJSON())) {
      return record.#invalid("Content hash does not match");
    }
    return MajikSignatureRecordV2.verifyRecord(record, expectedSigner, options);
  }

  /** Streamed verification using the record's explicit content-hash algorithm. */
  static async verifyStream(
    source: StreamingByteSource,
    signature: MajikSignatureRecordV2 | MajikSignatureV2JSON,
    expectedSigner: ExpectedSignerV2,
    options: VerifyOptionsV2 & { streaming?: StreamingHashOptions } = {},
  ): Promise<VerificationResultV2> {
    const record =
      signature instanceof MajikSignatureRecordV2
        ? signature
        : MajikSignatureRecordV2.fromJSON(signature);
    const streamed = await hashSource(source, {
      ...options.streaming,
      algorithm: record.#contentHash.alg,
    });
    if (!streamed.hash ||
        !HashValidator.matchesBytes(streamed.hash.toBytes(), record.#contentHash.toJSON())) {
      return record.#invalid("Streamed content hash does not match");
    }
    return MajikSignatureRecordV2.verifyRecord(record, expectedSigner, options);
  }

  /** Verify a signature record without possessing the original content bytes. */
  static async verifyCommitment(
    signature: MajikSignatureRecordV2 | MajikSignatureV2JSON,
    expectedSigner: ExpectedSignerV2,
    options: VerifyOptionsV2 = {},
  ): Promise<VerificationResultV2> {
    const record =
      signature instanceof MajikSignatureRecordV2
        ? signature
        : MajikSignatureRecordV2.fromJSON(signature);
    return MajikSignatureRecordV2.verifyRecord(record, expectedSigner, options);
  }

  /**
   * Verify a signature commitment against an independently supplied, algorithm-tagged digest.
   * This validates the signature payload without claiming to possess the original content bytes.
   */
  static async verifyDigest(
    expectedContentHash: MajikHash | MajikHashJSON,
    signature: MajikSignatureRecordV2 | MajikSignatureV2JSON,
    expectedSigner: ExpectedSignerV2,
    options: VerifyOptionsV2 = {},
  ): Promise<VerificationResultV2 & { commitmentOnly: true }> {
    const record = signature instanceof MajikSignatureRecordV2
      ? signature
      : MajikSignatureRecordV2.fromJSON(signature);
    const expectedHash = expectedContentHash instanceof MajikHash
      ? expectedContentHash
      : MajikHash.fromJSON(expectedContentHash);
    if (!expectedHash.equals(record.#contentHash)) {
      return {
        ...record.#invalid("Signature contentHash does not match the expected digest"),
        commitmentOnly: true,
      };
    }
    const verification = await MajikSignatureRecordV2.verifyCommitment(
      record,
      expectedSigner,
      options,
    );
    return { ...verification, commitmentOnly: true };
  }

  /** Verify a V2 record's canonical payload and algorithm-tagged signatures against trusted keys. */
  private static async verifyRecord(
    record: MajikSignatureRecordV2,
    expectedSigner: ExpectedSignerV2,
    options: VerifyOptionsV2,
  ): Promise<VerificationResultV2> {
    const now = options.now ?? new Date();
    if (!Number.isFinite(now.getTime())) {
      throw new TypeError("Verification time must be a valid Date");
    }
    if (expectedSigner.signerId !== record.#signerId) {
      return record.#invalid("Expected signer fingerprint does not match");
    }

    const expectedKeys = new Map(
      expectedSigner.keys.map((entry) => [entry.id, entry.publicKey]),
    );
    if (
      expectedKeys.size !== record.#keys.length ||
      record.#keys.some(
        (entry) => expectedKeys.get(entry.id) !== entry.publicKey,
      )
    ) {
      return record.#invalid(
        "Trusted public keys do not match the signature record",
      );
    }

    const actualIds = record.#signatures.map((entry) => entry.alg);
    if (options.requiredAlgorithms) {
      const required = [...options.requiredAlgorithms].sort(compareIds);
      if (
        required.length !== actualIds.length ||
        required.some((id, index) => id !== actualIds[index])
      ) {
        return record.#invalid(
          "Signature algorithm set does not satisfy the required policy",
        );
      }
    }

    let payload: Uint8Array;
    if (record.#payloadVersion === 1) {
      const keyMap = new Map(
        record.#keys.map((entry) => [entry.id, entry.publicKey]),
      );
      const signatureMap = new Map(
        record.#signatures.map((entry) => [entry.alg, entry.signature]),
      );
      payload = buildSigningPayload({
        signerId: record.#signerId,
        timestamp: record.#timestamp as never,
        contentHash: record.#contentHash.toBase64(),
        contentType: record.#contentType,
        allowlistHash: record.#allowlistHash?.toBase64(),
        validUntil: record.#validUntil as never,
        versionChainHash: record.#versionChainHash?.toBase64(),
        sessionContextHash: record.#sessionContextHash?.toBase64(),
      });
      // Preserve exact legacy public-key/signature mapping and require both halves.
      if (
        !keyMap.has("classic:ed25519") ||
        !keyMap.has("pq:ml-dsa-87") ||
        !signatureMap.has("classic:ed25519") ||
        !signatureMap.has("pq:ml-dsa-87")
      ) {
        return record.#invalid(
          "Migrated v1 signature is missing a legacy algorithm entry",
        );
      }
    } else {
      payload = buildSigningPayloadV2({
        signerId: record.#signerId,
        algorithms: actualIds,
        keys: record.#keys,
        timestamp: record.#timestamp as never,
        contentHash: record.#contentHash.toJSON(),
        contentType: record.#contentType,
        allowlistHash: record.#allowlistHash?.toJSON(),
        validUntil: record.#validUntil as never,
        versionChainHash: record.#versionChainHash?.toJSON(),
        sessionContextHash: record.#sessionContextHash?.toJSON(),
        policyHash: record.#policyHash?.toJSON(),
      });
    }

    for (const signatureEntry of record.#signatures) {
      const keyEntry = record.#keys.find(
        (entry) => entry.id === signatureEntry.alg,
      )!;
      const valid = await SignatureValidator.verify({
        keyId: signatureEntry.alg,
        message: payload,
        signature: signatureEntry.signature,
        publicKey: keyEntry.publicKey,
      });
      if (!valid) {
        const handler = resolveSignatureAlgorithms([signatureEntry.alg])[0];
        return record.#invalid(`Invalid ${handler.name} signature`);
      }
    }

    if (
      record.#validUntil !== undefined &&
      now.getTime() > Date.parse(record.#validUntil)
    ) {
      return record.#invalid(
        `Signature expired at ${record.#validUntil}`,
        true,
      );
    }

    return {
      valid: true,
      signerId: record.#signerId,
      contentHash: record.#contentHash.toJSON(),
      algorithms: Object.freeze([...actualIds]),
      timestamp: record.#timestamp,
      ...(record.#contentType !== undefined
        ? { contentType: record.#contentType }
        : {}),
    };
  }

  #invalid(reason: string, expired = false): VerificationResultV2 {
    return {
      valid: false,
      signerId: this.#signerId,
      contentHash: this.#contentHash.toJSON(),
      algorithms: Object.freeze(this.#signatures.map((entry) => entry.alg)),
      timestamp: this.#timestamp,
      ...(this.#contentType !== undefined
        ? { contentType: this.#contentType }
        : {}),
      reason,
      ...(expired ? { expired: true } : {}),
    };
  }
}


/** Internal adapter for an already decoded CBOR record. */
export function parseV2SignatureFromCBORValue(value: unknown): MajikSignatureRecordV2 {
  return MajikSignatureRecordV2.fromJSON(signatureFromCborModel(value));
}

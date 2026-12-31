/**
 * Stable Majik Signature facade.
 *
 * The latest protocol (v2) is used for new operations. Use
 * `MajikSignature.v1` when a workflow explicitly requires legacy v1.
 * Verification dispatches only from the declared signature version and never
 * retries a failed v2 verification as v1.
 */
import type { MajikKey, KeyId as MajikKeyId } from "@majikah/majik-key";
import {
  signBytes as signPrimitiveBytes,
  verifyBytes as verifyPrimitiveBytes,
  publicKeyFromMajikKey as getPrimitivePublicKey,
} from "./core/signature/primitive.js";
import {
  encodeEcdsaDerSignature as encodeEcdsaDer,
  decodeEcdsaDerSignature as decodeEcdsaDer,
} from "./core/signature/encoding.js";
import type {
  SignBytesOptions,
  VerifyBytesOptions,
} from "./core/signature/primitive.js";
import { MAX_SIGNATURE_RECORD_JSON_BYTES } from "./core/constants.js";
import { decodeCBOR } from "./core/cbor/index.js";
import { parseV1SignatureFromCBORValue } from "./protocol/v1/signature.js";
import { parseV2SignatureFromCBORValue } from "./protocol/v2/signature.js";
import { base64ToBytes, bytesToBase64 } from "./core/hash/index.js";
import {
  exceedsUtf8ByteLimit,
  getOwnDataProperty,
  isDenseDataArray,
  isPlainDataRecord,
} from "./core/security/untrusted-input.js";
import { MajikSignatureV1 } from "./protocol/v1/handler.js";
import { MajikSignatureRecordV1 } from "./protocol/v1/signature.js";
import { MajikSignatureV2 } from "./protocol/v2/handler.js";
import { MajikSignatureRecordV2 } from "./protocol/v2/signature.js";
import { MajikSignatureRecordV3 } from "./protocol/v3/signature.js";
import { MajikSignatureV3 as MajikSignatureV3Handler } from "./protocol/v3/handler.js";
import { MajikSignatureEnvelopeV2 } from "./protocol/v2/envelope.js";
import { MajikSignatureMapV2 } from "./protocol/v2/mjksmap.js";
import { MajikSignatureSessionV2 } from "./protocol/v2/session.js";
import type {
  MajikSignatureJSON,
  MajikSignerPublicKeys,
  VerificationResult,
  RevisionCommitmentResult,
  FileLike,
  MajikSignatureCompactJSON,
} from "./protocol/v1/types.js";
import type {
  ExpectedSignerV2,
  ChainAnchorV2,
  FileChainVerificationV2,
  SignatoryInfoV2,
  SignatoriesResultV2,
  SignatoriesFilterV2,
  EnvelopeInfoV2,
  SealInfoV2,
  MajikSignatureCompactV2JSON,
  MajikSignatureV2JSON,
  MajikTimestampV2,
  MajikTSARequestV2,
  SignTSAOptionsV2,
  SessionFileSignOptionsV2,
  SessionFileVerifyOptionsV2,
  SessionFileVerificationResultV2,
} from "./protocol/v2/types.js";
import type {
  SignOptionsV2,
  VerifyOptionsV2,
  VerificationResultV2,
} from "./protocol/v2/signature.js";
import type {
  BatchFileInputV2,
  BatchSignOptionsV2,
  BatchStreamingOptionsV2,
  BatchSignResultV2,
  StreamingBatchFileInputV2,
  BatchVerifyInputV2,
  BatchVerifyOptionsV2,
  BatchStreamingVerifyOptionsV2,
  StreamingBatchVerifyInputV2,
  FileVerifyResultV2,
  BatchVerifySummaryV2,
} from "./protocol/v2/batch.js";
import type {
  SignFileV2Options,
  SignFileV2Result,
  SignFileDetachedV2Result,
  VerifyFileV2Options,
  FileVerificationV2,
  EnvelopeInputV2,
  VerifyFileOrderV2Options,
  VerifyFileRevisionsV2Options,
  RevisionSetVerificationV2,
} from "./protocol/v2/embed.js";
import type { SignatureOrderResultV2 } from "./protocol/v2/order.js";
import type {
  ExpectedSignerV3,
  MajikSignatureV3JSON,
  VerificationResultV3,
  VerifyOptionsV3,
} from "./protocol/v3/types.js";
import { hashSource } from "./core/streaming/sha256-stream.js";
import type {
  StreamingByteSource,
  StreamingHashOptions,
} from "./core/hash/streaming/types.js";

/** Accepted signature representations for the version-dispatching root facade. */
export type SignatureInput =
  | MajikSignatureRecordV1
  | MajikSignatureJSON
  | MajikSignatureRecordV2
  | MajikSignatureV2JSON
  | MajikSignatureRecordV3
  | MajikSignatureV3JSON;

function declaredWireVersion(value: unknown): number | undefined {
  if (MajikSignatureRecordV1.isRecordInstance(value)) return 1;
  if (MajikSignatureRecordV2.isRecordInstance(value)) return 2;
  if (MajikSignatureRecordV3.isRecordInstance(value)) return 3;
  if (!isPlainDataRecord(value)) return undefined;
  const version = getOwnDataProperty(value, "version");
  return typeof version === "number" ? version : undefined;
}

function assertSupportedWireVersion(value: unknown): 1 | 2 | 3 {
  const version = declaredWireVersion(value);
  if (version !== 1 && version !== 2 && version !== 3) {
    throw new TypeError(
      version === undefined
        ? "Signature schema version is required"
        : `Unsupported signature schema version: ${version}`,
    );
  }
  return version;
}

function isExpectedSignerV2(value: unknown,
): value is ExpectedSignerV2 {
  if (!isPlainDataRecord(value)) return false;
  const signerId = getOwnDataProperty(value, "signerId");
  const keys = getOwnDataProperty(value, "keys");
  return (
    typeof signerId === "string" &&
    isDenseDataArray(keys, 32) &&
    keys.length > 0
  );
}

function isExpectedSignerV3(value: unknown): value is ExpectedSignerV3 {
  if (!isPlainDataRecord(value)) return false;
  const signerId = getOwnDataProperty(value, "signerId");
  const keys = getOwnDataProperty(value, "keys");
  return typeof signerId === "string" && isDenseDataArray(keys, 32) && keys.length > 0;
}

/**
 * Stable, version-neutral API. Unsuffixed signing and file operations use V2;
 * verification dispatches only from an explicitly declared record version.
 * The explicit `v1` and `v2` handlers remain available for version-specific work.
 */
export class MajikSignature {
  /** Current default protocol used by unsuffixed signing operations. */
  static readonly currentProtocolVersion = 2 as const;
  /** Explicit legacy v1 handler; use for compatibility workflows only. */
  static readonly v1 = Object.freeze(new MajikSignatureV1());
  /** Explicit current v2 handler. */
  static readonly v2 = Object.freeze(new MajikSignatureV2());
  /** Explicit V3 handler; V2 remains the default until the 3.0.0 release. */
  static readonly v3 = Object.freeze(new MajikSignatureV3Handler());

  /** Latest V2 signature-record model; use v1.Signature for legacy V1 records. */
  static readonly Signature = MajikSignatureRecordV2;

  /** The latest envelope and map models. */
  static readonly Envelope = MajikSignatureEnvelopeV2;
  static readonly Map = MajikSignatureMapV2;
  static readonly Session = MajikSignatureSessionV2;

  /** Verify chronological signer order in an embedded V2 file. */
  static verifyFileOrder(
    file: FileLike,
    expectedOrder: readonly ExpectedSignerV2[],
    options: VerifyFileOrderV2Options = {},
  ): Promise<SignatureOrderResultV2> {
    return MajikSignature.v2.verifyFileOrder(file, expectedOrder, options);
  }

  /** Verify chronological signer order against clean bytes and a detached V2 envelope. */
  static verifyFileDetachedOrder(
    file: FileLike,
    envelope: EnvelopeInputV2,
    expectedOrder: readonly ExpectedSignerV2[],
    options: VerifyFileOrderV2Options = {},
  ): Promise<SignatureOrderResultV2> {
    return MajikSignature.v2.verifyFileDetachedOrder(
      file,
      envelope,
      expectedOrder,
      options,
    );
  }

  /** V1-named alias for detached V2 signing-order verification. */
  static verifyDetachedOrder(
    file: FileLike,
    envelope: EnvelopeInputV2,
    expectedOrder: readonly ExpectedSignerV2[],
    options: VerifyFileOrderV2Options = {},
  ): Promise<SignatureOrderResultV2> {
    return MajikSignature.v2.verifyDetachedOrder(file, envelope, expectedOrder, options);
  }

  /** V1-named alias for detached V2 archive-assisted revision verification. */
  static verifyDetachedRevisions(
    finalFile: FileLike,
    revisions: readonly FileLike[],
    envelope: EnvelopeInputV2,
    options: VerifyFileRevisionsV2Options = {},
  ): Promise<RevisionSetVerificationV2> {
    return MajikSignature.v2.verifyDetachedRevisions(finalFile, revisions, envelope, options);
  }

  /** Verify an embedded V2 file using one caller-trusted MajikKey. */
  static verifyFileWithKey(
    file: FileLike,
    key: MajikKey,
    options: Omit<VerifyFileV2Options, "expectedSigners" | "allowEmbeddedSigners"> = {},
  ): Promise<FileVerificationV2> {
    return MajikSignature.v2.verifyFileWithKey(file, key, options);
  }

  /** Verify detached V2 file bytes using one caller-trusted MajikKey. */
  static verifyFileDetachedWithKey(
    file: FileLike,
    envelope: EnvelopeInputV2,
    key: MajikKey,
    options: Omit<VerifyFileV2Options, "expectedSigners" | "allowEmbeddedSigners"> = {},
  ): Promise<FileVerificationV2> {
    return MajikSignature.v2.verifyFileDetachedWithKey(file, envelope, key, options);
  }

  /** @deprecated Fixed Ed25519 + ML-DSA-87 projection for V1 compatibility only. */
  static publicKeysFromMajikKey(key: MajikKey): MajikSignerPublicKeys {
    return MajikSignatureRecordV2.publicKeysFromMajikKey(key);
  }

  /** Verify all supplied historical revision bytes against an embedded V2 envelope. */
  static verifyFileRevisions(
    finalFile: FileLike,
    revisions: readonly FileLike[],
    options: VerifyFileRevisionsV2Options = {},
  ): Promise<RevisionSetVerificationV2> {
    return MajikSignature.v2.verifyFileRevisions(finalFile, revisions, options);
  }

  /** Verify all supplied historical revision bytes against a detached V2 envelope. */
  static verifyFileRevisionsDetached(
    finalFile: FileLike,
    revisions: readonly FileLike[],
    envelope: EnvelopeInputV2,
    options: VerifyFileRevisionsV2Options = {},
  ): Promise<RevisionSetVerificationV2> {
    return MajikSignature.v2.verifyFileRevisionsDetached(
      finalFile,
      revisions,
      envelope,
      options,
    );
  }

  /** V2 Tier-1 verification of the embedded file's latest revision and historical commitments. */
  static verifyFileChain(file: FileLike, options: VerifyFileV2Options = {}): Promise<FileChainVerificationV2> {
    return MajikSignature.v2.verifyFileChain(file, options);
  }

  /** V2 Tier-1 verification using a detached envelope and clean file bytes. */
  static verifyDetachedChain(file: FileLike, envelope: EnvelopeInputV2, options: VerifyFileV2Options = {}): Promise<FileChainVerificationV2> {
    return MajikSignature.v2.verifyDetachedChain(file, envelope, options);
  }

  /** V1-named root alias for detached V2 Tier-1 chain verification. */
  static verifyFileDetachedChain(
    file: FileLike,
    envelope: EnvelopeInputV2,
    options: VerifyFileV2Options = {},
  ): Promise<FileChainVerificationV2> {
    return MajikSignature.v2.verifyFileDetachedChain(file, envelope, options);
  }

  static normalizeExpectedOrder(
    expectedOrder: readonly (MajikKey | ExpectedSignerV2)[],
  ): ExpectedSignerV2[] {
    return MajikSignature.v2.normalizeExpectedOrder(expectedOrder);
  }

  /**
   * Verify a V2 signature commitment without the original content bytes.
   * The expected signer must be supplied from an independently trusted source.
   */
  static verifyCommitment(
    signature: MajikSignatureRecordV3 | MajikSignatureV3JSON,
    expectedSigner: ExpectedSignerV3,
    options?: VerifyOptionsV3,
  ): Promise<VerificationResultV3 & { commitmentOnly: true }>;
  static verifyCommitment(
    signature: MajikSignatureRecordV2 | MajikSignatureV2JSON,
    expectedSigner: ExpectedSignerV2,
    options?: VerifyOptionsV2,
  ): Promise<VerificationResultV2>;
  /** Verify a legacy V1 commitment using independently trusted public keys. */
  static verifyCommitment(
    signature: MajikSignatureRecordV1 | MajikSignatureJSON,
    publicKeys: MajikSignerPublicKeys,
    now?: Date,
  ): RevisionCommitmentResult;
  static verifyCommitment(
    signature: SignatureInput,
    signer: ExpectedSignerV2 | ExpectedSignerV3 | MajikSignerPublicKeys,
    optionsOrNow: VerifyOptionsV2 | VerifyOptionsV3 | Date = {},
  ): Promise<VerificationResultV2 | (VerificationResultV3 & { commitmentOnly: true })> | RevisionCommitmentResult {
    const version = assertSupportedWireVersion(signature);
    if (version === 3) {
      if (!isExpectedSignerV3(signer)) {
        throw new TypeError("V3 commitment verification requires an ExpectedSignerV3 key set");
      }
      return MajikSignature.v3.verifyCommitment(
        signature as MajikSignatureRecordV3 | MajikSignatureV3JSON,
        signer,
        optionsOrNow instanceof Date ? { now: optionsOrNow } : optionsOrNow as VerifyOptionsV3,
      );
    }
    if (version === 2) {
      if (!isExpectedSignerV2(signer)) {
        throw new TypeError("V2 commitment verification requires an ExpectedSignerV2 key set");
      }
      return MajikSignature.v2.Signature.verifyCommitment(
        signature as MajikSignatureRecordV2 | MajikSignatureV2JSON,
        signer,
        optionsOrNow instanceof Date ? { now: optionsOrNow } : optionsOrNow as VerifyOptionsV2,
      );
    }
    if (isExpectedSignerV2(signer) || isExpectedSignerV3(signer)) {
      throw new TypeError("V1 commitment verification requires MajikSignerPublicKeys");
    }
    return MajikSignature.v1.Signature.verifyCommitment(
      signature as MajikSignatureRecordV1 | MajikSignatureJSON,
      signer,
      optionsOrNow instanceof Date ? optionsOrNow : new Date(),
    );
  }

  /**
   * Verify a V2 signature against an independently trusted, algorithm-aware
   * digest without possessing the original content bytes.
   */
  static verifyDigest(
    expectedContentHash: import("./core/hash/index.js").MajikHash | import("./core/hash/index.js").MajikHashJSON,
    signature: MajikSignatureRecordV2 | MajikSignatureV2JSON,
    expectedSigner: ExpectedSignerV2,
    options?: VerifyOptionsV2,
  ): Promise<VerificationResultV2 & { commitmentOnly: true }>;
  /** Verify a legacy V1 record against a Base64 SHA-256 digest. */
  static verifyDigest(
    expectedContentHash: string,
    signature: MajikSignatureRecordV1 | MajikSignatureJSON,
    publicKeys: MajikSignerPublicKeys,
    options?: { expectedSessionContextHash?: string; now?: Date },
  ): RevisionCommitmentResult;
  static verifyDigest(
    expectedContentHash: import("./core/hash/index.js").MajikHash | import("./core/hash/index.js").MajikHashJSON,
    signature: MajikSignatureRecordV3 | MajikSignatureV3JSON,
    expectedSigner: ExpectedSignerV3,
    options?: VerifyOptionsV3,
  ): Promise<VerificationResultV3 & { commitmentOnly: true }>;
  static verifyDigest(
    expectedContentHash: import("./core/hash/index.js").MajikHash | import("./core/hash/index.js").MajikHashJSON,
    signature: MajikSignatureRecordV2 | MajikSignatureV2JSON,
    expectedSigner: ExpectedSignerV2,
    options?: VerifyOptionsV2,
  ): Promise<VerificationResultV2 & { commitmentOnly: true }>;
  /** Verify a legacy V1 record against a Base64 SHA-256 digest. */
  static verifyDigest(
    expectedContentHash: string,
    signature: MajikSignatureRecordV1 | MajikSignatureJSON,
    publicKeys: MajikSignerPublicKeys,
    options?: { expectedSessionContextHash?: string; now?: Date },
  ): RevisionCommitmentResult;
  static verifyDigest(
    expectedContentHash:
      | string
      | import("./core/hash/index.js").MajikHash
      | import("./core/hash/index.js").MajikHashJSON,
    signature: SignatureInput,
    signer: ExpectedSignerV2 | ExpectedSignerV3 | MajikSignerPublicKeys,
    options:
      | VerifyOptionsV2
      | VerifyOptionsV3
      | { expectedSessionContextHash?: string; now?: Date } = {},
  ): Promise<(VerificationResultV2 | VerificationResultV3) & { commitmentOnly: true }> | RevisionCommitmentResult {
    const version = assertSupportedWireVersion(signature);
    if (version === 3) {
      if (typeof expectedContentHash === "string") {
        throw new TypeError("V3 digest verification requires a MajikHash value");
      }
      if (!isExpectedSignerV3(signer)) {
        throw new TypeError("V3 digest verification requires an ExpectedSignerV3 key set");
      }
      return MajikSignature.v3.verifyDigest(
        expectedContentHash,
        signature as MajikSignatureRecordV3 | MajikSignatureV3JSON,
        signer,
        options as VerifyOptionsV3,
      );
    }
    if (version === 2) {
      if (typeof expectedContentHash === "string") {
        throw new TypeError("V2 digest verification requires a MajikHash value");
      }
      if (!isExpectedSignerV2(signer)) {
        throw new TypeError("V2 digest verification requires an ExpectedSignerV2 key set");
      }
      return MajikSignature.v2.Signature.verifyDigest(
        expectedContentHash,
        signature as MajikSignatureRecordV2 | MajikSignatureV2JSON,
        signer,
        options as VerifyOptionsV2,
      );
    }
    if (typeof expectedContentHash !== "string") {
      throw new TypeError("V1 digest verification requires a Base64 SHA-256 digest string");
    }
    if (isExpectedSignerV2(signer) || isExpectedSignerV3(signer)) {
      throw new TypeError("V1 digest verification requires MajikSignerPublicKeys");
    }
    return MajikSignature.v1.Signature.verifyDigest(
      expectedContentHash,
      signature as MajikSignatureRecordV1 | MajikSignatureJSON,
      signer,
      options as { expectedSessionContextHash?: string; now?: Date },
    );
  }

  /** Verify content against a V2 record using the public keys carried by a MajikKey. */
  static verifyWithKey(
    content: Uint8Array | string,
    signature: MajikSignatureRecordV3 | MajikSignatureV3JSON,
    key: MajikKey,
    options?: VerifyOptionsV3,
  ): Promise<VerificationResultV3>;
  static verifyWithKey(
    content: Uint8Array | string,
    signature: MajikSignatureRecordV2 | MajikSignatureV2JSON,
    key: MajikKey,
    options?: VerifyOptionsV2,
  ): Promise<VerificationResultV2>;
  /** Verify content against a legacy V1 record using the public keys carried by a MajikKey. */
  static verifyWithKey(
    content: Uint8Array | string,
    signature: MajikSignatureRecordV1 | MajikSignatureJSON,
    key: MajikKey,
  ): VerificationResult;
  static verifyWithKey(
    content: Uint8Array | string,
    signature: SignatureInput,
    key: MajikKey,
    options: VerifyOptionsV2 | VerifyOptionsV3 = {},
  ): Promise<VerificationResultV2 | VerificationResultV3> | VerificationResult {
    const version = assertSupportedWireVersion(signature);
    if (version === 3) {
      return MajikSignature.v3.verifyWithKey(
        content,
        signature as MajikSignatureRecordV3 | MajikSignatureV3JSON,
        key,
        options as VerifyOptionsV3,
      );
    }
    if (version === 2) {
      return MajikSignature.v2.Signature.verifyWithKey(
        content,
        signature as MajikSignatureRecordV2 | MajikSignatureV2JSON,
        key,
        options as VerifyOptionsV2,
      );
    }
    return MajikSignature.v1.Signature.verifyWithKey(
      content,
      signature as MajikSignatureRecordV1 | MajikSignatureJSON,
      key,
    );
  }

  static extractFrom(file: FileLike, options: { mimeType?: string; forceFallback?: boolean } = {}) {
    return MajikSignature.v2.extractFrom(file, options);
  }

  static stripFrom(file: FileLike, options: { mimeType?: string; forceFallback?: boolean } = {}) {
    return MajikSignature.v2.stripFrom(file, options);
  }

  static isSigned(file: FileLike, options: { mimeType?: string; forceFallback?: boolean } = {}) {
    return MajikSignature.v2.isSigned(file, options);
  }

  static hasSignature(file: FileLike, options: { mimeType?: string; forceFallback?: boolean } = {}) {
    return MajikSignature.v2.hasSignature(file, options);
  }

  static getAllowlist(file: FileLike, options: { mimeType?: string; forceFallback?: boolean } = {}) {
    return MajikSignature.v2.getAllowlist(file, options);
  }

  static getSignatories(
    file: FileLike,
    options: { mimeType?: string; forceFallback?: boolean } = {},
    filter?: SignatoriesFilterV2,
  ): Promise<SignatoriesResultV2 | null> {
    return MajikSignature.v2.getSignatories(file, options, filter);
  }

  static getSignedSignatories(file: FileLike, options: { mimeType?: string; forceFallback?: boolean } = {}) {
    return MajikSignature.v2.getSignedSignatories(file, options);
  }

  static getPendingSignatories(file: FileLike, options: { mimeType?: string; forceFallback?: boolean } = {}) {
    return MajikSignature.v2.getPendingSignatories(file, options);
  }

  static getAllSignatories(file: FileLike, options: { mimeType?: string; forceFallback?: boolean } = {}) {
    return MajikSignature.v2.getAllSignatories(file, options);
  }

  static getIssuer(file: FileLike, options: { mimeType?: string; forceFallback?: boolean } = {}): Promise<SignatoryInfoV2 | null> {
    return MajikSignature.v2.getIssuer(file, options);
  }

  static getEnvelopeInfo(file: FileLike, options: { mimeType?: string; forceFallback?: boolean } = {}): Promise<EnvelopeInfoV2 | null> {
    return MajikSignature.v2.getEnvelopeInfo(file, options);
  }

  static isMultiSig(file: FileLike, options: { mimeType?: string; forceFallback?: boolean } = {}) {
    return MajikSignature.v2.isMultiSig(file, options);
  }

  static canSign(
    file: FileLike,
    signer: MajikKey | ExpectedSignerV2,
    options: { mimeType?: string; forceFallback?: boolean } = {},
  ) {
    return MajikSignature.v2.canSign(file, signer, options);
  }

  static seal(file: FileLike, key: MajikKey, options: { timestamp?: string; mimeType?: string; forceFallback?: boolean; hashAlgorithm?: SignOptionsV2["hashAlgorithm"] } = {}) {
    return MajikSignature.v2.seal(file, key, options);
  }

  static verifySeal(file: FileLike, options: { mimeType?: string; forceFallback?: boolean } = {}) {
    return MajikSignature.v2.verifySeal(file, options);
  }

  static getSealInfo(file: FileLike, options: { mimeType?: string; forceFallback?: boolean } = {}): Promise<SealInfoV2 | null> {
    return MajikSignature.v2.getSealInfo(file, options);
  }

  static isSealed(file: FileLike, options: { mimeType?: string; forceFallback?: boolean } = {}) {
    return MajikSignature.v2.isSealed(file, options);
  }

  static buildChainAnchorMemo(
    sealHash: string | import("./core/hash/index.js").MajikHash | import("./core/hash/index.js").MajikHashJSON,
  ): string {
    return MajikSignature.v2.buildChainAnchorMemo(sealHash);
  }

  static canAnchor(file: FileLike, options: { mimeType?: string; forceFallback?: boolean } = {}) {
    return MajikSignature.v2.canAnchor(file, options);
  }

  static registerChainAnchor(file: FileLike, anchor: ChainAnchorV2, options: { mimeType?: string; forceFallback?: boolean } = {}) {
    return MajikSignature.v2.registerChainAnchor(file, anchor, options);
  }

  static getChainAnchors(file: FileLike, options: { mimeType?: string; forceFallback?: boolean } = {}): Promise<ChainAnchorV2[]> {
    return MajikSignature.v2.getChainAnchors(file, options);
  }

  static listHandlers(): string[] {
    return MajikSignature.v2.listHandlers();
  }

  /** The facade is static-only; use its class methods and handler properties. */
  private constructor() {}

  /**
   * Sign raw message bytes with one selected Majik Key algorithm.
   * Unlike sign(), this does not create a Majik Signature record or envelope.
   */
  static signBytes(
    message: Uint8Array | string,
    key: MajikKey,
    options: SignBytesOptions,
  ): Promise<Uint8Array> {
    return signPrimitiveBytes(message, key, options);
  }

  /**
   * Verify raw message bytes with an explicitly supplied public key.
   * Key trust and format-level AlgorithmIdentifier checks remain caller-owned.
   */
  static verifyBytes(
    message: Uint8Array | string,
    signature: Uint8Array | string,
    publicKey: Uint8Array | string,
    options: VerifyBytesOptions,
  ): Promise<boolean> {
    return verifyPrimitiveBytes(message, signature, publicKey, options);
  }

  /** Return a detached public-key copy for a signature-purpose KeyId. */
  static publicKeyFromMajikKey(key: MajikKey, keyId: MajikKeyId): Uint8Array {
    return getPrimitivePublicKey(key, keyId);
  }

  /** Convert compact ECDSA r||s bytes to the DER encoding used by X.509/CMS. */
  static encodeEcdsaDerSignature(keyId: MajikKeyId, signature: Uint8Array): Uint8Array {
    return encodeEcdsaDer(keyId, signature);
  }

  /** Convert an X.509/CMS DER ECDSA signature into compact r||s bytes. */
  static decodeEcdsaDerSignature(keyId: MajikKeyId, signature: Uint8Array): Uint8Array {
    return decodeEcdsaDer(keyId, signature);
  }

  /**
   * Create a v2 signature record for content bytes or UTF-8 encoded text.
   * The supplied MajikKey must be unlocked and contain the selected signing keys.
   */
  static sign(
    content: Uint8Array | string,
    key: MajikKey,
    options: SignOptionsV2 = {},
  ): Promise<MajikSignatureRecordV2> {
    return MajikSignature.v2.sign(content, key, options);
  }

  /**
   * Sign a streaming byte source using bounded-memory hashing.
   * The source must be fully consumed and, when supplied, match totalBytes.
   */
  static signStream(
    source: StreamingByteSource,
    key: MajikKey,
    options: SignOptionsV2 & { streaming?: StreamingHashOptions } = {},
  ): Promise<MajikSignatureRecordV2> {
    return MajikSignature.v2.signStream(source, key, options);
  }

  /**
   * Verify a record using its explicitly declared version.
   * V2 requires an ExpectedSignerV2 key set; V1 requires MajikSignerPublicKeys.
   * The supplied public keys are trust inputs selected by the caller.
   */
  static verify(
    content: Uint8Array | string,
    signature: MajikSignatureRecordV3 | MajikSignatureV3JSON,
    expectedSigner: ExpectedSignerV3,
    options?: VerifyOptionsV3,
  ): Promise<VerificationResultV3>;
  static verify(
    content: Uint8Array | string,
    signature: MajikSignatureRecordV2 | MajikSignatureV2JSON,
    expectedSigner: ExpectedSignerV2,
    options?: VerifyOptionsV2,
  ): Promise<VerificationResultV2>;
  /** Verify a legacy V1 record synchronously using caller-supplied public signer keys. */
  static verify(
    content: Uint8Array | string,
    signature: MajikSignatureRecordV1 | MajikSignatureJSON,
    publicKeys: MajikSignerPublicKeys,
    now?: Date,
  ): VerificationResult;
  static verify(
    content: Uint8Array | string,
    signature: SignatureInput,
    signer: ExpectedSignerV2 | ExpectedSignerV3 | MajikSignerPublicKeys,
    optionsOrNow: VerifyOptionsV2 | VerifyOptionsV3 | Date = {},
  ): Promise<VerificationResultV2 | VerificationResultV3> | VerificationResult {
    const version = assertSupportedWireVersion(signature);
    if (version === 3) {
      if (!isExpectedSignerV3(signer)) {
        throw new TypeError("V3 verification requires an ExpectedSignerV3 key set");
      }
      return MajikSignature.v3.verify(
        content,
        signature as MajikSignatureRecordV3 | MajikSignatureV3JSON,
        signer,
        optionsOrNow instanceof Date ? { now: optionsOrNow } : optionsOrNow as VerifyOptionsV3,
      );
    }
    if (version === 2) {
      if (!isExpectedSignerV2(signer)) {
        throw new TypeError(
          "V2 verification requires an ExpectedSignerV2 key set",
        );
      }
      return MajikSignature.v2.verify(
        content,
        signature as MajikSignatureRecordV2 | MajikSignatureV2JSON,
        signer,
        optionsOrNow instanceof Date ? { now: optionsOrNow } : optionsOrNow as VerifyOptionsV2,
      );
    }
    if (isExpectedSignerV2(signer) || isExpectedSignerV3(signer)) {
      throw new TypeError("V1 verification requires MajikSignerPublicKeys");
    }
    return MajikSignature.v1.verify(
      content,
      signature as MajikSignatureRecordV1 | MajikSignatureJSON,
      signer,
      optionsOrNow instanceof Date ? optionsOrNow : new Date(),
    );
  }

  /**
   * Verify streamed content against a versioned record without buffering the source.
   * The signer argument follows the same version-specific trust contract as verify().
   */
  static verifyStream(
    source: StreamingByteSource,
    signature: MajikSignatureRecordV3 | MajikSignatureV3JSON,
    expectedSigner: ExpectedSignerV3,
    options?: VerifyOptionsV3 & { streaming?: StreamingHashOptions },
  ): Promise<VerificationResultV3>;
  static verifyStream(
    source: StreamingByteSource,
    signature: MajikSignatureRecordV2 | MajikSignatureV2JSON,
    expectedSigner: ExpectedSignerV2,
    options?: VerifyOptionsV2 & { streaming?: StreamingHashOptions },
  ): Promise<VerificationResultV2>;
  /** Verify a legacy V1 record from a streaming content source. */
  static verifyStream(
    source: StreamingByteSource,
    signature: MajikSignatureRecordV1 | MajikSignatureJSON,
    publicKeys: MajikSignerPublicKeys,
    options?: { now?: Date; streaming?: StreamingHashOptions },
  ): Promise<VerificationResult>;
  static verifyStream(
    source: StreamingByteSource,
    signature: SignatureInput,
    signer: ExpectedSignerV2 | ExpectedSignerV3 | MajikSignerPublicKeys,
    options:
      | (VerifyOptionsV2 & { streaming?: StreamingHashOptions })
      | (VerifyOptionsV3 & { streaming?: StreamingHashOptions })
      | { now?: Date; streaming?: StreamingHashOptions } = {},
  ): Promise<VerificationResultV2 | VerificationResultV3> | Promise<VerificationResult> {
    const version = assertSupportedWireVersion(signature);
    if (version === 3) {
      if (!isExpectedSignerV3(signer)) {
        throw new TypeError("V3 stream verification requires an ExpectedSignerV3 key set");
      }
      const record = MajikSignatureRecordV3.fromJSON(signature);
      return (async (): Promise<VerificationResultV3> => {
        const result = await hashSource(source, {
          ...(options.streaming ? options.streaming : {}),
          algorithm: record.contentHash.alg,
        });
        if (!result.hash) throw new Error("V3 streaming hash pipeline did not return a digest");
        return MajikSignatureRecordV3.verifyHash(
          result.hash,
          record,
          signer,
          { ...(options.now ? { now: options.now } : {}) },
        );
      })();
    }
    if (version === 2) {
      if (!isExpectedSignerV2(signer)) {
        throw new TypeError(
          "V2 stream verification requires an ExpectedSignerV2 key set",
        );
      }
      return MajikSignature.v2.verifyStream(
        source,
        signature as MajikSignatureRecordV2 | MajikSignatureV2JSON,
        signer,
        options as VerifyOptionsV2 & { streaming?: StreamingHashOptions },
      );
    }
    if (isExpectedSignerV2(signer) || isExpectedSignerV3(signer)) {
      throw new TypeError(
        "V1 stream verification requires MajikSignerPublicKeys",
      );
    }
    return MajikSignature.v1.verifyStream(
      source,
      signature as MajikSignatureRecordV1 | MajikSignatureJSON,
      signer,
      options as { now?: Date; streaming?: StreamingHashOptions },
    );
  }

  /**
   * Return the declared protocol version for a parsed record or JSON record.
   * This does not parse Base64 or CBOR inputs; use deserialize() or fromCBOR().
   */
  static getProtocolVersion(input: unknown): 1 | 2 | 3 {
    return assertSupportedWireVersion(input);
  }

  /**
   * Decode a canonical Base64-encoded JSON signature record and dispatch by
   * its declared wire version. Structural validation is performed by the
   * selected protocol parser; this does not verify the cryptographic signature.
   */
  static deserialize(
    serialized: string,
  ): MajikSignatureRecordV1 | MajikSignatureRecordV2 | MajikSignatureRecordV3 {
    if (typeof serialized !== "string" || serialized.length === 0) {
      throw new TypeError("Serialized signature must be a non-empty Base64 string");
    }
    const maximumEncodedLength = Math.ceil(
      MAX_SIGNATURE_RECORD_JSON_BYTES / 3,
    ) * 4;
    if (serialized.length > maximumEncodedLength) {
      throw new RangeError(
        `Serialized signature exceeds the maximum supported size of ${MAX_SIGNATURE_RECORD_JSON_BYTES} bytes`,
      );
    }

    const bytes = base64ToBytes(serialized);
    if (bytesToBase64(bytes) !== serialized) {
      throw new TypeError("Serialized signature must use canonical Base64 encoding");
    }
    if (bytes.byteLength > MAX_SIGNATURE_RECORD_JSON_BYTES) {
      throw new RangeError(
        `Serialized signature exceeds the maximum supported size of ${MAX_SIGNATURE_RECORD_JSON_BYTES} bytes`,
      );
    }

    const json = new TextDecoder("utf-8", { fatal: true }).decode(bytes);
    return MajikSignature.fromJSON(json);
  }

  /**
   * Decode one CBOR signature record and dispatch by its declared wire version.
   * The selected record parser performs the full V1 or V2 CBOR validation.
   */
  static fromCBOR(
    input: Uint8Array | ArrayBuffer,
  ): MajikSignatureRecordV1 | MajikSignatureRecordV2 | MajikSignatureRecordV3 {
    const decoded = decodeCBOR(input);
    const version = assertSupportedWireVersion(decoded);
    if (version === 3) return MajikSignatureRecordV3.fromCBOR(input);
    return version === 2
      ? parseV2SignatureFromCBORValue(decoded)
      : parseV1SignatureFromCBORValue(decoded);
  }

  /** Parse a record only when it explicitly declares a supported schema version. */
  static fromJSON(
    input: unknown,
  ): MajikSignatureRecordV1 | MajikSignatureRecordV2 | MajikSignatureRecordV3 {
    if (
      MajikSignatureRecordV1.isRecordInstance(input) ||
      MajikSignatureRecordV2.isRecordInstance(input) ||
      MajikSignatureRecordV3.isRecordInstance(input)
    ) {
      return input;
    }
    if (
      typeof input === "string" &&
      exceedsUtf8ByteLimit(input, MAX_SIGNATURE_RECORD_JSON_BYTES)
    ) {
      throw new RangeError(
        `Signature JSON exceeds the maximum supported size of ${MAX_SIGNATURE_RECORD_JSON_BYTES} bytes`,
      );
    }
    const value =
      typeof input === "string" ? (JSON.parse(input) as unknown) : input;
    const version = assertSupportedWireVersion(value);
    if (version === 3) return MajikSignature.v3.fromJSON(value);
    return version === 2
      ? MajikSignature.v2.fromJSON(value)
      : MajikSignature.v1.fromJSON(value);
  }

  /** Normalize a validated v1 record without re-signing its historical payload. */
  static migrateV1ToV2(
    signature: MajikSignatureRecordV1 | MajikSignatureJSON,
  ): MajikSignatureRecordV2 {
    return MajikSignatureRecordV2.fromLegacyJSON(
      signature instanceof MajikSignatureRecordV1
        ? signature.toJSON()
        : signature,
    );
  }

  /**
   * Rehydrate a compact signature after resolving the signer's public keys
   * from a trusted source. Compact version selects the protocol explicitly.
   */
  static fromCompact(
    compact: MajikSignatureCompactV2JSON,
    expectedSigner: ExpectedSignerV2,
  ): MajikSignatureRecordV2;
  /** Rehydrate a legacy V1 compact signature using the public keys resolved by the caller. */
  static fromCompact(
    compact: MajikSignatureCompactJSON,
    publicKeys: Pick<MajikSignerPublicKeys, "edPublicKey" | "mlDsaPublicKey">,
  ): MajikSignatureRecordV1;
  static fromCompact(
    compact: MajikSignatureCompactV2JSON | MajikSignatureCompactJSON,
    trustedKeys:
      | ExpectedSignerV2
      | Pick<MajikSignerPublicKeys, "edPublicKey" | "mlDsaPublicKey">,
  ): MajikSignatureRecordV1 | MajikSignatureRecordV2 {
    if (compact.v === 2) {
      if (!isExpectedSignerV2(trustedKeys as ExpectedSignerV2)) {
        throw new TypeError(
          "V2 compact signatures require an ExpectedSignerV2 key set",
        );
      }
      return MajikSignatureRecordV2.fromCompact(
        compact,
        trustedKeys as ExpectedSignerV2,
      );
    }
    return MajikSignatureRecordV1.fromCompact(
      compact,
      trustedKeys as Pick<
        MajikSignerPublicKeys,
        "edPublicKey" | "mlDsaPublicKey"
      >,
    );
  }

  /** Verify a compact v1 or v2 record using externally resolved trusted keys. */
  static verifyCompact(
    content: Uint8Array | string,
    compact: MajikSignatureCompactV2JSON,
    expectedSigner: ExpectedSignerV2,
    options?: VerifyOptionsV2,
  ): Promise<VerificationResultV2>;
  /** Verify a legacy V1 compact signature using caller-supplied public signer keys. */
  static verifyCompact(
    content: Uint8Array | string,
    compact: MajikSignatureCompactJSON,
    publicKeys: MajikSignerPublicKeys,
  ): VerificationResult;
  static verifyCompact(
    content: Uint8Array | string,
    compact: MajikSignatureCompactV2JSON | MajikSignatureCompactJSON,
    trustedKeys: ExpectedSignerV2 | MajikSignerPublicKeys,
    options: VerifyOptionsV2 = {},
  ): Promise<VerificationResultV2> | VerificationResult {
    if (compact.v === 2) {
      if (!isExpectedSignerV2(trustedKeys)) {
        throw new TypeError(
          "V2 compact verification requires an ExpectedSignerV2 key set",
        );
      }
      return MajikSignatureRecordV2.verifyCompact(
        content,
        compact,
        trustedKeys,
        options,
      );
    }
    if (isExpectedSignerV2(trustedKeys)) {
      throw new TypeError(
        "V1 compact verification requires MajikSignerPublicKeys",
      );
    }
    return MajikSignatureRecordV1.verifyCompact(content, compact, trustedKeys);
  }

  /** Build a v2 expected-signer descriptor from a MajikKey's public keys. */
  static expectedSignerFromKey(
    key: MajikKey,
    algorithms?: readonly string[],
  ): ExpectedSignerV2 {
    return MajikSignature.v2.expectedSignerFromKey(key, algorithms);
  }

  /** Sign a file and embed the resulting v2 envelope in its supported format. */
  static signFile(
    file: FileLike,
    key: MajikKey,
    options: SignFileV2Options = {},
  ): Promise<SignFileV2Result> {
    return MajikSignature.v2.signFile(file, key, options);
  }

  /** Sign a file without embedding; return the clean file and detached v2 evidence. */
  static signFileDetached(
    file: FileLike,
    key: MajikKey,
    options: SignFileV2Options = {},
  ): Promise<SignFileDetachedV2Result> {
    return MajikSignature.v2.signFileDetached(file, key, options);
  }

  /** Extract and verify an embedded v2 envelope using the configured expected signers. */
  static verifyFile(
    file: FileLike,
    options: VerifyFileV2Options = {},
  ): Promise<FileVerificationV2> {
    return MajikSignature.v2.verifyFile(file, options);
  }

  /** Verify file content against a supplied detached v2 envelope. */
  static verifyFileDetached(
    file: FileLike,
    envelope: EnvelopeInputV2,
    options: VerifyFileV2Options = {},
  ): Promise<FileVerificationV2> {
    return MajikSignature.v2.verifyFileDetached(file, envelope, options);
  }

  /**
   * Sign a batch into one schema-v2 MJKSMAP manifest or separate MJKSIG sidecars.
   */
  static signBatchDetached(
    files: BatchFileInputV2[],
    key: MajikKey,
    options: BatchSignOptionsV2 = {},
  ): Promise<BatchSignResultV2> {
    return MajikSignature.v2.signBatchDetached(files, key, options);
  }

  /** Sign exact one-shot byte sources as a detached V2 batch. */
  static signBatchDetachedStream(
    files: StreamingBatchFileInputV2[],
    key: MajikKey,
    options: BatchStreamingOptionsV2 = {},
  ): Promise<BatchSignResultV2> {
    return MajikSignature.v2.signBatchDetachedStream(files, key, options);
  }

  /** Verify buffered files against a V2 MJKSMAP with path-first relocation fallback. */
  static verifyFilesFromMjksMap(
    map: MajikSignatureMapV2,
    files: BatchVerifyInputV2[],
    options: BatchVerifyOptionsV2 = {},
  ): Promise<FileVerifyResultV2[]> {
    return MajikSignature.v2.verifyFilesFromMjksMap(map, files, options);
  }

  /** Verify one-shot byte streams against a V2 MJKSMAP without materializing files. */
  static verifyFilesFromMjksMapStream(
    map: MajikSignatureMapV2,
    files: StreamingBatchVerifyInputV2[],
    options: BatchStreamingVerifyOptionsV2 = {},
  ): Promise<FileVerifyResultV2[]> {
    return MajikSignature.v2.verifyFilesFromMjksMapStream(map, files, options);
  }

  /** Verify a V2 batch using one MajikKey as the target signer trust source. */
  static verifyFilesFromMjksMapWithKey(
    map: MajikSignatureMapV2,
    files: BatchVerifyInputV2[],
    key: MajikKey,
    options: Omit<BatchVerifyOptionsV2, "expectedSigners" | "expectedSignerId"> & {
      algorithms?: readonly string[];
    } = {},
  ): Promise<FileVerifyResultV2[]> {
    return MajikSignature.v2.verifyFilesFromMjksMapWithKey(map, files, key, options);
  }

  /** Aggregate V2 batch results into status counts and an overall pass/fail value. */
  static summarizeBatchVerification(
    results: readonly FileVerifyResultV2[],
  ): BatchVerifySummaryV2 {
    return MajikSignature.v2.summarizeBatchVerification(results);
  }

  /** Extract and parse the v2 envelope from a supported file without verifying signer trust. */
  static extractEnvelope(
    file: FileLike,
    options: { mimeType?: string; forceFallback?: boolean } = {},
  ) {
    return MajikSignature.v2.extractEnvelope(file, options);
  }

  /** Add an integrity seal to the file's v2 envelope; signer verification remains separate. */
  static sealFile(
    file: FileLike,
    sealedBy: string,
    options: {
      timestamp?: string;
      mimeType?: string;
      forceFallback?: boolean;
      hashAlgorithm?: SignOptionsV2["hashAlgorithm"];
    } = {},
  ) {
    return MajikSignature.v2.sealFile(file, sealedBy, options);
  }

  /** Create a detached file signature bound to the supplied SignRoom session context. */
  static signSessionFile(
    file: FileLike,
    key: MajikKey,
    options: SessionFileSignOptionsV2,
  ) {
    return MajikSignature.v2.signSessionFile(file, key, options);
  }

  /** Verify detached session-bound signatures against caller-supplied contexts and trusted keys. */
  static verifySessionFile(
    file: FileLike,
    envelope: EnvelopeInputV2,
    options: SessionFileVerifyOptionsV2,
  ): Promise<SessionFileVerificationResultV2> {
    return MajikSignature.v2.verifySessionFile(file, envelope, options);
  }

  /** Issue a v2 timestamp token for a prepared digest request using the TSA signing key. */
  static signTSA(
    request: MajikTSARequestV2,
    key: MajikKey,
    tsa: { id: string; signerFingerprint: string },
    options: SignTSAOptionsV2 = {},
  ): Promise<MajikTimestampV2> {
    return MajikSignature.v2.signTSA(request, key, tsa, options);
  }
}

Object.freeze(MajikSignature);

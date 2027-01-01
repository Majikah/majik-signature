import { MajikSignatureProtocolImplementations } from "./core/implementations/index.js";
/**
 * Stable Majik Signature facade.
 *
 * The latest protocol (v3) is used for new records, file workflows, TSA,
 * SignRoom and MJKSMAP/batch operations. Use `MajikSignature.v2` or explicit
 * `...V2` methods for historical V2 formats and legacy workflows.
 * Use `MajikSignature.v1` only for V1 compatibility.
 * Verification dispatches from the declared record version and never retries
 * a failed verification under another protocol.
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
import { base64ToBytes, bytesToBase64, HASH_ALGORITHM_ID } from "./core/hash/index.js";
import { DEFAULT_SIGNATURE_ALGORITHMS } from "./core/signature/index.js";
import {
  exceedsUtf8ByteLimit,
  getOwnDataProperty,
  isDenseDataArray,
  isPlainDataRecord,
} from "./core/security/untrusted-input.js";
import type { MajikSignatureRecordV1 } from "./protocol/v1/signature.js";
import type { MajikSignatureRecordV2 } from "./protocol/v2/signature.js";
import type { MajikSignatureRecordV3 } from "./protocol/v3/signature.js";
import type { MajikSignatureMapV2 } from "./protocol/v2/mjksmap.js";
import type { MajikSignatureMapV3 } from "./protocol/v3/mjksmap.js";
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
  BatchFileInputV3,
  SignBatchMapV3Options,
  SignBatchMapV3Result,
  StreamingBatchFileInputV3,
  BatchStreamingOptionsV3,
  SignBatchMapStreamV3Result,
  BatchVerifyFileInputV3,
  BatchVerifyOptionsV3,
  BatchFileVerificationV3,
  BatchMapVerificationV3,
  StreamingBatchVerifyInputV3,
  BatchStreamingVerifyOptionsV3,
  BatchVerifySummaryV3,
} from "./protocol/v3/batch.js";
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
  SignOptionsV3,
} from "./protocol/v3/types.js";
import type {
  MajikTSARequestV3,
  MajikTimestampV3,
  SignTSAOptionsV3,
  SessionFileVerificationResultV3,
} from "./protocol/v3/types.js";
import type {
  SignRoomSignFileV3Options,
  SignRoomSignFileV3Result,
  SignRoomSignFileDetachedV3Result,
  SignRoomVerifyFileV3Options,
} from "./protocol/v3/session.js";
import type {
  SignFileV3Options,
  SignFileV3Result,
  SignFileDetachedV3Result,
  VerifyFileV3Options,
  FileVerificationV3,
  EnvelopeInputV3,
} from "./protocol/v3/embed.js";
import { hashSource } from "./core/streaming/sha256-stream.js";
import type {
  StreamingByteSource,
  StreamingHashOptions,
} from "./core/hash/streaming/types.js";

/** Options for default V3 raw-record signing; the facade constructs an open issuer policy. */
export type MajikSignatureSignOptionsV3 = Omit<SignOptionsV3, "policyHash">;

/** Accepted signature representations for the version-dispatching root facade. */
export type SignatureInput =
  | MajikSignatureRecordV1
  | MajikSignatureJSON
  | MajikSignatureRecordV2
  | MajikSignatureV2JSON
  | MajikSignatureRecordV3
  | MajikSignatureV3JSON;

function declaredWireVersion(value: unknown): number | undefined {
  if (MajikSignatureProtocolImplementations.v1.Signature.isRecordInstance(value)) return 1;
  if (MajikSignatureProtocolImplementations.v2.Signature.isRecordInstance(value)) return 2;
  if (MajikSignatureProtocolImplementations.v3.Signature.isRecordInstance(value)) return 3;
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
  /** Performs the return operation for this V3 implementation. */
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
 * Stable facade for Majik Signature's current protocol and explicit legacy APIs.
 * Unsuffixed record and single-file signing operations use V3. Operations
 * without a V3 schema (MJKSMAP, SignRoom sessions, TSA, and archive revisions)
 * remain available through the explicit V2 handler.
 */
export class MajikSignature {
  /** Current default protocol, resolved from the typed implementation registry. */
  static readonly currentProtocolVersion = MajikSignatureProtocolImplementations.v3.version;

  /** Explicit legacy V1 handler; use for compatibility workflows only. */
  static readonly v1 = Object.freeze(new MajikSignatureProtocolImplementations.v1.Handler());
  /** Explicit V2 handler for existing artifacts and V2-only capabilities. */
  static readonly v2 = Object.freeze(new MajikSignatureProtocolImplementations.v2.Handler());
  /** Current V3 handler for policy-bound signatures, authenticated seals and native timestamp tokens. */
  static readonly v3 = Object.freeze(new MajikSignatureProtocolImplementations.v3.Handler());

  /** Current V3 signature-record model. */
  static readonly Signature = MajikSignatureProtocolImplementations.v3.Signature;
  static readonly SignatureV1 = MajikSignatureProtocolImplementations.v1.Signature;
  static readonly SignatureV2 = MajikSignatureProtocolImplementations.v2.Signature;
  static readonly SignatureV3 = MajikSignatureProtocolImplementations.v3.Signature;

  /** Current V3 envelope model. */
  static readonly Envelope = MajikSignatureProtocolImplementations.v3.Envelope;
  static readonly EnvelopeV1 = MajikSignatureProtocolImplementations.v1.Envelope;
  static readonly EnvelopeV2 = MajikSignatureProtocolImplementations.v2.Envelope;
  static readonly EnvelopeV3 = MajikSignatureProtocolImplementations.v3.Envelope;

  /** Current V3 authenticated MJKSMAP model. */
  static readonly Map = MajikSignatureProtocolImplementations.v3.Map;
  static readonly MapV3 = MajikSignatureProtocolImplementations.v3.Map;
  static readonly MapV2 = MajikSignatureProtocolImplementations.v2.Map;
  static readonly MapV1 = MajikSignatureProtocolImplementations.v1.Map;

  /** Current V3 file-embedding implementation. */
  static readonly Embed = MajikSignatureProtocolImplementations.v3.Embed;
  static readonly EmbedV1 = MajikSignatureProtocolImplementations.v1.Embed;
  static readonly EmbedV2 = MajikSignatureProtocolImplementations.v2.Embed;
  static readonly EmbedV3 = MajikSignatureProtocolImplementations.v3.Embed;

  /** Current V3 SignRoom session/context API. */
  static readonly Session = MajikSignatureProtocolImplementations.v3.Session;
  static readonly SessionV3 = MajikSignatureProtocolImplementations.v3.Session;
  /** Explicit V2 SignRoom session API for historical artifacts. */
  static readonly SessionV2 = MajikSignatureProtocolImplementations.v2.Session;

  /** Current V3 authenticated batch API. */
  static readonly Batch = MajikSignatureProtocolImplementations.v3.Batch;
  static readonly BatchV3 = MajikSignatureProtocolImplementations.v3.Batch;
  /** Explicit V2 batch API for historical manifests and workflows. */
  static readonly BatchV2 = MajikSignatureProtocolImplementations.v2.Batch;

  /** Typed descriptors for all supported protocol versions and their capabilities. */
  static readonly Implementations = MajikSignatureProtocolImplementations;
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

  /** Verify an embedded V3 file while pinning one participant to a caller-trusted MajikKey. */
  static verifyFileWithKey(
    file: FileLike,
    key: MajikKey,
    options: Omit<VerifyFileV3Options, "expectedSigners" | "allowEmbeddedSigners" | "requireTrustedSigners"> = {},
  ): Promise<FileVerificationV3> {
    return MajikSignature.v3.verifyFileWithKey(file, key, options);
  }

  /** Verify detached V3 file bytes while pinning one participant to a caller-trusted MajikKey. */
  static verifyFileDetachedWithKey(
    file: FileLike,
    envelope: EnvelopeInputV3,
    key: MajikKey,
    options: Omit<VerifyFileV3Options, "expectedSigners" | "allowEmbeddedSigners" | "requireTrustedSigners"> = {},
  ): Promise<FileVerificationV3> {
    return MajikSignature.v3.verifyFileDetachedWithKey(file, envelope, key, options);
  }

  /** Explicit V2 compatibility helper for an embedded file and caller-trusted key. */
  static verifyFileWithKeyV2(
    file: FileLike,
    key: MajikKey,
    options: Omit<VerifyFileV2Options, "expectedSigners" | "allowEmbeddedSigners"> = {},
  ): Promise<FileVerificationV2> {
    return MajikSignature.v2.verifyFileWithKey(file, key, options);
  }

  /** Explicit V2 compatibility helper for detached file bytes and caller-trusted key. */
  static verifyFileDetachedWithKeyV2(
    file: FileLike,
    envelope: EnvelopeInputV2,
    key: MajikKey,
    options: Omit<VerifyFileV2Options, "expectedSigners" | "allowEmbeddedSigners"> = {},
  ): Promise<FileVerificationV2> {
    return MajikSignature.v2.verifyFileDetachedWithKey(file, envelope, key, options);
  }

  /** @deprecated Fixed Ed25519 + ML-DSA-87 projection for V1 compatibility only. */
  static publicKeysFromMajikKey(key: MajikKey): MajikSignerPublicKeys {
    return MajikSignatureProtocolImplementations.v2.Signature.publicKeysFromMajikKey(key);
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

  /** Normalizes the expected participant order into the V2 signer descriptor form. */
  static normalizeExpectedOrder(
    expectedOrder: readonly (MajikKey | ExpectedSignerV2)[],
  ): ExpectedSignerV2[] {
    return MajikSignature.v2.normalizeExpectedOrder(expectedOrder);
  }

  /** Verify a V3 signature commitment without the original content bytes. */
  static verifyCommitment(
    signature: MajikSignatureRecordV3 | MajikSignatureV3JSON,
    expectedSigner: ExpectedSignerV3,
    options?: VerifyOptionsV3,
  ): Promise<VerificationResultV3 & { commitmentOnly: true }>;
  /** Verify a V2 signature commitment using an independently trusted signer descriptor. */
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
  /** Dispatches commitment-only verification to the handler matching the record's declared protocol version. */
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
  /** Verify a V3 signature commitment against an algorithm-tagged digest. */
  static verifyDigest(
    expectedContentHash: import("./core/hash/index.js").MajikHash | import("./core/hash/index.js").MajikHashJSON,
    signature: MajikSignatureRecordV3 | MajikSignatureV3JSON,
    expectedSigner: ExpectedSignerV3,
    options?: VerifyOptionsV3,
  ): Promise<VerificationResultV3 & { commitmentOnly: true }>;
  /** Dispatches digest-based verification to the handler matching the record's declared protocol version. */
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
  /** Verify a V2 signature using the public keys carried by a MajikKey. */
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
  /** Dispatches verification using a Majik Key's public keys to the handler matching the record's declared protocol version. */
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

  /** Extracts the V2 signature envelope from a supported embedded file. */
  static extractFrom(file: FileLike, options: { mimeType?: string; forceFallback?: boolean } = {}) {
    return MajikSignature.v2.extractFrom(file, options);
  }

  /** Returns file bytes with the embedded V2 signature metadata removed. */
  static stripFrom(file: FileLike, options: { mimeType?: string; forceFallback?: boolean } = {}) {
    return MajikSignature.v2.stripFrom(file, options);
  }

  /** Reports whether a supported file contains an embedded V2 signature. */
  static isSigned(file: FileLike, options: { mimeType?: string; forceFallback?: boolean } = {}) {
    return MajikSignature.v2.isSigned(file, options);
  }

  /** Reports whether a supported file contains signature metadata. */
  static hasSignature(file: FileLike, options: { mimeType?: string; forceFallback?: boolean } = {}) {
    return MajikSignature.v2.hasSignature(file, options);
  }

  /** Returns the signer allowlist stored in the embedded V2 envelope. */
  static getAllowlist(file: FileLike, options: { mimeType?: string; forceFallback?: boolean } = {}) {
    return MajikSignature.v2.getAllowlist(file, options);
  }

  /** Returns signer details and signing status for an embedded V2 envelope. */
  static getSignatories(
    file: FileLike,
    options: { mimeType?: string; forceFallback?: boolean } = {},
    filter?: SignatoriesFilterV2,
  ): Promise<SignatoriesResultV2 | null> {
    return MajikSignature.v2.getSignatories(file, options, filter);
  }

  /** Returns the signers that have already signed the embedded V2 envelope. */
  static getSignedSignatories(file: FileLike, options: { mimeType?: string; forceFallback?: boolean } = {}) {
    return MajikSignature.v2.getSignedSignatories(file, options);
  }

  /** Returns the signers still required by the embedded V2 envelope. */
  static getPendingSignatories(file: FileLike, options: { mimeType?: string; forceFallback?: boolean } = {}) {
    return MajikSignature.v2.getPendingSignatories(file, options);
  }

  /** Returns all signers represented by the embedded V2 envelope. */
  static getAllSignatories(file: FileLike, options: { mimeType?: string; forceFallback?: boolean } = {}) {
    return MajikSignature.v2.getAllSignatories(file, options);
  }

  /** Returns the issuer information stored in an embedded V2 envelope. */
  static getIssuer(file: FileLike, options: { mimeType?: string; forceFallback?: boolean } = {}): Promise<SignatoryInfoV2 | null> {
    return MajikSignature.v2.getIssuer(file, options);
  }

  /** Returns a summary of the embedded V2 envelope, or null when no envelope is present. */
  static getEnvelopeInfo(file: FileLike, options: { mimeType?: string; forceFallback?: boolean } = {}): Promise<EnvelopeInfoV2 | null> {
    return MajikSignature.v2.getEnvelopeInfo(file, options);
  }

  /** Reports whether the embedded V2 envelope represents a multi-signature workflow. */
  static isMultiSig(file: FileLike, options: { mimeType?: string; forceFallback?: boolean } = {}) {
    return MajikSignature.v2.isMultiSig(file, options);
  }

  /** Checks whether the supplied signer may add a signature to the embedded V2 envelope. */
  static canSign(
    file: FileLike,
    signer: MajikKey | ExpectedSignerV2,
    options: { mimeType?: string; forceFallback?: boolean } = {},
  ) {
    return MajikSignature.v2.canSign(file, signer, options);
  }

  /** Apply the current V3 authenticated seal to an embedded file. */
  static seal(
    file: FileLike,
    key: MajikKey,
    options: { timestamp?: string; mimeType?: string; forceFallback?: boolean; hashAlgorithm?: import("./core/hash/index.js").HashAlgorithmId } = {},
  ) {
    return MajikSignature.v3.sealFile(file, key, options);
  }

  /** Verify the current V3 authenticated seal; trust remains caller-controlled. */
  static verifySeal(
    file: FileLike,
    options: { mimeType?: string; forceFallback?: boolean; expectedSealer?: ExpectedSignerV3 } = {},
  ) {
    return MajikSignature.v3.verifySealFile(file, options);
  }

  /** Explicit V2 hash-based seal for existing V2 artifacts. */
  static sealV2(
    file: FileLike,
    key: MajikKey,
    options: { timestamp?: string; mimeType?: string; forceFallback?: boolean; hashAlgorithm?: SignOptionsV2["hashAlgorithm"] } = {},
  ) {
    return MajikSignature.v2.seal(file, key, options);
  }

  /** Explicit V2 seal verification for existing V2 artifacts. */
  static verifySealV2(
    file: FileLike,
    options: { mimeType?: string; forceFallback?: boolean } = {},
  ) {
    return MajikSignature.v2.verifySeal(file, options);
  }

  /** Returns the historical V2 seal information, or null when the file has no V2 seal. */
  static getSealInfo(file: FileLike, options: { mimeType?: string; forceFallback?: boolean } = {}): Promise<SealInfoV2 | null> {
    return MajikSignature.v2.getSealInfo(file, options);
  }

  /** Reports whether the file carries a historical V2 seal. */
  static isSealed(file: FileLike, options: { mimeType?: string; forceFallback?: boolean } = {}) {
    return MajikSignature.v2.isSealed(file, options);
  }

  /** Builds the memo string used to identify a V2 seal commitment in an external anchor. */
  static buildChainAnchorMemo(
    sealHash: string | import("./core/hash/index.js").MajikHash | import("./core/hash/index.js").MajikHashJSON,
  ): string {
    return MajikSignature.v2.buildChainAnchorMemo(sealHash);
  }

  /** Checks whether the file has the V2 seal information required for external anchoring. */
  static canAnchor(file: FileLike, options: { mimeType?: string; forceFallback?: boolean } = {}) {
    return MajikSignature.v2.canAnchor(file, options);
  }

  /** Registers external anchor evidence against the V2 seal associated with the file. */
  static registerChainAnchor(file: FileLike, anchor: ChainAnchorV2, options: { mimeType?: string; forceFallback?: boolean } = {}) {
    return MajikSignature.v2.registerChainAnchor(file, anchor, options);
  }

  /** Returns the external chain-anchor records associated with a V2 file seal. */
  static getChainAnchors(file: FileLike, options: { mimeType?: string; forceFallback?: boolean } = {}): Promise<ChainAnchorV2[]> {
    return MajikSignature.v2.getChainAnchors(file, options);
  }

  /** Returns the identifiers of registered V2 file-format handlers. */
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
   * Create a V3 signature record for bytes or UTF-8 text. The facade commits
   * the record to a default open-signer, issuer-algorithm policy; use
   * MajikSignature.v3.createEnvelope() when a custom envelope policy is needed.
   */
  static async sign(
    content: Uint8Array | string,
    key: MajikKey,
    options: MajikSignatureSignOptionsV3 = {},
  ): Promise<MajikSignatureRecordV3> {
    const algorithms = options.algorithms ?? DEFAULT_SIGNATURE_ALGORITHMS;
    const hashAlgorithm = options.hashAlgorithm ?? HASH_ALGORITHM_ID.SHA_256;
    const policy = MajikSignatureProtocolImplementations.v3.Envelope.empty(
      { signers: { mode: "open" }, algorithms: { mode: "issuer" } },
      key.fingerprint,
      algorithms,
    );
    return MajikSignatureProtocolImplementations.v3.Signature.sign(content, key, {
      ...options,
      algorithms,
      hashAlgorithm,
      policyHash: policy.createPolicyHash(hashAlgorithm),
    });
  }

  /**
   * Sign a streaming byte source using bounded-memory hashing and a V3 policy
   * commitment. The stream is consumed once and is never buffered in full.
   */
  static async signStream(
    source: StreamingByteSource,
    key: MajikKey,
    options: MajikSignatureSignOptionsV3 & { streaming?: StreamingHashOptions } = {},
  ): Promise<MajikSignatureRecordV3> {
    const { streaming, ...signOptions } = options;
    const algorithms = signOptions.algorithms ?? DEFAULT_SIGNATURE_ALGORITHMS;
    const hashAlgorithm = signOptions.hashAlgorithm ?? HASH_ALGORITHM_ID.SHA_256;
    const hashed = await hashSource(source, {
      ...(streaming ?? {}),
      algorithm: hashAlgorithm,
    });
    if (!hashed.hash) throw new Error("V3 streaming hash pipeline did not return a digest");
    const policy = MajikSignatureProtocolImplementations.v3.Envelope.empty(
      { signers: { mode: "open" }, algorithms: { mode: "issuer" } },
      key.fingerprint,
      algorithms,
    );
    return MajikSignatureProtocolImplementations.v3.Signature.signHash(hashed.hash, key, {
      ...signOptions,
      algorithms,
      hashAlgorithm,
      policyHash: policy.createPolicyHash(hashAlgorithm),
    });
  }

  /** Explicit V2 raw-record signing for existing V2 integrations. */
  static signV2(
    content: Uint8Array | string,
    key: MajikKey,
    options: SignOptionsV2 = {},
  ): Promise<MajikSignatureRecordV2> {
    return MajikSignature.v2.sign(content, key, options);
  }

  /** Explicit V2 streaming signing for existing V2 integrations. */
  static signStreamV2(
    source: StreamingByteSource,
    key: MajikKey,
    options: SignOptionsV2 & { streaming?: StreamingHashOptions } = {},
  ): Promise<MajikSignatureRecordV2> {
    return MajikSignature.v2.signStream(source, key, options);
  }

  /** Verify a V3 record against an expected signer descriptor from a trusted source. */
  static verify(
    content: Uint8Array | string,
    signature: MajikSignatureRecordV3 | MajikSignatureV3JSON,
    expectedSigner: ExpectedSignerV3,
    options?: VerifyOptionsV3,
  ): Promise<VerificationResultV3>;
  /** Verify a V2 record against an expected signer descriptor from a trusted source. */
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
  /** Dispatches content verification to the handler matching the record's declared protocol version; it never retries under another version. */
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

  /** Verify streamed content against a V3 record without buffering the source. */
  static verifyStream(
    source: StreamingByteSource,
    signature: MajikSignatureRecordV3 | MajikSignatureV3JSON,
    expectedSigner: ExpectedSignerV3,
    options?: VerifyOptionsV3 & { streaming?: StreamingHashOptions },
  ): Promise<VerificationResultV3>;
  /** Verify streamed content against a V2 record without buffering the source. */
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
  /** Dispatches streaming verification to the handler matching the record's declared protocol version. */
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
      const record = MajikSignatureProtocolImplementations.v3.factories.Signature.fromJSON(signature);
      return (async (): Promise<VerificationResultV3> => {
        const result = await hashSource(source, {
          ...(options.streaming ? options.streaming : {}),
          algorithm: record.contentHash.alg,
        });
        if (!result.hash) throw new Error("V3 streaming hash pipeline did not return a digest");
        return MajikSignatureProtocolImplementations.v3.Signature.verifyHash(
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
   * The selected protocol factory performs the full version-specific CBOR validation.
   */
  static fromCBOR(
    input: Uint8Array | ArrayBuffer,
  ): MajikSignatureRecordV1 | MajikSignatureRecordV2 | MajikSignatureRecordV3 {
    const decoded = decodeCBOR(input);
    const version = assertSupportedWireVersion(decoded);
    if (version === 3) return MajikSignatureProtocolImplementations.v3.factories.Signature.fromCBOR(input);
    return version === 2
      ? MajikSignatureProtocolImplementations.v2.factories.Signature.fromCBOR(input)
      : MajikSignatureProtocolImplementations.v1.factories.Signature.fromCBOR(input);
  }

  /** Parse a record only when it explicitly declares a supported schema version. */
  static fromJSON(
    input: unknown,
  ): MajikSignatureRecordV1 | MajikSignatureRecordV2 | MajikSignatureRecordV3 {
    if (
      MajikSignatureProtocolImplementations.v1.Signature.isRecordInstance(input) ||
      MajikSignatureProtocolImplementations.v2.Signature.isRecordInstance(input) ||
      MajikSignatureProtocolImplementations.v3.Signature.isRecordInstance(input)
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
    if (version === 3) return MajikSignatureProtocolImplementations.v3.factories.Signature.fromJSON(value);
    return version === 2
      ? MajikSignatureProtocolImplementations.v2.factories.Signature.fromJSON(value)
      : MajikSignatureProtocolImplementations.v1.factories.Signature.fromJSON(value);
  }

  /** Normalize a validated v1 record without re-signing its historical payload. */
  static migrateV1ToV2(
    signature: MajikSignatureRecordV1 | MajikSignatureJSON,
  ): MajikSignatureRecordV2 {
    return MajikSignatureProtocolImplementations.v2.Signature.fromLegacyJSON(
      signature instanceof MajikSignatureProtocolImplementations.v1.Signature
        ? signature.toJSON()
        : signature,
    );
  }

  /** Rehydrate a compact V2 signature after resolving its signer keys from a trusted source. */
  static fromCompact(
    compact: MajikSignatureCompactV2JSON,
    expectedSigner: ExpectedSignerV2,
  ): MajikSignatureRecordV2;
  /** Rehydrate a legacy V1 compact signature using the public keys resolved by the caller. */
  static fromCompact(
    compact: MajikSignatureCompactJSON,
    publicKeys: Pick<MajikSignerPublicKeys, "edPublicKey" | "mlDsaPublicKey">,
  ): MajikSignatureRecordV1;
  /** Dispatches compact-record rehydration to the explicitly declared legacy protocol version. */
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
      return MajikSignatureProtocolImplementations.v2.Signature.fromCompact(
        compact,
        trustedKeys as ExpectedSignerV2,
      );
    }
    return MajikSignatureProtocolImplementations.v1.Signature.fromCompact(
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
  /** Dispatches compact-record verification to the matching legacy protocol handler. */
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
      return MajikSignatureProtocolImplementations.v2.Signature.verifyCompact(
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
    return MajikSignatureProtocolImplementations.v1.Signature.verifyCompact(content, compact, trustedKeys);
  }

  /** Build the current V3 expected-signer descriptor from a MajikKey. */
  static expectedSignerFromKey(
    key: MajikKey,
    algorithms: readonly MajikKeyId[] = DEFAULT_SIGNATURE_ALGORITHMS,
  ): ExpectedSignerV3 {
    return MajikSignature.v3.expectedSignerFromKey(key, algorithms);
  }

  /** Build a V2 expected-signer descriptor for V2-only workflows. */
  static expectedSignerFromKeyV2(
    key: MajikKey,
    algorithms?: readonly MajikKeyId[],
  ): ExpectedSignerV2 {
    return MajikSignature.v2.expectedSignerFromKey(key, algorithms);
  }

  /** Sign and embed one file using the current V3 protocol. */
  static signFile(
    file: FileLike,
    key: MajikKey,
    options: SignFileV3Options = {},
  ): Promise<SignFileV3Result> {
    return MajikSignature.v3.signFile(file, key, options);
  }

  /** Sign one file without embedding and return a V3 MJKSIG sidecar. */
  static signFileDetached(
    file: FileLike,
    key: MajikKey,
    options: SignFileV3Options = {},
  ): Promise<SignFileDetachedV3Result> {
    return MajikSignature.v3.signFileDetached(file, key, options);
  }

  /** Verify one embedded V3 file using caller-supplied signer trust inputs. */
  static verifyFile(
    file: FileLike,
    options: VerifyFileV3Options = {},
  ): Promise<FileVerificationV3> {
    return MajikSignature.v3.verifyFile(file, options);
  }

  /** Verify one file against a V3 envelope or detached MJKSIG sidecar. */
  static verifyFileDetached(
    file: FileLike,
    envelope: EnvelopeInputV3,
    options: VerifyFileV3Options = {},
  ): Promise<FileVerificationV3> {
    return MajikSignature.v3.verifyFileDetached(file, envelope, options);
  }

  /** Explicit V2 single-file APIs for existing V2 artifacts. */
  static signFileV2(
    file: FileLike,
    key: MajikKey,
    options: SignFileV2Options = {},
  ): Promise<SignFileV2Result> {
    return MajikSignature.v2.signFile(file, key, options);
  }

  /** Creates a V3 signature for the supplied input using the provided signer and options. */
  static signFileDetachedV2(
    file: FileLike,
    key: MajikKey,
    options: SignFileV2Options = {},
  ): Promise<SignFileDetachedV2Result> {
    return MajikSignature.v2.signFileDetached(file, key, options);
  }

  /** Verifies the  file v2 using the supplied V3 verification requirements. */
  static verifyFileV2(
    file: FileLike,
    options: VerifyFileV2Options = {},
  ): Promise<FileVerificationV2> {
    return MajikSignature.v2.verifyFile(file, options);
  }

  /** Verifies the  file detached v2 using the supplied V3 verification requirements. */
  static verifyFileDetachedV2(
    file: FileLike,
    envelope: EnvelopeInputV2,
    options: VerifyFileV2Options = {},
  ): Promise<FileVerificationV2> {
    return MajikSignature.v2.verifyFileDetached(file, envelope, options);
  }

  /**
   * Sign buffered files with V3 envelopes and an issuer-authenticated MJKSMAP.
   * Each result includes a detached MJKSIG sidecar plus the signed manifest.
   */
  static signBatchDetached(
    files: BatchFileInputV3[],
    key: MajikKey,
    options: SignBatchMapV3Options = {},
  ): Promise<SignBatchMapV3Result> {
    return MajikSignatureProtocolImplementations.v3.capabilities.Batch.sign({ files, signer: key, options });
  }

  /** Sign exact one-shot streams using V3 and a bounded-memory hash pass. */
  static signBatchDetachedStream(
    files: StreamingBatchFileInputV3[],
    key: MajikKey,
    options: BatchStreamingOptionsV3 = {},
  ): Promise<SignBatchMapStreamV3Result> {
    return MajikSignatureProtocolImplementations.v3.capabilities.Batch.signStream({ files, signer: key, options });
  }

  /** Verify buffered files against an authenticated V3 MJKSMAP manifest. */
  static verifyFilesFromMjksMap(
    map: MajikSignatureMapV3,
    files: BatchVerifyFileInputV3[],
    options: BatchVerifyOptionsV3 = {},
  ): Promise<BatchMapVerificationV3> {
    return MajikSignatureProtocolImplementations.v3.capabilities.Batch.verify({ manifest: map, files, options });
  }

  /** Verify one-shot streams against an authenticated V3 MJKSMAP manifest. */
  static verifyFilesFromMjksMapStream(
    map: MajikSignatureMapV3,
    files: StreamingBatchVerifyInputV3[],
    options: BatchStreamingVerifyOptionsV3 = {},
  ): Promise<BatchMapVerificationV3> {
    return MajikSignatureProtocolImplementations.v3.capabilities.Batch.verifyStream({ manifest: map, files, options });
  }

  /** Verify V3 batch files while resolving one supplied MajikKey as trust evidence. */
  static verifyFilesFromMjksMapWithKey(
    map: MajikSignatureMapV3,
    files: BatchVerifyFileInputV3[],
    key: MajikKey,
    options: Omit<BatchVerifyOptionsV3, "trustProvider"> & {
      trustProvider?: import("./core/trust/types.js").TrustProvider;
    } = {},
  ): Promise<BatchMapVerificationV3> {
    return MajikSignatureProtocolImplementations.v3.capabilities.Batch.verifyWithKey({ manifest: map, files, key, options });
  }

  /** Aggregate V3 batch-file verification outcomes. */
  static summarizeBatchVerification(
    results: readonly BatchFileVerificationV3[],
  ): BatchVerifySummaryV3 {
    return MajikSignatureProtocolImplementations.v3.capabilities.Batch.summarize(results);
  }

  /** Explicit V2 buffered batch signing compatibility API. */
  static signBatchDetachedV2(
    files: BatchFileInputV2[],
    key: MajikKey,
    options: BatchSignOptionsV2 = {},
  ): Promise<BatchSignResultV2> {
    return MajikSignature.v2.signBatchDetached(files, key, options);
  }

  /** Explicit V2 streaming batch signing compatibility API. */
  static signBatchDetachedStreamV2(
    files: StreamingBatchFileInputV2[],
    key: MajikKey,
    options: BatchStreamingOptionsV2 = {},
  ): Promise<BatchSignResultV2> {
    return MajikSignature.v2.signBatchDetachedStream(files, key, options);
  }

  /** Explicit V2 buffered MJKSMAP verification compatibility API. */
  static verifyFilesFromMjksMapV2(
    map: MajikSignatureMapV2,
    files: BatchVerifyInputV2[],
    options: BatchVerifyOptionsV2 = {},
  ): Promise<FileVerifyResultV2[]> {
    return MajikSignature.v2.verifyFilesFromMjksMap(map, files, options);
  }

  /** Explicit V2 streaming MJKSMAP verification compatibility API. */
  static verifyFilesFromMjksMapStreamV2(
    map: MajikSignatureMapV2,
    files: StreamingBatchVerifyInputV2[],
    options: BatchStreamingVerifyOptionsV2 = {},
  ): Promise<FileVerifyResultV2[]> {
    return MajikSignature.v2.verifyFilesFromMjksMapStream(map, files, options);
  }

  /** Explicit V2 key-pinned MJKSMAP verification compatibility API. */
  static verifyFilesFromMjksMapWithKeyV2(
    map: MajikSignatureMapV2,
    files: BatchVerifyInputV2[],
    key: MajikKey,
    options: Omit<BatchVerifyOptionsV2, "expectedSigners" | "expectedSignerId"> & {
      algorithms?: readonly string[];
    } = {},
  ): Promise<FileVerifyResultV2[]> {
    return MajikSignature.v2.verifyFilesFromMjksMapWithKey(map, files, key, options);
  }

  /** Explicit V2 batch summary compatibility API. */
  static summarizeBatchVerificationV2(
    results: readonly FileVerifyResultV2[],
  ): BatchVerifySummaryV2 {
    return MajikSignature.v2.summarizeBatchVerification(results);
  }

  /** Extract a V3 envelope from a supported file without verifying signer trust. */
  static extractEnvelope(
    file: FileLike,
    options: { mimeType?: string; forceFallback?: boolean } = {},
  ) {
    return MajikSignature.v3.extractEnvelope(file, options);
  }

  /** Explicitly named alias for current V3 envelope extraction. */
  static extractEnvelopeV3(
    file: FileLike,
    options: { mimeType?: string; forceFallback?: boolean } = {},
  ) {
    return MajikSignature.v3.extractEnvelope(file, options);
  }

  /** Apply a V3 signer-authenticated seal; the sealer must be an envelope participant. */
  static sealFile(
    file: FileLike,
    sealer: MajikKey,
    options: { timestamp?: string; mimeType?: string; forceFallback?: boolean; hashAlgorithm?: import("./core/hash/index.js").HashAlgorithmId } = {},
  ) {
    return MajikSignature.v3.sealFile(file, sealer, options);
  }

  /** Explicitly named alias for current V3 authenticated file sealing. */
  static sealFileV3(
    file: FileLike,
    sealer: MajikKey,
    options: { timestamp?: string; mimeType?: string; forceFallback?: boolean; hashAlgorithm?: import("./core/hash/index.js").HashAlgorithmId } = {},
  ) {
    return MajikSignature.v3.sealFile(file, sealer, options);
  }

  /** Explicit V2 envelope extraction for existing V2 artifacts. */
  static extractEnvelopeV2(
    file: FileLike,
    options: { mimeType?: string; forceFallback?: boolean } = {},
  ) {
    return MajikSignature.v2.extractEnvelope(file, options);
  }

  /** Explicit V2 hash seal for existing V2 artifacts. */
  static sealFileV2(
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

  /** Create a detached V3 file signature bound to an authoritative SignRoom context. */
  static signSessionFile(
    file: FileLike,
    key: MajikKey,
    options: SignRoomSignFileV3Options,
  ): Promise<SignRoomSignFileDetachedV3Result> {
    return MajikSignatureProtocolImplementations.v3.capabilities.Session.signFile({ file, key, options });
  }

  /** Create and embed a V3 file signature bound to an authoritative SignRoom context. */
  static signSessionFileEmbedded(
    file: FileLike,
    key: MajikKey,
    options: SignRoomSignFileV3Options,
  ): Promise<SignRoomSignFileV3Result> {
    return MajikSignatureProtocolImplementations.v3.capabilities.Session.signFileEmbedded({
      file,
      key,
      options,
    });
  }

  /** Verify a detached V3 SignRoom file against authoritative participant contexts. */
  static verifySessionFile(
    file: FileLike,
    envelope: EnvelopeInputV3,
    options: SignRoomVerifyFileV3Options,
  ): Promise<SessionFileVerificationResultV3> {
    return MajikSignatureProtocolImplementations.v3.capabilities.Session.verifyFile({ file, envelope, options });
  }

  /** Explicit V2 detached SignRoom signing compatibility API. */
  static signSessionFileV2(
    file: FileLike,
    key: MajikKey,
    options: SessionFileSignOptionsV2,
  ) {
    return MajikSignature.v2.signSessionFile(file, key, options);
  }

  /** Explicit V2 detached SignRoom verification compatibility API. */
  static verifySessionFileV2(
    file: FileLike,
    envelope: EnvelopeInputV2,
    options: SessionFileVerifyOptionsV2,
  ): Promise<SessionFileVerificationResultV2> {
    return MajikSignature.v2.verifySessionFile(file, envelope, options);
  }

  /** Issue a V3 timestamp token for a prepared V3 request using the TSA signing key. */
  static signTSA(
    request: MajikTSARequestV3,
    key: MajikKey,
    tsa: { id: string; signerFingerprint: string; policyId?: string },
    options: SignTSAOptionsV3 = {},
  ): Promise<MajikTimestampV3> {
    return MajikSignature.v3.signTSA(request, key, tsa, options);
  }

  /** Explicit V2 timestamp issuance compatibility API. */
  static signTSAV2(
    request: MajikTSARequestV2,
    key: MajikKey,
    tsa: { id: string; signerFingerprint: string },
    options: SignTSAOptionsV2 = {},
  ): Promise<MajikTimestampV2> {
    return MajikSignature.v2.signTSA(request, key, tsa, options);
  }
}

Object.freeze(MajikSignature);

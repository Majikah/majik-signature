import type { MajikSignatureProtocolFacadeContract } from "../../core/implementations/contracts/protocol-facade.contract.js";
/**
 * V2 protocol handler.
 *
 * The handler owns stable V2 operation names. The underlying immutable record
 * and envelope models remain implementation details of this protocol package.
 * Object inputs are preferred; positional overloads remain deprecated.
 */
import type { MajikKey } from "@majikah/majik-key";
import type {
  ProtocolHandler,
  ProtocolSignInput,
  ProtocolSignStreamInput,
  ProtocolVerifyInput,
  ProtocolVerifyStreamInput,
  ProtocolExpectedSignerInput,
  ProtocolFileSignInput,
  ProtocolFileDetachedSignInput,
  ProtocolSealFileInput,
  ProtocolSignTSAInput,
  ProtocolSignSessionFileInput,
  ProtocolVerifySessionFileInput,
  ProtocolFileInput,
} from "../protocol-handler.js";
import type {
  StreamingByteSource,
  StreamingHashOptions,
} from "../../core/streaming/types.js";
import { MajikSignatureRecordV2 } from "./signature.js";
import {
  MajikSignatureEmbedV2,
  type SignFileV2Options,
  type SignFileV2Result,
  type SignFileDetachedV2Result,
  type VerifyFileV2Options,
  type FileVerificationV2,
  type EnvelopeInputV2,
  type VerifyFileOrderV2Options,
  type VerifyFileRevisionsV2Options,
  type RevisionSetVerificationV2,
} from "./embed.js";
import type { SignatureOrderResultV2 } from "./order.js";
import { MajikSignatureEnvelopeV2 } from "./envelope.js";
import { MajikSignatureMapV2 } from "./mjksmap.js";
import { MajikSignatureSessionV2 } from "./session.js";
import { MajikSignatureBatchV2 } from "./batch.js";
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
} from "./batch.js";
import type {
  ExpectedSignerV2,
  MajikSignatureV2JSON,
  ChainAnchorV2,
  FileChainVerificationV2,
  SignatoryInfoV2,
  SignatoriesResultV2,
  SignatoriesFilterV2,
  EnvelopeInfoV2,
  SealInfoV2,
  MajikTimestampV2,
  MajikTSARequestV2,
  SignTSAOptionsV2,
  SessionFileSignOptionsV2,
  SessionFileVerifyOptionsV2,
  SessionFileVerificationResultV2,
} from "./types.js";
import type {
  SignOptionsV2,
  VerifyOptionsV2,
  VerificationResultV2,
} from "./signature.js";
import type {
  FileLike,
  MajikTimestamp,
  MajikSignerPublicKeys,
} from "../v1/types.js";

type V2StreamSignOptions = SignOptionsV2 & { streaming?: StreamingHashOptions };
type V2StreamVerifyOptions = VerifyOptionsV2 & { streaming?: StreamingHashOptions };
type V2SealOptions = {
  timestamp?: string;
  mimeType?: string;
  forceFallback?: boolean;
  hashAlgorithm?: SignOptionsV2["hashAlgorithm"];
};
type V2SealResult = Awaited<ReturnType<typeof MajikSignatureEmbedV2.sealFile>>;

/** Named input for extracting and verifying an embedded v2 file envelope. */
export interface VerifyFileV2Input {
  file: FileLike;
  options?: VerifyFileV2Options;
}
/** Named input for verifying file bytes against a detached v2 envelope. */
export interface VerifyFileDetachedV2Input {
  file: FileLike;
  envelope: EnvelopeInputV2;
  options?: VerifyFileV2Options;
}
/** Named input for extracting a v2 envelope without performing signer verification. */
export interface ExtractEnvelopeV2Input {
  file: FileLike;
  options?: { mimeType?: string; forceFallback?: boolean };
}

type V2Contract = ProtocolHandler<
  2,
  FileLike,
  MajikSignatureRecordV2,
  MajikSignatureRecordV2 | MajikSignatureV2JSON,
  ExpectedSignerV2,
  ExpectedSignerV2,
  SignOptionsV2,
  V2StreamSignOptions,
  VerifyOptionsV2,
  V2StreamVerifyOptions,
  VerificationResultV2,
  SignFileV2Options,
  SignFileV2Options,
  SignFileV2Result,
  SignFileDetachedV2Result,
  FileVerificationV2,
  VerifyFileV2Input,
  VerifyFileDetachedV2Input,
  string,
  V2SealOptions,
  V2SealResult,
  MajikTSARequestV2,
  SignTSAOptionsV2,
  MajikTimestampV2
>;

function hasField<T extends string>(value: unknown, field: T): value is Record<T, unknown> {
  return typeof value === "object" && value !== null && field in value;
}

/**
 * Explicit V2 protocol handler. Prefer named input objects for new code;
 * positional overloads remain available but are deprecated for compatibility.
 */
export class MajikSignatureV2 implements V2Contract, MajikSignatureProtocolFacadeContract<2, typeof MajikSignatureRecordV2, typeof MajikSignatureEnvelopeV2> {
  readonly version = 2 as const;

  static readonly Signature = MajikSignatureRecordV2;
  static readonly Envelope = MajikSignatureEnvelopeV2;
  static readonly Embed = MajikSignatureEmbedV2;
  static readonly Map = MajikSignatureMapV2;
  static readonly Session = MajikSignatureSessionV2;
  readonly Signature = MajikSignatureRecordV2;
  readonly Envelope = MajikSignatureEnvelopeV2;
  readonly Embed = MajikSignatureEmbedV2;
  readonly Map = MajikSignatureMapV2;
  readonly Session = MajikSignatureSessionV2;

  /** Sign a batch as one schema-v2 MJKSMAP or as separate MJKSIG sidecars. */
  signBatchDetached(files: BatchFileInputV2[], key: MajikKey, options: BatchSignOptionsV2 = {}): Promise<BatchSignResultV2> {
    return MajikSignatureBatchV2.signBatchDetached(files, key, options);
  }

  /** Sign exact one-shot streams as a detached V2 batch using bounded-memory hashing. */
  signBatchDetachedStream(files: StreamingBatchFileInputV2[], key: MajikKey, options: BatchStreamingOptionsV2 = {}): Promise<BatchSignResultV2> {
    return MajikSignatureBatchV2.signBatchDetachedStream(files, key, options);
  }

  /** Verify extracted files against a schema-v2 MJKSMAP, including relocation lookup. */
  verifyFilesFromMjksMap(map: MajikSignatureMapV2, files: BatchVerifyInputV2[], options: BatchVerifyOptionsV2 = {}): Promise<FileVerifyResultV2[]> {
    return MajikSignatureBatchV2.verifyFilesFromMjksMap(map, files, options);
  }

  /** Verify exact one-shot streams against a schema-v2 MJKSMAP in one pass per file. */
  verifyFilesFromMjksMapStream(map: MajikSignatureMapV2, files: StreamingBatchVerifyInputV2[], options: BatchStreamingVerifyOptionsV2 = {}): Promise<FileVerifyResultV2[]> {
    return MajikSignatureBatchV2.verifyFilesFromMjksMapStream(map, files, options);
  }

  /** Verify a V2 batch using the supplied MajikKey as the target signer. */
  verifyFilesFromMjksMapWithKey(
    map: MajikSignatureMapV2,
    files: BatchVerifyInputV2[],
    key: MajikKey,
    options: Omit<BatchVerifyOptionsV2, "expectedSigners" | "expectedSignerId"> & { algorithms?: readonly string[] } = {},
  ): Promise<FileVerifyResultV2[]> {
    return MajikSignatureBatchV2.verifyFilesFromMjksMapWithKey(map, files, key, options);
  }

  /** Summarize V2 batch verification outcomes. */
  summarizeBatchVerification(results: readonly FileVerifyResultV2[]): BatchVerifySummaryV2 {
    return MajikSignatureBatchV2.summarizeBatchVerification(results);
  }

  /** Create a V2 signature record for content bytes or UTF-8 text. */
  sign(input: ProtocolSignInput<SignOptionsV2>): Promise<MajikSignatureRecordV2>;
  /** @deprecated Use sign({ content, key, options }). */
  sign(content: Uint8Array | string, key: MajikKey, options?: SignOptionsV2): Promise<MajikSignatureRecordV2>;
  /** Creates a V1 or V2 signature record for the supplied content and unlocked key. */
  sign(inputOrContent: ProtocolSignInput<SignOptionsV2> | Uint8Array | string, key?: MajikKey, options: SignOptionsV2 = {}): Promise<MajikSignatureRecordV2> {
    if (hasField(inputOrContent, "content")) {
      const args = inputOrContent as unknown as ProtocolSignInput<SignOptionsV2>;
      return MajikSignatureRecordV2.sign(args.content, args.key, args.options ?? {});
    }
    if (!key) throw new TypeError("sign() requires a MajikKey");
    return MajikSignatureRecordV2.sign(inputOrContent, key, options);
  }

  /** Sign a streaming source using the V2 hash and signature configuration. */
  signStream(input: ProtocolSignStreamInput<V2StreamSignOptions>): Promise<MajikSignatureRecordV2>;
  /** @deprecated Use signStream({ source, key, options }). */
  signStream(source: StreamingByteSource, key: MajikKey, options?: V2StreamSignOptions): Promise<MajikSignatureRecordV2>;
  /** Creates a V1 or V2 signature record from a streaming content source. */
  signStream(inputOrSource: ProtocolSignStreamInput<V2StreamSignOptions> | StreamingByteSource, key?: MajikKey, options: V2StreamSignOptions = {}): Promise<MajikSignatureRecordV2> {
    if (hasField(inputOrSource, "source")) {
      const args = inputOrSource as unknown as ProtocolSignStreamInput<V2StreamSignOptions>;
      return MajikSignatureRecordV2.signStream(args.source, args.key, args.options ?? {});
    }
    if (!key) throw new TypeError("signStream() requires a MajikKey");
    return MajikSignatureRecordV2.signStream(inputOrSource, key, options);
  }

  /** Verify a V2 record using the supplied ExpectedSignerV2 trust descriptor. */
  verify(input: ProtocolVerifyInput<MajikSignatureRecordV2 | MajikSignatureV2JSON, ExpectedSignerV2, VerifyOptionsV2>): Promise<VerificationResultV2>;
  /** @deprecated Use verify({ content, signature, signer, options }). */
  verify(content: Uint8Array | string, signature: MajikSignatureRecordV2 | MajikSignatureV2JSON, signer: ExpectedSignerV2, options?: VerifyOptionsV2): Promise<VerificationResultV2>;
  /** Verifies content against a signature record using caller-supplied trusted signer keys. */
  verify(inputOrContent: ProtocolVerifyInput<MajikSignatureRecordV2 | MajikSignatureV2JSON, ExpectedSignerV2, VerifyOptionsV2> | Uint8Array | string, signature?: MajikSignatureRecordV2 | MajikSignatureV2JSON, signer?: ExpectedSignerV2, options: VerifyOptionsV2 = {}): Promise<VerificationResultV2> {
    if (hasField(inputOrContent, "content")) {
      const args = inputOrContent as unknown as ProtocolVerifyInput<MajikSignatureRecordV2 | MajikSignatureV2JSON, ExpectedSignerV2, VerifyOptionsV2>;
      return MajikSignatureRecordV2.verify(args.content, args.signature, args.signer, args.options ?? {});
    }
    if (!signature || !signer) throw new TypeError("verify() requires a signature and expected signer");
    return MajikSignatureRecordV2.verify(inputOrContent, signature, signer, options);
  }

  /** Verify a V2 record against content supplied as a streaming source. */
  verifyStream(input: ProtocolVerifyStreamInput<MajikSignatureRecordV2 | MajikSignatureV2JSON, ExpectedSignerV2, V2StreamVerifyOptions>): Promise<VerificationResultV2>;
  /** @deprecated Use verifyStream({ source, signature, signer, options }). */
  verifyStream(source: StreamingByteSource, signature: MajikSignatureRecordV2 | MajikSignatureV2JSON, signer: ExpectedSignerV2, options?: V2StreamVerifyOptions): Promise<VerificationResultV2>;
  /** Verifies a signature record against a streaming content source without buffering the full content. */
  verifyStream(inputOrSource: ProtocolVerifyStreamInput<MajikSignatureRecordV2 | MajikSignatureV2JSON, ExpectedSignerV2, V2StreamVerifyOptions> | StreamingByteSource, signature?: MajikSignatureRecordV2 | MajikSignatureV2JSON, signer?: ExpectedSignerV2, options: V2StreamVerifyOptions = {}): Promise<VerificationResultV2> {
    if (hasField(inputOrSource, "source")) {
      const args = inputOrSource as unknown as ProtocolVerifyStreamInput<MajikSignatureRecordV2 | MajikSignatureV2JSON, ExpectedSignerV2, V2StreamVerifyOptions>;
      return MajikSignatureRecordV2.verifyStream(args.source, args.signature, args.signer, args.options ?? {});
    }
    if (!signature || !signer) throw new TypeError("verifyStream() requires a signature and expected signer");
    return MajikSignatureRecordV2.verifyStream(inputOrSource, signature, signer, options);
  }

  /** Parse and structurally validate a V2 record. */
  fromJSON(input: unknown): MajikSignatureRecordV2 {
    return MajikSignatureRecordV2.fromJSON(input);
  }

  /** Build the V2 expected-signer descriptor for a MajikKey. */
  expectedSignerFromKey(input: ProtocolExpectedSignerInput): ExpectedSignerV2;
  /** @deprecated Use expectedSignerFromKey({ key, algorithms }). */
  expectedSignerFromKey(key: MajikKey, algorithms?: readonly string[]): ExpectedSignerV2;
  /** Builds the expected-signer descriptor for this protocol using public keys from the supplied Majik Key. */
  expectedSignerFromKey(inputOrKey: ProtocolExpectedSignerInput | MajikKey, algorithms?: readonly string[]): ExpectedSignerV2 {
    const args = hasField(inputOrKey, "key")
      ? inputOrKey as unknown as ProtocolExpectedSignerInput
      : { key: inputOrKey as MajikKey, algorithms };
    return MajikSignatureEmbedV2.expectedSignerFromKey(args.key, args.algorithms);
  }

  /** Sign a file and embed its V2 envelope in the detected or configured format. */
  signFile(input: ProtocolFileSignInput<FileLike, SignFileV2Options>): Promise<SignFileV2Result>;
  /** @deprecated Use signFile({ file, key, options }). */
  signFile(file: FileLike, key: MajikKey, options?: SignFileV2Options): Promise<SignFileV2Result>;
  /** Signs a file and embeds the protocol-specific signature envelope when the format handler supports it. */
  signFile(inputOrFile: ProtocolFileSignInput<FileLike, SignFileV2Options> | FileLike, key?: MajikKey, options: SignFileV2Options = {}): Promise<SignFileV2Result> {
    if (hasField(inputOrFile, "file")) {
      const args = inputOrFile as unknown as ProtocolFileSignInput<FileLike, SignFileV2Options>;
      return MajikSignatureEmbedV2.signFile(args.file, args.key, args.options ?? {});
    }
    if (!key) throw new TypeError("signFile() requires a MajikKey");
    return MajikSignatureEmbedV2.signFile(inputOrFile, key, options);
  }

  /** Sign a file without embedding; return a detached V2 envelope and clean file. */
  signFileDetached(input: ProtocolFileDetachedSignInput<FileLike, SignFileV2Options>): Promise<SignFileDetachedV2Result>;
  /** @deprecated Use signFileDetached({ file, key, options }). */
  signFileDetached(file: FileLike, key: MajikKey, options?: SignFileV2Options): Promise<SignFileDetachedV2Result>;
  /** Signs a file without embedding the signature and returns a detached envelope. */
  signFileDetached(inputOrFile: ProtocolFileDetachedSignInput<FileLike, SignFileV2Options> | FileLike, key?: MajikKey, options: SignFileV2Options = {}): Promise<SignFileDetachedV2Result> {
    if (hasField(inputOrFile, "file")) {
      const args = inputOrFile as unknown as ProtocolFileDetachedSignInput<FileLike, SignFileV2Options>;
      return MajikSignatureEmbedV2.signFileDetached(args.file, args.key, args.options ?? {});
    }
    if (!key) throw new TypeError("signFileDetached() requires a MajikKey");
    return MajikSignatureEmbedV2.signFileDetached(inputOrFile, key, options);
  }

  /** Extract and verify the embedded V2 envelope using configured expected signers. */
  /** Verify a V2 file using one trusted MajikKey. */
  verifyFileWithKey(
    file: FileLike,
    key: MajikKey,
    options: Omit<VerifyFileV2Options, "expectedSigners" | "allowEmbeddedSigners"> = {},
  ): Promise<FileVerificationV2> {
    return MajikSignatureEmbedV2.verifyWithKey(file, key, options);
  }

  /** Verify detached V2 file bytes using one trusted MajikKey. */
  verifyFileDetachedWithKey(
    file: FileLike,
    envelope: EnvelopeInputV2,
    key: MajikKey,
    options: Omit<VerifyFileV2Options, "expectedSigners" | "allowEmbeddedSigners"> = {},
  ): Promise<FileVerificationV2> {
    return MajikSignatureEmbedV2.verifyDetachedWithKey(file, envelope, key, options);
  }

  /** @deprecated Fixed Ed25519 + ML-DSA-87 public-key shape for V1 compatibility. */
  publicKeysFromMajikKey(key: MajikKey): MajikSignerPublicKeys {
    return MajikSignatureRecordV2.publicKeysFromMajikKey(key);
  }

  /** Verifies signatures embedded in a file using the supplied signer or key requirements. */
  verifyFile(input: VerifyFileV2Input): Promise<FileVerificationV2>;
  /** @deprecated Use verifyFile({ file, options }). */
  verifyFile(file: FileLike, options?: VerifyFileV2Options): Promise<FileVerificationV2>;
  /** Verifies signatures embedded in a file using the supplied signer or key requirements. */
  verifyFile(inputOrFile: VerifyFileV2Input | FileLike, options: VerifyFileV2Options = {}): Promise<FileVerificationV2> {
    if (hasField(inputOrFile, "file")) {
      const args = inputOrFile as unknown as VerifyFileV2Input;
      return MajikSignatureEmbedV2.verifyFile(args.file, args.options ?? {});
    }
    return MajikSignatureEmbedV2.verifyFile(inputOrFile, options);
  }

  /** Verify file bytes against a separately supplied V2 envelope. */
  verifyFileDetached(input: VerifyFileDetachedV2Input): Promise<FileVerificationV2>;
  /** @deprecated Use verifyFileDetached({ file, envelope, options }). */
  verifyFileDetached(file: FileLike, envelope: EnvelopeInputV2, options?: VerifyFileV2Options): Promise<FileVerificationV2>;
  /** Verifies file bytes against a separately supplied signature envelope. */
  verifyFileDetached(inputOrFile: VerifyFileDetachedV2Input | FileLike, envelope?: EnvelopeInputV2, options: VerifyFileV2Options = {}): Promise<FileVerificationV2> {
    if (hasField(inputOrFile, "file")) {
      const args = inputOrFile as unknown as VerifyFileDetachedV2Input;
      return MajikSignatureEmbedV2.verifyFileDetached(args.file, args.envelope, args.options ?? {});
    }
    if (!envelope) throw new TypeError("verifyFileDetached() requires an envelope");
    return MajikSignatureEmbedV2.verifyFileDetached(inputOrFile, envelope, options);
  }

  /** Verify chronological signer order for an embedded V2 file. */
  /** V1-named alias for detached signing-order verification. */
  verifyDetachedOrder(
    file: FileLike,
    envelope: EnvelopeInputV2,
    expectedOrder: readonly ExpectedSignerV2[],
    options: VerifyFileOrderV2Options = {},
  ): Promise<SignatureOrderResultV2> {
    return MajikSignatureEmbedV2.verifyDetachedOrder(file, envelope, expectedOrder, options);
  }

  /** V1-named alias for detached archive-assisted revision verification. */
  verifyDetachedRevisions(
    finalFile: FileLike,
    revisions: readonly FileLike[],
    envelope: EnvelopeInputV2,
    options: VerifyFileRevisionsV2Options = {},
  ): Promise<RevisionSetVerificationV2> {
    return MajikSignatureEmbedV2.verifyDetachedRevisions(finalFile, revisions, envelope, options);
  }

  /** Verifies the authenticated signing order for the protocol-specific file envelope. */
  verifyFileOrder(
    file: FileLike,
    expectedOrder: readonly ExpectedSignerV2[],
    options: VerifyFileOrderV2Options = {},
  ): Promise<SignatureOrderResultV2> {
    return MajikSignatureEmbedV2.verifyFileOrder(file, expectedOrder, options);
  }

  /** Verify chronological signer order against clean file bytes and a detached V2 envelope. */
  verifyFileDetachedOrder(
    file: FileLike,
    envelope: EnvelopeInputV2,
    expectedOrder: readonly ExpectedSignerV2[],
    options: VerifyFileOrderV2Options = {},
  ): Promise<SignatureOrderResultV2> {
    return MajikSignatureEmbedV2.verifyDetachedOrder(
      file,
      envelope,
      expectedOrder,
      options,
    );
  }

  /** Verify every V2 revision against supplied archived bytes and the embedded envelope. */
  verifyFileRevisions(
    finalFile: FileLike,
    revisions: readonly FileLike[],
    options: VerifyFileRevisionsV2Options = {},
  ): Promise<RevisionSetVerificationV2> {
    return MajikSignatureEmbedV2.verifyFileRevisions(finalFile, revisions, options);
  }

  /** Verify every archived V2 revision against clean bytes and a detached envelope. */
  verifyFileRevisionsDetached(
    finalFile: FileLike,
    revisions: readonly FileLike[],
    envelope: EnvelopeInputV2,
    options: VerifyFileRevisionsV2Options = {},
  ): Promise<RevisionSetVerificationV2> {
    return MajikSignatureEmbedV2.verifyDetachedRevisions(
      finalFile,
      revisions,
      envelope,
      options,
    );
  }

  /** Verify the latest embedded V2 revision and all historical signature commitments. */
  verifyFileChain(
    file: FileLike,
    options: VerifyFileV2Options = {},
  ): Promise<FileChainVerificationV2> {
    return MajikSignatureEmbedV2.verifyFileChain(file, options);
  }

  /** Verify a clean file and detached V2 envelope using Tier-1 chain semantics. */
  verifyDetachedChain(
    file: FileLike,
    envelope: EnvelopeInputV2,
    options: VerifyFileV2Options = {},
  ): Promise<FileChainVerificationV2> {
    return MajikSignatureEmbedV2.verifyDetachedChain(file, envelope, options);
  }

  /** V1-named alias for detached V2 Tier-1 chain verification. */
  verifyFileDetachedChain(
    file: FileLike,
    envelope: EnvelopeInputV2,
    options: VerifyFileV2Options = {},
  ): Promise<FileChainVerificationV2> {
    return MajikSignatureEmbedV2.verifyFileDetachedChain(file, envelope, options);
  }

  /** Normalize MajikKey and V2 signer descriptors into the expected-order model. */
  normalizeExpectedOrder(
    expectedOrder: readonly (MajikKey | ExpectedSignerV2)[],
  ): ExpectedSignerV2[] {
    return MajikSignatureEmbedV2.normalizeExpectedOrder(expectedOrder);
  }

  /** Verifies the record's signed digest without requiring the original content bytes. */
  verifyDigest(
    expectedContentHash: import("../../core/hash/index.js").MajikHash | import("../../core/hash/index.js").MajikHashJSON,
    signature: MajikSignatureRecordV2 | MajikSignatureV2JSON,
    expectedSigner: ExpectedSignerV2,
    options: VerifyOptionsV2 = {},
  ) {
    return MajikSignatureRecordV2.verifyDigest(
      expectedContentHash,
      signature,
      expectedSigner,
      options,
    );
  }

  /** Verifies content against a record using public keys from the supplied Majik Key. */
  verifyWithKey(
    content: Uint8Array | string,
    signature: MajikSignatureRecordV2 | MajikSignatureV2JSON,
    key: MajikKey,
    options: VerifyOptionsV2 = {},
  ): Promise<VerificationResultV2> {
    const record = signature instanceof MajikSignatureRecordV2
      ? signature
      : MajikSignatureRecordV2.fromJSON(signature);
    const expected = MajikSignatureEmbedV2.expectedSignerFromKey(
      key,
      record.algorithms,
    );
    return MajikSignatureRecordV2.verify(content, record, expected, options);
  }

  /** Extracts the protocol-specific signature envelope from a supported file. */
  extractFrom(
    file: FileLike,
    options: { mimeType?: string; forceFallback?: boolean } = {},
  ): Promise<MajikSignatureRecordV2[]> {
    return MajikSignatureEmbedV2.extractFrom(file, options);
  }

  /** Removes embedded signature metadata and returns the underlying file content. */
  stripFrom(
    file: FileLike,
    options: { mimeType?: string; forceFallback?: boolean } = {},
  ): Promise<Blob> {
    return MajikSignatureEmbedV2.stripFrom(file, options);
  }

  /** Reports whether a supported file contains an embedded signature envelope. */
  isSigned(
    file: FileLike,
    options: { mimeType?: string; forceFallback?: boolean } = {},
  ): Promise<boolean> {
    return MajikSignatureEmbedV2.isSigned(file, options);
  }

  /** Reports whether a supported file contains signature metadata. */
  hasSignature(
    file: FileLike,
    options: { mimeType?: string; forceFallback?: boolean } = {},
  ): Promise<boolean> {
    return MajikSignatureEmbedV2.hasSignature(file, options);
  }

  /** Returns the allowed signer identities recorded in the envelope. */
  getAllowlist(
    file: FileLike,
    options: { mimeType?: string; forceFallback?: boolean } = {},
  ): Promise<ExpectedSignerV2[] | null> {
    return MajikSignatureEmbedV2.getAllowlist(file, options);
  }

  /** Returns expected signers and their current signing status. */
  getSignatories(
    file: FileLike,
    options: { mimeType?: string; forceFallback?: boolean } = {},
    filter?: SignatoriesFilterV2,
  ): Promise<SignatoriesResultV2 | null> {
    return MajikSignatureEmbedV2.getSignatories(file, options, filter);
  }

  /** Returns the expected signers who have already signed the envelope. */
  getSignedSignatories(
    file: FileLike,
    options: { mimeType?: string; forceFallback?: boolean } = {},
  ): Promise<SignatoriesResultV2 | null> {
    return MajikSignatureEmbedV2.getSignedSignatories(file, options);
  }

  /** Returns the expected signers who have not yet signed the envelope. */
  getPendingSignatories(
    file: FileLike,
    options: { mimeType?: string; forceFallback?: boolean } = {},
  ): Promise<SignatoriesResultV2 | null> {
    return MajikSignatureEmbedV2.getPendingSignatories(file, options);
  }

  /** Returns all expected signers represented by the envelope. */
  getAllSignatories(
    file: FileLike,
    options: { mimeType?: string; forceFallback?: boolean } = {},
  ): Promise<SignatoriesResultV2 | null> {
    return MajikSignatureEmbedV2.getAllSignatories(file, options);
  }

  /** Returns the issuer or initial signer recorded in the envelope. */
  getIssuer(
    file: FileLike,
    options: { mimeType?: string; forceFallback?: boolean } = {},
  ): Promise<SignatoryInfoV2 | null> {
    return MajikSignatureEmbedV2.getIssuer(file, options);
  }

  /** Returns a compact summary of the envelope's signer and signature state. */
  getEnvelopeInfo(
    file: FileLike,
    options: { mimeType?: string; forceFallback?: boolean } = {},
  ): Promise<EnvelopeInfoV2 | null> {
    return MajikSignatureEmbedV2.getEnvelopeInfo(file, options);
  }

  /** Reports whether the envelope represents a multi-signature workflow. */
  isMultiSig(
    file: FileLike,
    options: { mimeType?: string; forceFallback?: boolean } = {},
  ): Promise<boolean> {
    return MajikSignatureEmbedV2.isMultiSig(file, options);
  }

  /** Checks whether the supplied signer may add a signature under the envelope's current policy. */
  canSign(
    file: FileLike,
    signer: MajikKey | ExpectedSignerV2,
    options: { mimeType?: string; forceFallback?: boolean } = {},
  ): Promise<{ permitted: boolean; reason?: string }> {
    return MajikSignatureEmbedV2.canSign(file, signer, options);
  }

  /** Applies the protocol-specific integrity seal to an envelope. */
  seal(
    file: FileLike,
    key: MajikKey,
    options: { timestamp?: string; mimeType?: string; forceFallback?: boolean; hashAlgorithm?: SignOptionsV2["hashAlgorithm"] } = {},
  ) {
    return MajikSignatureEmbedV2.seal(file, key, options);
  }

  /** Checks the integrity of the seal attached to an envelope. */
  verifySeal(
    file: FileLike,
    options: { mimeType?: string; forceFallback?: boolean } = {},
  ) {
    return MajikSignatureEmbedV2.verifySeal(file, options);
  }

  /** Returns the seal metadata without treating metadata inspection as a verification result. */
  getSealInfo(
    file: FileLike,
    options: { mimeType?: string; forceFallback?: boolean } = {},
  ): Promise<SealInfoV2 | null> {
    return MajikSignatureEmbedV2.getSealInfo(file, options);
  }

  /** Reports whether the envelope currently contains a seal. */
  isSealed(
    file: FileLike,
    options: { mimeType?: string; forceFallback?: boolean } = {},
  ): Promise<boolean> {
    return MajikSignatureEmbedV2.isSealed(file, options);
  }

  /** Builds the supported external-anchor memo for the supplied seal digest. */
  buildChainAnchorMemo(sealHash: string | import("../../core/hash/index.js").MajikHash | import("../../core/hash/index.js").MajikHashJSON): string {
    return MajikSignatureEmbedV2.buildChainAnchorMemo(sealHash);
  }

  /** Checks whether the envelope contains the seal data required by the external-anchor workflow. */
  canAnchor(
    file: FileLike,
    options: { mimeType?: string; forceFallback?: boolean } = {},
  ) {
    return MajikSignatureEmbedV2.canAnchor(file, options);
  }

  /** Embeds externally obtained chain-anchor evidence in the envelope; it does not submit a transaction. */
  registerChainAnchor(
    file: FileLike,
    anchor: ChainAnchorV2,
    options: { mimeType?: string; forceFallback?: boolean } = {},
  ) {
    return MajikSignatureEmbedV2.registerChainAnchor(file, anchor, options);
  }

  /** Returns the external chain-anchor records stored in the envelope. */
  getChainAnchors(
    file: FileLike,
    options: { mimeType?: string; forceFallback?: boolean } = {},
  ): Promise<ChainAnchorV2[]> {
    return MajikSignatureEmbedV2.getChainAnchors(file, options);
  }

  /** Returns identifiers for the registered file-format handlers. */
  listHandlers(): string[] {
    return MajikSignatureEmbedV2.listHandlers();
  }

  /** Extract and parse a V2 envelope without deciding whether its signers are trusted. */
  extractEnvelope(input: ProtocolFileInput<FileLike, { mimeType?: string; forceFallback?: boolean }>): ReturnType<typeof MajikSignatureEmbedV2.extractEnvelope>;
  /** @deprecated Use extractEnvelope({ file, options }). */
  extractEnvelope(file: FileLike, options?: { mimeType?: string; forceFallback?: boolean }): ReturnType<typeof MajikSignatureEmbedV2.extractEnvelope>;
  /** Parses and returns the protocol-specific envelope embedded in a file. */
  extractEnvelope(inputOrFile: ProtocolFileInput<FileLike, { mimeType?: string; forceFallback?: boolean }> | FileLike, options: { mimeType?: string; forceFallback?: boolean } = {}): ReturnType<typeof MajikSignatureEmbedV2.extractEnvelope> {
    if (hasField(inputOrFile, "file")) {
      const args = inputOrFile as unknown as ProtocolFileInput<FileLike, { mimeType?: string; forceFallback?: boolean }>;
      return MajikSignatureEmbedV2.extractEnvelope(args.file, args.options ?? {});
    }
    return MajikSignatureEmbedV2.extractEnvelope(inputOrFile, options);
  }

  /** Seal a V2 envelope's current integrity state; signature verification remains separate. */
  sealFile(input: ProtocolSealFileInput<FileLike, string, V2SealOptions>): Promise<V2SealResult>;
  /** @deprecated Use sealFile({ file, sealer, options }). */
  sealFile(file: FileLike, sealer: string, options?: V2SealOptions): Promise<V2SealResult>;
  /** Applies the protocol-specific envelope seal and returns the updated file bytes. */
  sealFile(inputOrFile: ProtocolSealFileInput<FileLike, string, V2SealOptions> | FileLike, sealer?: string, options: V2SealOptions = {}): Promise<V2SealResult> {
    if (hasField(inputOrFile, "file")) {
      const args = inputOrFile as unknown as ProtocolSealFileInput<FileLike, string, V2SealOptions>;
      return MajikSignatureEmbedV2.sealFile(args.file, args.sealer, args.options ?? {});
    }
    if (!sealer) throw new TypeError("sealFile() requires a sealer identity");
    return MajikSignatureEmbedV2.sealFile(inputOrFile, sealer, options);
  }

  /** Issue a V2 TSA token for the supplied digest request. */
  signTSA(input: ProtocolSignTSAInput<MajikTSARequestV2, { id: string; signerFingerprint: string }, SignTSAOptionsV2>): Promise<MajikTimestampV2>;
  /** @deprecated Use signTSA({ request, key, tsa, options }). */
  signTSA(request: MajikTSARequestV2, key: MajikKey, tsa: { id: string; signerFingerprint: string }, options?: SignTSAOptionsV2): Promise<MajikTimestampV2>;
  /** Creates a protocol-specific timestamp token for a validated timestamp request. */
  signTSA(inputOrRequest: ProtocolSignTSAInput<MajikTSARequestV2, { id: string; signerFingerprint: string }, SignTSAOptionsV2> | MajikTSARequestV2, key?: MajikKey, tsa?: { id: string; signerFingerprint: string }, options: SignTSAOptionsV2 = {}): Promise<MajikTimestampV2> {
    if (hasField(inputOrRequest, "request")) {
      const args = inputOrRequest as unknown as ProtocolSignTSAInput<MajikTSARequestV2, { id: string; signerFingerprint: string }, SignTSAOptionsV2>;
      return MajikSignatureRecordV2.signTSA(args.request, args.key, args.tsa, args.options ?? {});
    }
    if (!key || !tsa) throw new TypeError("signTSA() requires a key and TSA identity");
    return MajikSignatureRecordV2.signTSA(inputOrRequest, key, tsa, options);
  }

  /** Create a detached V2 participant signature bound to the supplied session context. */
  signSessionFile(input: ProtocolSignSessionFileInput<FileLike, SessionFileSignOptionsV2>): ReturnType<typeof MajikSignatureSessionV2.signFile>;
  /** @deprecated Use signSessionFile({ file, key, options }). */
  signSessionFile(file: FileLike, key: MajikKey, options: SessionFileSignOptionsV2): ReturnType<typeof MajikSignatureSessionV2.signFile>;
  /** Signs a file with the protocol-specific SignRoom session context. */
  signSessionFile(inputOrFile: ProtocolSignSessionFileInput<FileLike, SessionFileSignOptionsV2> | FileLike, key?: MajikKey, options?: SessionFileSignOptionsV2) {
    if (hasField(inputOrFile, "file")) {
      const args = inputOrFile as unknown as ProtocolSignSessionFileInput<FileLike, SessionFileSignOptionsV2>;
      return MajikSignatureSessionV2.signFile(args.file, args.key, args.options);
    }
    if (!key || !options) throw new TypeError("signSessionFile() requires a key and options");
    return MajikSignatureSessionV2.signFile(inputOrFile, key, options);
  }

  /** Verify V2 session context, signer keys, policy, revisions, seal, and TSA requirements. */
  verifySessionFile(input: ProtocolVerifySessionFileInput<FileLike, EnvelopeInputV2, SessionFileVerifyOptionsV2>): Promise<SessionFileVerificationResultV2>;
  /** @deprecated Use verifySessionFile({ file, envelope, options }). */
  verifySessionFile(file: FileLike, envelope: EnvelopeInputV2, options: SessionFileVerifyOptionsV2): Promise<SessionFileVerificationResultV2>;
  /** Verifies a file together with its protocol-specific session context. */
  verifySessionFile(inputOrFile: ProtocolVerifySessionFileInput<FileLike, EnvelopeInputV2, SessionFileVerifyOptionsV2> | FileLike, envelope?: EnvelopeInputV2, options?: SessionFileVerifyOptionsV2): Promise<SessionFileVerificationResultV2> {
    if (hasField(inputOrFile, "file")) {
      const args = inputOrFile as unknown as ProtocolVerifySessionFileInput<FileLike, EnvelopeInputV2, SessionFileVerifyOptionsV2>;
      return MajikSignatureSessionV2.verifyFile(args.file, args.envelope, args.options);
    }
    if (!envelope || !options) throw new TypeError("verifySessionFile() requires an envelope and options");
    return MajikSignatureSessionV2.verifyFile(inputOrFile, envelope, options);
  }

  /** Create a V2 signature record through the handler's direct static convenience API. */
  static sign(content: Uint8Array | string, key: MajikKey, options: SignOptionsV2 = {}) {
    return MajikSignatureRecordV2.sign(content, key, options);
  }
  /** Direct static convenience for streaming V2 signing. */
  static signStream(source: StreamingByteSource, key: MajikKey, options: V2StreamSignOptions = {}) {
    return MajikSignatureRecordV2.signStream(source, key, options);
  }
  /** Direct static convenience for V2 verification with an expected signer. */
  static verify(content: Uint8Array | string, signature: MajikSignatureRecordV2 | MajikSignatureV2JSON, signer: ExpectedSignerV2, options: VerifyOptionsV2 = {}) {
    return MajikSignatureRecordV2.verify(content, signature, signer, options);
  }
  /** Direct static convenience for streaming V2 verification. */
  static verifyStream(source: StreamingByteSource, signature: MajikSignatureRecordV2 | MajikSignatureV2JSON, signer: ExpectedSignerV2, options: V2StreamVerifyOptions = {}) {
    return MajikSignatureRecordV2.verifyStream(source, signature, signer, options);
  }
  /** Verify the signed commitments in a V2 record without re-hashing file bytes. */
  static verifyCommitment(signature: MajikSignatureRecordV2 | MajikSignatureV2JSON, signer: ExpectedSignerV2, options: VerifyOptionsV2 = {}) {
    return MajikSignatureRecordV2.verifyCommitment(signature, signer, options);
  }
  /** Parse a V2 record from an untrusted JSON-compatible input. */
  static fromJSON(input: unknown) {
    return MajikSignatureRecordV2.fromJSON(input);
  }
  /** Convert a legacy V1 TSA token to its V2-compatible representation. */
  static fromLegacyTSA(input: MajikTimestamp) {
    return MajikSignatureRecordV2.fromLegacyTSA(input);
  }
  /** Build an expected V2 signer descriptor from a MajikKey. */
  static expectedSignerFromKey(key: MajikKey, algorithms?: readonly string[]) {
    return MajikSignatureEmbedV2.expectedSignerFromKey(key, algorithms);
  }
  /** Direct static convenience for embedded V2 file signing. */
  static signFile(file: FileLike, key: MajikKey, options: SignFileV2Options = {}) {
    return MajikSignatureEmbedV2.signFile(file, key, options);
  }
  /** Direct static convenience for detached V2 file signing. */
  static signFileDetached(file: FileLike, key: MajikKey, options: SignFileV2Options = {}) {
    return MajikSignatureEmbedV2.signFileDetached(file, key, options);
  }
  /** Direct static convenience for embedded V2 file verification. */
  /** Verify a V2 file using one trusted MajikKey. */
  static verifyFileWithKey(
    file: FileLike,
    key: MajikKey,
    options: Omit<VerifyFileV2Options, "expectedSigners" | "allowEmbeddedSigners"> = {},
  ) {
    return MajikSignatureEmbedV2.verifyWithKey(file, key, options);
  }

  /** Verify detached V2 file bytes using one trusted MajikKey. */
  static verifyFileDetachedWithKey(
    file: FileLike,
    envelope: EnvelopeInputV2,
    key: MajikKey,
    options: Omit<VerifyFileV2Options, "expectedSigners" | "allowEmbeddedSigners"> = {},
  ) {
    return MajikSignatureEmbedV2.verifyDetachedWithKey(file, envelope, key, options);
  }

  /** @deprecated Fixed Ed25519 + ML-DSA-87 public-key shape for V1 compatibility. */
  static publicKeysFromMajikKey(key: MajikKey): MajikSignerPublicKeys {
    return MajikSignatureRecordV2.publicKeysFromMajikKey(key);
  }

  /** Verifies signatures embedded in a file using the supplied signer or key requirements. */
  static verifyFile(file: FileLike, options: VerifyFileV2Options = {}) {
    return MajikSignatureEmbedV2.verifyFile(file, options);
  }
  /** Direct static convenience for detached V2 file verification. */
  static verifyFileDetached(file: FileLike, envelope: EnvelopeInputV2, options: VerifyFileV2Options = {}) {
    return MajikSignatureEmbedV2.verifyFileDetached(file, envelope, options);
  }
  /** Direct static convenience for embedded V2 signing-order verification. */
  /** V1-named alias for detached V2 signing-order verification. */
  static verifyDetachedOrder(
    file: FileLike,
    envelope: EnvelopeInputV2,
    expectedOrder: readonly ExpectedSignerV2[],
    options: VerifyFileOrderV2Options = {},
  ) {
    return MajikSignatureEmbedV2.verifyDetachedOrder(file, envelope, expectedOrder, options);
  }

  /** V1-named alias for detached V2 archive-assisted revision verification. */
  static verifyDetachedRevisions(
    finalFile: FileLike,
    revisions: readonly FileLike[],
    envelope: EnvelopeInputV2,
    options: VerifyFileRevisionsV2Options = {},
  ) {
    return MajikSignatureEmbedV2.verifyDetachedRevisions(finalFile, revisions, envelope, options);
  }

  /** Verifies the authenticated signing order for the protocol-specific file envelope. */
  static verifyFileOrder(
    file: FileLike,
    expectedOrder: readonly ExpectedSignerV2[],
    options: VerifyFileOrderV2Options = {},
  ) {
    return MajikSignatureEmbedV2.verifyFileOrder(file, expectedOrder, options);
  }
  /** Direct static convenience for detached V2 signing-order verification. */
  static verifyFileDetachedOrder(
    file: FileLike,
    envelope: EnvelopeInputV2,
    expectedOrder: readonly ExpectedSignerV2[],
    options: VerifyFileOrderV2Options = {},
  ) {
    return MajikSignatureEmbedV2.verifyDetachedOrder(file, envelope, expectedOrder, options);
  }
  /** Direct static convenience for archive-assisted embedded V2 revision verification. */
  static verifyFileRevisions(
    finalFile: FileLike,
    revisions: readonly FileLike[],
    options: VerifyFileRevisionsV2Options = {},
  ) {
    return MajikSignatureEmbedV2.verifyFileRevisions(finalFile, revisions, options);
  }
  /** Direct static convenience for archive-assisted detached V2 revision verification. */
  static verifyFileRevisionsDetached(
    finalFile: FileLike,
    revisions: readonly FileLike[],
    envelope: EnvelopeInputV2,
    options: VerifyFileRevisionsV2Options = {},
  ) {
    return MajikSignatureEmbedV2.verifyDetachedRevisions(finalFile, revisions, envelope, options);
  }

  /** Direct static convenience for V2 embedded Tier-1 revision-chain verification. */
  static verifyFileChain(file: FileLike, options: VerifyFileV2Options = {}) {
    return MajikSignatureEmbedV2.verifyFileChain(file, options);
  }
  /** Direct static convenience for detached V2 Tier-1 revision-chain verification. */
  static verifyDetachedChain(file: FileLike, envelope: EnvelopeInputV2, options: VerifyFileV2Options = {}) {
    return MajikSignatureEmbedV2.verifyDetachedChain(file, envelope, options);
  }
  /** V1-named static alias for detached V2 Tier-1 chain verification. */
  static verifyFileDetachedChain(file: FileLike, envelope: EnvelopeInputV2, options: VerifyFileV2Options = {}) {
    return MajikSignatureEmbedV2.verifyFileDetachedChain(file, envelope, options);
  }
  /** Normalizes the requested signing sequence into trusted V2 signer descriptors. */
  static normalizeExpectedOrder(expectedOrder: readonly (MajikKey | ExpectedSignerV2)[]) {
    return MajikSignatureEmbedV2.normalizeExpectedOrder(expectedOrder);
  }
  /** Verifies the record's signed digest without requiring the original content bytes. */
  static verifyDigest(
    expectedContentHash: import("../../core/hash/index.js").MajikHash | import("../../core/hash/index.js").MajikHashJSON,
    signature: MajikSignatureRecordV2 | MajikSignatureV2JSON,
    expectedSigner: ExpectedSignerV2,
    options: VerifyOptionsV2 = {},
  ) {
    return MajikSignatureRecordV2.verifyDigest(
      expectedContentHash,
      signature,
      expectedSigner,
      options,
    );
  }

  /** Verifies content against a record using public keys from the supplied Majik Key. */
  static verifyWithKey(
    content: Uint8Array | string,
    signature: MajikSignatureRecordV2 | MajikSignatureV2JSON,
    key: MajikKey,
    options: VerifyOptionsV2 = {},
  ) {
    const record = signature instanceof MajikSignatureRecordV2
      ? signature
      : MajikSignatureRecordV2.fromJSON(signature);
    const expected = MajikSignatureEmbedV2.expectedSignerFromKey(key, record.algorithms);
    return MajikSignatureRecordV2.verify(content, record, expected, options);
  }
  /** Extracts the protocol-specific signature envelope from a supported file. */
  static extractFrom(file: FileLike, options: { mimeType?: string; forceFallback?: boolean } = {}) {
    return MajikSignatureEmbedV2.extractFrom(file, options);
  }
  /** Removes embedded signature metadata and returns the underlying file content. */
  static stripFrom(file: FileLike, options: { mimeType?: string; forceFallback?: boolean } = {}) {
    return MajikSignatureEmbedV2.stripFrom(file, options);
  }
  /** Reports whether a supported file contains an embedded signature envelope. */
  static isSigned(file: FileLike, options: { mimeType?: string; forceFallback?: boolean } = {}) {
    return MajikSignatureEmbedV2.isSigned(file, options);
  }
  /** Reports whether a supported file contains signature metadata. */
  static hasSignature(file: FileLike, options: { mimeType?: string; forceFallback?: boolean } = {}) {
    return MajikSignatureEmbedV2.hasSignature(file, options);
  }
  /** Returns the allowed signer identities recorded in the envelope. */
  static getAllowlist(file: FileLike, options: { mimeType?: string; forceFallback?: boolean } = {}) {
    return MajikSignatureEmbedV2.getAllowlist(file, options);
  }
  /** Returns expected signers and their current signing status. */
  static getSignatories(file: FileLike, options: { mimeType?: string; forceFallback?: boolean } = {}, filter?: SignatoriesFilterV2) {
    return MajikSignatureEmbedV2.getSignatories(file, options, filter);
  }
  /** Returns the expected signers who have already signed the envelope. */
  static getSignedSignatories(file: FileLike, options: { mimeType?: string; forceFallback?: boolean } = {}) {
    return MajikSignatureEmbedV2.getSignedSignatories(file, options);
  }
  /** Returns the expected signers who have not yet signed the envelope. */
  static getPendingSignatories(file: FileLike, options: { mimeType?: string; forceFallback?: boolean } = {}) {
    return MajikSignatureEmbedV2.getPendingSignatories(file, options);
  }
  /** Returns all expected signers represented by the envelope. */
  static getAllSignatories(file: FileLike, options: { mimeType?: string; forceFallback?: boolean } = {}) {
    return MajikSignatureEmbedV2.getAllSignatories(file, options);
  }
  /** Returns the issuer or initial signer recorded in the envelope. */
  static getIssuer(file: FileLike, options: { mimeType?: string; forceFallback?: boolean } = {}) {
    return MajikSignatureEmbedV2.getIssuer(file, options);
  }
  /** Returns a compact summary of the envelope's signer and signature state. */
  static getEnvelopeInfo(file: FileLike, options: { mimeType?: string; forceFallback?: boolean } = {}) {
    return MajikSignatureEmbedV2.getEnvelopeInfo(file, options);
  }
  /** Reports whether the envelope represents a multi-signature workflow. */
  static isMultiSig(file: FileLike, options: { mimeType?: string; forceFallback?: boolean } = {}) {
    return MajikSignatureEmbedV2.isMultiSig(file, options);
  }
  /** Checks whether the supplied signer may add a signature under the envelope's current policy. */
  static canSign(file: FileLike, signer: MajikKey | ExpectedSignerV2, options: { mimeType?: string; forceFallback?: boolean } = {}) {
    return MajikSignatureEmbedV2.canSign(file, signer, options);
  }
  /** Applies the protocol-specific integrity seal to an envelope. */
  static seal(file: FileLike, key: MajikKey, options: { timestamp?: string; mimeType?: string; forceFallback?: boolean; hashAlgorithm?: SignOptionsV2["hashAlgorithm"] } = {}) {
    return MajikSignatureEmbedV2.seal(file, key, options);
  }
  /** Checks the integrity of the seal attached to an envelope. */
  static verifySeal(file: FileLike, options: { mimeType?: string; forceFallback?: boolean } = {}) {
    return MajikSignatureEmbedV2.verifySeal(file, options);
  }
  /** Returns the seal metadata without treating metadata inspection as a verification result. */
  static getSealInfo(file: FileLike, options: { mimeType?: string; forceFallback?: boolean } = {}) {
    return MajikSignatureEmbedV2.getSealInfo(file, options);
  }
  /** Reports whether the envelope currently contains a seal. */
  static isSealed(file: FileLike, options: { mimeType?: string; forceFallback?: boolean } = {}) {
    return MajikSignatureEmbedV2.isSealed(file, options);
  }
  /** Builds the supported external-anchor memo for the supplied seal digest. */
  static buildChainAnchorMemo(sealHash: string | import("../../core/hash/index.js").MajikHash | import("../../core/hash/index.js").MajikHashJSON) {
    return MajikSignatureEmbedV2.buildChainAnchorMemo(sealHash);
  }
  /** Checks whether the envelope contains the seal data required by the external-anchor workflow. */
  static canAnchor(file: FileLike, options: { mimeType?: string; forceFallback?: boolean } = {}) {
    return MajikSignatureEmbedV2.canAnchor(file, options);
  }
  /** Embeds externally obtained chain-anchor evidence in the envelope; it does not submit a transaction. */
  static registerChainAnchor(file: FileLike, anchor: ChainAnchorV2, options: { mimeType?: string; forceFallback?: boolean } = {}) {
    return MajikSignatureEmbedV2.registerChainAnchor(file, anchor, options);
  }
  /** Returns the external chain-anchor records stored in the envelope. */
  static getChainAnchors(file: FileLike, options: { mimeType?: string; forceFallback?: boolean } = {}) {
    return MajikSignatureEmbedV2.getChainAnchors(file, options);
  }
  /** Returns identifiers for the registered file-format handlers. */
  static listHandlers() {
    return MajikSignatureEmbedV2.listHandlers();
  }

  /** Direct static convenience for extracting a V2 envelope from a file. */
  static extractEnvelope(file: FileLike, options: { mimeType?: string; forceFallback?: boolean } = {}) {
    return MajikSignatureEmbedV2.extractEnvelope(file, options);
  }
  /** Direct static convenience for sealing a V2 file envelope. */
  static sealFile(file: FileLike, sealer: string, options: V2SealOptions = {}) {
    return MajikSignatureEmbedV2.sealFile(file, sealer, options);
  }
  /** Direct static convenience for V2 detached batch signing. */
  static signBatchDetached(files: BatchFileInputV2[], key: MajikKey, options: BatchSignOptionsV2 = {}) {
    return MajikSignatureBatchV2.signBatchDetached(files, key, options);
  }
  /** Direct static convenience for V2 streaming batch signing. */
  static signBatchDetachedStream(files: StreamingBatchFileInputV2[], key: MajikKey, options: BatchStreamingOptionsV2 = {}) {
    return MajikSignatureBatchV2.signBatchDetachedStream(files, key, options);
  }
  /** Direct static convenience for buffered V2 MJKSMAP verification. */
  static verifyFilesFromMjksMap(map: MajikSignatureMapV2, files: BatchVerifyInputV2[], options: BatchVerifyOptionsV2 = {}) {
    return MajikSignatureBatchV2.verifyFilesFromMjksMap(map, files, options);
  }
  /** Direct static convenience for streaming V2 MJKSMAP verification. */
  static verifyFilesFromMjksMapStream(map: MajikSignatureMapV2, files: StreamingBatchVerifyInputV2[], options: BatchStreamingVerifyOptionsV2 = {}) {
    return MajikSignatureBatchV2.verifyFilesFromMjksMapStream(map, files, options);
  }
  /** Direct static convenience for V2 MJKSMAP verification with a MajikKey. */
  static verifyFilesFromMjksMapWithKey(map: MajikSignatureMapV2, files: BatchVerifyInputV2[], key: MajikKey, options: Omit<BatchVerifyOptionsV2, "expectedSigners" | "expectedSignerId"> & { algorithms?: readonly string[] } = {}) {
    return MajikSignatureBatchV2.verifyFilesFromMjksMapWithKey(map, files, key, options);
  }
  /** Direct static convenience for a V2 batch verification summary. */
  static summarizeBatchVerification(results: readonly FileVerifyResultV2[]) {
    return MajikSignatureBatchV2.summarizeBatchVerification(results);
  }

  /** Direct static convenience for V2 TSA token issuance. */
  static signTSA(request: MajikTSARequestV2, key: MajikKey, tsa: { id: string; signerFingerprint: string }, options: SignTSAOptionsV2 = {}) {
    return MajikSignatureRecordV2.signTSA(request, key, tsa, options);
  }
  /** Direct static convenience for session-bound V2 file signing. */
  static signSessionFile(file: FileLike, key: MajikKey, options: SessionFileSignOptionsV2) {
    return MajikSignatureSessionV2.signFile(file, key, options);
  }
  /** Direct static convenience for session-bound V2 file verification. */
  static verifySessionFile(file: FileLike, envelope: EnvelopeInputV2, options: SessionFileVerifyOptionsV2) {
    return MajikSignatureSessionV2.verifyFile(file, envelope, options);
  }
}

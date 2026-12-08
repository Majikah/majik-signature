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
import { MajikSignatureRecordV2 } from "./majik-signature-v2.js";
import {
  MajikSignatureEmbedV2,
  type SignFileV2Options,
  type SignFileV2Result,
  type SignFileDetachedV2Result,
  type VerifyFileV2Options,
  type FileVerificationV2,
  type EnvelopeInputV2,
} from "./majik-embed-v2.js";
import { MajikSignatureEnvelopeV2 } from "./majik-signature-envelope-v2.js";
import { MajikSignatureMapV2 } from "./mjksmap-v2.js";
import { MajikSignatureSessionV2 } from "./session.js";
import type {
  ExpectedSignerV2,
  MajikSignatureV2JSON,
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
} from "./majik-signature-v2.js";
import type { FileLike, MajikTimestamp } from "../v1/types.js";

type V2StreamSignOptions = SignOptionsV2 & { streaming?: StreamingHashOptions };
type V2StreamVerifyOptions = VerifyOptionsV2 & { streaming?: StreamingHashOptions };
type V2SealOptions = {
  timestamp?: string;
  mimeType?: string;
  forceFallback?: boolean;
  hashAlgorithm?: SignOptionsV2["hashAlgorithm"];
};
type V2SealResult = Awaited<ReturnType<typeof MajikSignatureEmbedV2.sealFile>>;

export interface VerifyFileV2Input {
  file: FileLike;
  options?: VerifyFileV2Options;
}
export interface VerifyFileDetachedV2Input {
  file: FileLike;
  envelope: EnvelopeInputV2;
  options?: VerifyFileV2Options;
}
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

export class MajikSignatureV2 implements V2Contract {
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

  sign(input: ProtocolSignInput<SignOptionsV2>): Promise<MajikSignatureRecordV2>;
  /** @deprecated Use sign({ content, key, options }). */
  sign(content: Uint8Array | string, key: MajikKey, options?: SignOptionsV2): Promise<MajikSignatureRecordV2>;
  sign(inputOrContent: ProtocolSignInput<SignOptionsV2> | Uint8Array | string, key?: MajikKey, options: SignOptionsV2 = {}): Promise<MajikSignatureRecordV2> {
    if (hasField(inputOrContent, "content")) {
      const args = inputOrContent as unknown as ProtocolSignInput<SignOptionsV2>;
      return MajikSignatureRecordV2.sign(args.content, args.key, args.options ?? {});
    }
    if (!key) throw new TypeError("sign() requires a MajikKey");
    return MajikSignatureRecordV2.sign(inputOrContent, key, options);
  }

  signStream(input: ProtocolSignStreamInput<V2StreamSignOptions>): Promise<MajikSignatureRecordV2>;
  /** @deprecated Use signStream({ source, key, options }). */
  signStream(source: StreamingByteSource, key: MajikKey, options?: V2StreamSignOptions): Promise<MajikSignatureRecordV2>;
  signStream(inputOrSource: ProtocolSignStreamInput<V2StreamSignOptions> | StreamingByteSource, key?: MajikKey, options: V2StreamSignOptions = {}): Promise<MajikSignatureRecordV2> {
    if (hasField(inputOrSource, "source")) {
      const args = inputOrSource as unknown as ProtocolSignStreamInput<V2StreamSignOptions>;
      return MajikSignatureRecordV2.signStream(args.source, args.key, args.options ?? {});
    }
    if (!key) throw new TypeError("signStream() requires a MajikKey");
    return MajikSignatureRecordV2.signStream(inputOrSource, key, options);
  }

  verify(input: ProtocolVerifyInput<MajikSignatureRecordV2 | MajikSignatureV2JSON, ExpectedSignerV2, VerifyOptionsV2>): Promise<VerificationResultV2>;
  /** @deprecated Use verify({ content, signature, signer, options }). */
  verify(content: Uint8Array | string, signature: MajikSignatureRecordV2 | MajikSignatureV2JSON, signer: ExpectedSignerV2, options?: VerifyOptionsV2): Promise<VerificationResultV2>;
  verify(inputOrContent: ProtocolVerifyInput<MajikSignatureRecordV2 | MajikSignatureV2JSON, ExpectedSignerV2, VerifyOptionsV2> | Uint8Array | string, signature?: MajikSignatureRecordV2 | MajikSignatureV2JSON, signer?: ExpectedSignerV2, options: VerifyOptionsV2 = {}): Promise<VerificationResultV2> {
    if (hasField(inputOrContent, "content")) {
      const args = inputOrContent as unknown as ProtocolVerifyInput<MajikSignatureRecordV2 | MajikSignatureV2JSON, ExpectedSignerV2, VerifyOptionsV2>;
      return MajikSignatureRecordV2.verify(args.content, args.signature, args.signer, args.options ?? {});
    }
    if (!signature || !signer) throw new TypeError("verify() requires a signature and expected signer");
    return MajikSignatureRecordV2.verify(inputOrContent, signature, signer, options);
  }

  verifyStream(input: ProtocolVerifyStreamInput<MajikSignatureRecordV2 | MajikSignatureV2JSON, ExpectedSignerV2, V2StreamVerifyOptions>): Promise<VerificationResultV2>;
  /** @deprecated Use verifyStream({ source, signature, signer, options }). */
  verifyStream(source: StreamingByteSource, signature: MajikSignatureRecordV2 | MajikSignatureV2JSON, signer: ExpectedSignerV2, options?: V2StreamVerifyOptions): Promise<VerificationResultV2>;
  verifyStream(inputOrSource: ProtocolVerifyStreamInput<MajikSignatureRecordV2 | MajikSignatureV2JSON, ExpectedSignerV2, V2StreamVerifyOptions> | StreamingByteSource, signature?: MajikSignatureRecordV2 | MajikSignatureV2JSON, signer?: ExpectedSignerV2, options: V2StreamVerifyOptions = {}): Promise<VerificationResultV2> {
    if (hasField(inputOrSource, "source")) {
      const args = inputOrSource as unknown as ProtocolVerifyStreamInput<MajikSignatureRecordV2 | MajikSignatureV2JSON, ExpectedSignerV2, V2StreamVerifyOptions>;
      return MajikSignatureRecordV2.verifyStream(args.source, args.signature, args.signer, args.options ?? {});
    }
    if (!signature || !signer) throw new TypeError("verifyStream() requires a signature and expected signer");
    return MajikSignatureRecordV2.verifyStream(inputOrSource, signature, signer, options);
  }

  fromJSON(input: unknown): MajikSignatureRecordV2 {
    return MajikSignatureRecordV2.fromJSON(input);
  }

  expectedSignerFromKey(input: ProtocolExpectedSignerInput): ExpectedSignerV2;
  /** @deprecated Use expectedSignerFromKey({ key, algorithms }). */
  expectedSignerFromKey(key: MajikKey, algorithms?: readonly string[]): ExpectedSignerV2;
  expectedSignerFromKey(inputOrKey: ProtocolExpectedSignerInput | MajikKey, algorithms?: readonly string[]): ExpectedSignerV2 {
    const args = hasField(inputOrKey, "key")
      ? inputOrKey as unknown as ProtocolExpectedSignerInput
      : { key: inputOrKey as MajikKey, algorithms };
    return MajikSignatureEmbedV2.expectedSignerFromKey(args.key, args.algorithms);
  }

  signFile(input: ProtocolFileSignInput<FileLike, SignFileV2Options>): Promise<SignFileV2Result>;
  /** @deprecated Use signFile({ file, key, options }). */
  signFile(file: FileLike, key: MajikKey, options?: SignFileV2Options): Promise<SignFileV2Result>;
  signFile(inputOrFile: ProtocolFileSignInput<FileLike, SignFileV2Options> | FileLike, key?: MajikKey, options: SignFileV2Options = {}): Promise<SignFileV2Result> {
    if (hasField(inputOrFile, "file")) {
      const args = inputOrFile as unknown as ProtocolFileSignInput<FileLike, SignFileV2Options>;
      return MajikSignatureEmbedV2.signFile(args.file, args.key, args.options ?? {});
    }
    if (!key) throw new TypeError("signFile() requires a MajikKey");
    return MajikSignatureEmbedV2.signFile(inputOrFile, key, options);
  }

  signFileDetached(input: ProtocolFileDetachedSignInput<FileLike, SignFileV2Options>): Promise<SignFileDetachedV2Result>;
  /** @deprecated Use signFileDetached({ file, key, options }). */
  signFileDetached(file: FileLike, key: MajikKey, options?: SignFileV2Options): Promise<SignFileDetachedV2Result>;
  signFileDetached(inputOrFile: ProtocolFileDetachedSignInput<FileLike, SignFileV2Options> | FileLike, key?: MajikKey, options: SignFileV2Options = {}): Promise<SignFileDetachedV2Result> {
    if (hasField(inputOrFile, "file")) {
      const args = inputOrFile as unknown as ProtocolFileDetachedSignInput<FileLike, SignFileV2Options>;
      return MajikSignatureEmbedV2.signFileDetached(args.file, args.key, args.options ?? {});
    }
    if (!key) throw new TypeError("signFileDetached() requires a MajikKey");
    return MajikSignatureEmbedV2.signFileDetached(inputOrFile, key, options);
  }

  verifyFile(input: VerifyFileV2Input): Promise<FileVerificationV2>;
  /** @deprecated Use verifyFile({ file, options }). */
  verifyFile(file: FileLike, options?: VerifyFileV2Options): Promise<FileVerificationV2>;
  verifyFile(inputOrFile: VerifyFileV2Input | FileLike, options: VerifyFileV2Options = {}): Promise<FileVerificationV2> {
    if (hasField(inputOrFile, "file")) {
      const args = inputOrFile as unknown as VerifyFileV2Input;
      return MajikSignatureEmbedV2.verifyFile(args.file, args.options ?? {});
    }
    return MajikSignatureEmbedV2.verifyFile(inputOrFile, options);
  }

  verifyFileDetached(input: VerifyFileDetachedV2Input): Promise<FileVerificationV2>;
  /** @deprecated Use verifyFileDetached({ file, envelope, options }). */
  verifyFileDetached(file: FileLike, envelope: EnvelopeInputV2, options?: VerifyFileV2Options): Promise<FileVerificationV2>;
  verifyFileDetached(inputOrFile: VerifyFileDetachedV2Input | FileLike, envelope?: EnvelopeInputV2, options: VerifyFileV2Options = {}): Promise<FileVerificationV2> {
    if (hasField(inputOrFile, "file")) {
      const args = inputOrFile as unknown as VerifyFileDetachedV2Input;
      return MajikSignatureEmbedV2.verifyFileDetached(args.file, args.envelope, args.options ?? {});
    }
    if (!envelope) throw new TypeError("verifyFileDetached() requires an envelope");
    return MajikSignatureEmbedV2.verifyFileDetached(inputOrFile, envelope, options);
  }

  extractEnvelope(input: ProtocolFileInput<FileLike, { mimeType?: string; forceFallback?: boolean }>): ReturnType<typeof MajikSignatureEmbedV2.extractEnvelope>;
  /** @deprecated Use extractEnvelope({ file, options }). */
  extractEnvelope(file: FileLike, options?: { mimeType?: string; forceFallback?: boolean }): ReturnType<typeof MajikSignatureEmbedV2.extractEnvelope>;
  extractEnvelope(inputOrFile: ProtocolFileInput<FileLike, { mimeType?: string; forceFallback?: boolean }> | FileLike, options: { mimeType?: string; forceFallback?: boolean } = {}): ReturnType<typeof MajikSignatureEmbedV2.extractEnvelope> {
    if (hasField(inputOrFile, "file")) {
      const args = inputOrFile as unknown as ProtocolFileInput<FileLike, { mimeType?: string; forceFallback?: boolean }>;
      return MajikSignatureEmbedV2.extractEnvelope(args.file, args.options ?? {});
    }
    return MajikSignatureEmbedV2.extractEnvelope(inputOrFile, options);
  }

  sealFile(input: ProtocolSealFileInput<FileLike, string, V2SealOptions>): Promise<V2SealResult>;
  /** @deprecated Use sealFile({ file, sealer, options }). */
  sealFile(file: FileLike, sealer: string, options?: V2SealOptions): Promise<V2SealResult>;
  sealFile(inputOrFile: ProtocolSealFileInput<FileLike, string, V2SealOptions> | FileLike, sealer?: string, options: V2SealOptions = {}): Promise<V2SealResult> {
    if (hasField(inputOrFile, "file")) {
      const args = inputOrFile as unknown as ProtocolSealFileInput<FileLike, string, V2SealOptions>;
      return MajikSignatureEmbedV2.sealFile(args.file, args.sealer, args.options ?? {});
    }
    if (!sealer) throw new TypeError("sealFile() requires a sealer identity");
    return MajikSignatureEmbedV2.sealFile(inputOrFile, sealer, options);
  }

  signTSA(input: ProtocolSignTSAInput<MajikTSARequestV2, { id: string; signerFingerprint: string }, SignTSAOptionsV2>): Promise<MajikTimestampV2>;
  /** @deprecated Use signTSA({ request, key, tsa, options }). */
  signTSA(request: MajikTSARequestV2, key: MajikKey, tsa: { id: string; signerFingerprint: string }, options?: SignTSAOptionsV2): Promise<MajikTimestampV2>;
  signTSA(inputOrRequest: ProtocolSignTSAInput<MajikTSARequestV2, { id: string; signerFingerprint: string }, SignTSAOptionsV2> | MajikTSARequestV2, key?: MajikKey, tsa?: { id: string; signerFingerprint: string }, options: SignTSAOptionsV2 = {}): Promise<MajikTimestampV2> {
    if (hasField(inputOrRequest, "request")) {
      const args = inputOrRequest as unknown as ProtocolSignTSAInput<MajikTSARequestV2, { id: string; signerFingerprint: string }, SignTSAOptionsV2>;
      return MajikSignatureRecordV2.signTSA(args.request, args.key, args.tsa, args.options ?? {});
    }
    if (!key || !tsa) throw new TypeError("signTSA() requires a key and TSA identity");
    return MajikSignatureRecordV2.signTSA(inputOrRequest, key, tsa, options);
  }

  signSessionFile(input: ProtocolSignSessionFileInput<FileLike, SessionFileSignOptionsV2>): ReturnType<typeof MajikSignatureSessionV2.signFile>;
  /** @deprecated Use signSessionFile({ file, key, options }). */
  signSessionFile(file: FileLike, key: MajikKey, options: SessionFileSignOptionsV2): ReturnType<typeof MajikSignatureSessionV2.signFile>;
  signSessionFile(inputOrFile: ProtocolSignSessionFileInput<FileLike, SessionFileSignOptionsV2> | FileLike, key?: MajikKey, options?: SessionFileSignOptionsV2) {
    if (hasField(inputOrFile, "file")) {
      const args = inputOrFile as unknown as ProtocolSignSessionFileInput<FileLike, SessionFileSignOptionsV2>;
      return MajikSignatureSessionV2.signFile(args.file, args.key, args.options);
    }
    if (!key || !options) throw new TypeError("signSessionFile() requires a key and options");
    return MajikSignatureSessionV2.signFile(inputOrFile, key, options);
  }

  verifySessionFile(input: ProtocolVerifySessionFileInput<FileLike, EnvelopeInputV2, SessionFileVerifyOptionsV2>): Promise<SessionFileVerificationResultV2>;
  /** @deprecated Use verifySessionFile({ file, envelope, options }). */
  verifySessionFile(file: FileLike, envelope: EnvelopeInputV2, options: SessionFileVerifyOptionsV2): Promise<SessionFileVerificationResultV2>;
  verifySessionFile(inputOrFile: ProtocolVerifySessionFileInput<FileLike, EnvelopeInputV2, SessionFileVerifyOptionsV2> | FileLike, envelope?: EnvelopeInputV2, options?: SessionFileVerifyOptionsV2): Promise<SessionFileVerificationResultV2> {
    if (hasField(inputOrFile, "file")) {
      const args = inputOrFile as unknown as ProtocolVerifySessionFileInput<FileLike, EnvelopeInputV2, SessionFileVerifyOptionsV2>;
      return MajikSignatureSessionV2.verifyFile(args.file, args.envelope, args.options);
    }
    if (!envelope || !options) throw new TypeError("verifySessionFile() requires an envelope and options");
    return MajikSignatureSessionV2.verifyFile(inputOrFile, envelope, options);
  }

  /** Static conveniences keep the established direct V2 record API. */
  static sign(content: Uint8Array | string, key: MajikKey, options: SignOptionsV2 = {}) {
    return MajikSignatureRecordV2.sign(content, key, options);
  }
  static signStream(source: StreamingByteSource, key: MajikKey, options: V2StreamSignOptions = {}) {
    return MajikSignatureRecordV2.signStream(source, key, options);
  }
  static verify(content: Uint8Array | string, signature: MajikSignatureRecordV2 | MajikSignatureV2JSON, signer: ExpectedSignerV2, options: VerifyOptionsV2 = {}) {
    return MajikSignatureRecordV2.verify(content, signature, signer, options);
  }
  static verifyStream(source: StreamingByteSource, signature: MajikSignatureRecordV2 | MajikSignatureV2JSON, signer: ExpectedSignerV2, options: V2StreamVerifyOptions = {}) {
    return MajikSignatureRecordV2.verifyStream(source, signature, signer, options);
  }
  static verifyCommitment(signature: MajikSignatureRecordV2 | MajikSignatureV2JSON, signer: ExpectedSignerV2, options: VerifyOptionsV2 = {}) {
    return MajikSignatureRecordV2.verifyCommitment(signature, signer, options);
  }
  static fromJSON(input: unknown) {
    return MajikSignatureRecordV2.fromJSON(input);
  }
  static fromLegacyTSA(input: MajikTimestamp) {
    return MajikSignatureRecordV2.fromLegacyTSA(input);
  }
  static expectedSignerFromKey(key: MajikKey, algorithms?: readonly string[]) {
    return MajikSignatureEmbedV2.expectedSignerFromKey(key, algorithms);
  }
  static signFile(file: FileLike, key: MajikKey, options: SignFileV2Options = {}) {
    return MajikSignatureEmbedV2.signFile(file, key, options);
  }
  static signFileDetached(file: FileLike, key: MajikKey, options: SignFileV2Options = {}) {
    return MajikSignatureEmbedV2.signFileDetached(file, key, options);
  }
  static verifyFile(file: FileLike, options: VerifyFileV2Options = {}) {
    return MajikSignatureEmbedV2.verifyFile(file, options);
  }
  static verifyFileDetached(file: FileLike, envelope: EnvelopeInputV2, options: VerifyFileV2Options = {}) {
    return MajikSignatureEmbedV2.verifyFileDetached(file, envelope, options);
  }
  static extractEnvelope(file: FileLike, options: { mimeType?: string; forceFallback?: boolean } = {}) {
    return MajikSignatureEmbedV2.extractEnvelope(file, options);
  }
  static sealFile(file: FileLike, sealer: string, options: V2SealOptions = {}) {
    return MajikSignatureEmbedV2.sealFile(file, sealer, options);
  }
  static signTSA(request: MajikTSARequestV2, key: MajikKey, tsa: { id: string; signerFingerprint: string }, options: SignTSAOptionsV2 = {}) {
    return MajikSignatureRecordV2.signTSA(request, key, tsa, options);
  }
  static signSessionFile(file: FileLike, key: MajikKey, options: SessionFileSignOptionsV2) {
    return MajikSignatureSessionV2.signFile(file, key, options);
  }
  static verifySessionFile(file: FileLike, envelope: EnvelopeInputV2, options: SessionFileVerifyOptionsV2) {
    return MajikSignatureSessionV2.verifyFile(file, envelope, options);
  }
}

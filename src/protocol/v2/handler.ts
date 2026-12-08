/**
 * V2 protocol handler.
 *
 * The handler owns the stable V2 operation names. The underlying immutable
 * record model is MajikSignatureRecordV2 and remains an implementation detail
 * of this protocol package.
 */
import type { MajikKey } from "@majikah/majik-key";
import type { ProtocolHandler } from "../protocol-handler.js";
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
  [file: FileLike, options?: VerifyFileV2Options],
  [file: FileLike, envelope: EnvelopeInputV2, options?: VerifyFileV2Options],
  string,
  V2SealOptions,
  V2SealResult,
  MajikTSARequestV2,
  SignTSAOptionsV2,
  MajikTimestampV2
>;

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

  sign(content: Uint8Array | string, key: MajikKey, options: SignOptionsV2 = {}): Promise<MajikSignatureRecordV2> {
    return MajikSignatureRecordV2.sign(content, key, options);
  }

  signStream(source: StreamingByteSource, key: MajikKey, options: V2StreamSignOptions = {}): Promise<MajikSignatureRecordV2> {
    return MajikSignatureRecordV2.signStream(source, key, options);
  }

  verify(content: Uint8Array | string, signature: MajikSignatureRecordV2 | MajikSignatureV2JSON, signer: ExpectedSignerV2, options: VerifyOptionsV2 = {}): Promise<VerificationResultV2> {
    return MajikSignatureRecordV2.verify(content, signature, signer, options);
  }

  verifyStream(source: StreamingByteSource, signature: MajikSignatureRecordV2 | MajikSignatureV2JSON, signer: ExpectedSignerV2, options: V2StreamVerifyOptions = {}): Promise<VerificationResultV2> {
    return MajikSignatureRecordV2.verifyStream(source, signature, signer, options);
  }

  fromJSON(input: unknown): MajikSignatureRecordV2 {
    return MajikSignatureRecordV2.fromJSON(input);
  }

  expectedSignerFromKey(key: MajikKey, algorithms?: readonly string[]): ExpectedSignerV2 {
    return MajikSignatureEmbedV2.expectedSignerFromKey(key, algorithms);
  }

  signFile(file: FileLike, key: MajikKey, options: SignFileV2Options = {}): Promise<SignFileV2Result> {
    return MajikSignatureEmbedV2.signFile(file, key, options);
  }

  signFileDetached(file: FileLike, key: MajikKey, options: SignFileV2Options = {}): Promise<SignFileDetachedV2Result> {
    return MajikSignatureEmbedV2.signFileDetached(file, key, options);
  }

  verifyFile(file: FileLike, options: VerifyFileV2Options = {}): Promise<FileVerificationV2> {
    return MajikSignatureEmbedV2.verifyFile(file, options);
  }

  verifyFileDetached(file: FileLike, envelope: EnvelopeInputV2, options: VerifyFileV2Options = {}): Promise<FileVerificationV2> {
    return MajikSignatureEmbedV2.verifyFileDetached(file, envelope, options);
  }

  extractEnvelope(file: FileLike, options: { mimeType?: string; forceFallback?: boolean } = {}) {
    return MajikSignatureEmbedV2.extractEnvelope(file, options);
  }

  sealFile(file: FileLike, sealer: string, options: V2SealOptions = {}): Promise<V2SealResult> {
    return MajikSignatureEmbedV2.sealFile(file, sealer, options);
  }

  signTSA(
    request: MajikTSARequestV2,
    key: MajikKey,
    tsa: { id: string; signerFingerprint: string },
    options: SignTSAOptionsV2 = {},
  ): Promise<MajikTimestampV2> {
    return MajikSignatureRecordV2.signTSA(request, key, tsa, options);
  }

  signSessionFile(file: FileLike, key: MajikKey, options: SessionFileSignOptionsV2) {
    return MajikSignatureSessionV2.signFile(file, key, options);
  }

  verifySessionFile(
    file: FileLike,
    envelope: EnvelopeInputV2,
    options: SessionFileVerifyOptionsV2,
  ): Promise<SessionFileVerificationResultV2> {
    return MajikSignatureSessionV2.verifyFile(file, envelope, options);
  }

  /** Static conveniences retain the established V2 namespace API. */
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

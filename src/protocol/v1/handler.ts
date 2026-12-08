/**
 * V1 protocol handler.
 *
 * This adapter implements the typed protocol contract while preserving the
 * frozen V1 record and wire-format behavior. Object inputs are preferred;
 * positional overloads remain deprecated for compatibility.
 */
import type { MajikKey } from "@majikah/majik-key";
import type {
  ProtocolHandler,
  ProtocolSignInput,
  ProtocolSignStreamInput,
  ProtocolVerifyInput,
  ProtocolVerifyStreamInput,
  ProtocolExpectedSignerInput,
  ProtocolPublicKeysInput,
  ProtocolVerifyWithKeyInput,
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
import { MajikSignatureRecordV1 } from "./majik-signature-v1.js";
import { MajikSignatureEnvelope } from "../../core/envelope.js";
import { MajikSignatureMap } from "../../core/mjksmap.js";
import type {
  ExpectedSigner,
  EnvelopeInput,
  FileLike,
  MajikSignatureJSON,
  MajikSignerPublicKeys,
  SessionFileSignOptions,
  SessionFileVerifyOptions,
  SessionFileVerificationResult,
  MajikTimestamp,
  MajikTSARequest,
  SignOptions,
  VerificationResult,
} from "./types.js";

export interface V1FileSignOptions {
  contentType?: string;
  timestamp?: string;
  mimeType?: string;
  expectedSigners?: ExpectedSigner[];
  validUntil?: string;
  message?: string;
  priorSignedFile?: Blob;
}
export interface V1DetachedSignOptions {
  contentType?: string;
  timestamp?: string;
  mimeType?: string;
  expectedSigners?: ExpectedSigner[];
  validUntil?: string;
  existingEnvelope?: EnvelopeInput;
  tsa?: MajikTimestamp;
  priorFile?: FileLike;
  message?: string;
}
export interface V1VerifyFileOptions {
  expectedSignerId?: string;
  mimeType?: string;
  now?: Date;
}
export interface V1VerifyDetachedOptions {
  expectedSignerId?: string;
  mimeType?: string;
  now?: Date;
  requireCanonical?: boolean;
}
type V1FileSignResult = Awaited<ReturnType<typeof MajikSignatureRecordV1.signFile>>;
type V1FileDetachedSignResult = Awaited<ReturnType<typeof MajikSignatureRecordV1.signFileDetached>>;
type V1SealOptions = { mimeType?: string; timestamp?: string };
type V1SealResult = Awaited<ReturnType<typeof MajikSignatureRecordV1.seal>>;
type V1StreamSignOptions = SignOptions & { streaming?: StreamingHashOptions };
type V1StreamVerifyOptions = { now?: Date; streaming?: StreamingHashOptions };

export interface VerifyFileV1Input {
  file: FileLike;
  keyOrPublicKeys: MajikKey | MajikSignerPublicKeys;
  options?: V1VerifyFileOptions;
}
export interface VerifyFileDetachedV1Input {
  file: FileLike;
  envelope: EnvelopeInput;
  keyOrPublicKeys: MajikKey | MajikSignerPublicKeys;
  options?: V1VerifyDetachedOptions;
}
export interface SignSessionFileV1Input {
  file: FileLike;
  key: MajikKey;
  options: SessionFileSignOptions;
}
export interface VerifySessionFileV1Input {
  file: FileLike;
  envelope: EnvelopeInput;
  options: SessionFileVerifyOptions;
}

type V1Contract = ProtocolHandler<
  1,
  FileLike,
  MajikSignatureRecordV1,
  MajikSignatureRecordV1 | MajikSignatureJSON,
  MajikSignerPublicKeys,
  ExpectedSigner,
  SignOptions,
  V1StreamSignOptions,
  Date,
  V1StreamVerifyOptions,
  VerificationResult,
  V1FileSignOptions,
  V1DetachedSignOptions,
  V1FileSignResult,
  V1FileDetachedSignResult,
  VerificationResult[],
  VerifyFileV1Input,
  VerifyFileDetachedV1Input,
  MajikKey,
  V1SealOptions,
  V1SealResult,
  MajikTSARequest,
  { timestamp?: string },
  MajikTimestamp
>;

function hasField<T extends string>(value: unknown, field: T): value is Record<T, unknown> {
  return typeof value === "object" && value !== null && field in value;
}

export class MajikSignatureV1 implements V1Contract {
  readonly version = 1 as const;

  /** Frozen V1 record model and protocol-specific helpers. */
  static readonly Signature = MajikSignatureRecordV1;
  static readonly Envelope = MajikSignatureEnvelope;
  static readonly Map = MajikSignatureMap;
  readonly Signature = MajikSignatureRecordV1;
  readonly Envelope = MajikSignatureEnvelope;
  readonly Map = MajikSignatureMap;

  sign(input: ProtocolSignInput<SignOptions>): Promise<MajikSignatureRecordV1>;
  /** @deprecated Use sign({ content, key, options }). */
  sign(content: Uint8Array | string, key: MajikKey, options?: SignOptions): Promise<MajikSignatureRecordV1>;
  sign(inputOrContent: ProtocolSignInput<SignOptions> | Uint8Array | string, key?: MajikKey, options?: SignOptions): Promise<MajikSignatureRecordV1> {
    if (hasField(inputOrContent, "content")) {
      const args = inputOrContent as unknown as ProtocolSignInput<SignOptions>;
      return MajikSignatureRecordV1.sign(args.content, args.key, args.options);
    }
    if (!key) throw new TypeError("sign() requires a MajikKey");
    return MajikSignatureRecordV1.sign(inputOrContent, key, options);
  }

  signStream(input: ProtocolSignStreamInput<V1StreamSignOptions>): Promise<MajikSignatureRecordV1>;
  /** @deprecated Use signStream({ source, key, options }). */
  signStream(source: StreamingByteSource, key: MajikKey, options?: V1StreamSignOptions): Promise<MajikSignatureRecordV1>;
  signStream(inputOrSource: ProtocolSignStreamInput<V1StreamSignOptions> | StreamingByteSource, key?: MajikKey, options?: V1StreamSignOptions): Promise<MajikSignatureRecordV1> {
    if (hasField(inputOrSource, "source")) {
      const args = inputOrSource as unknown as ProtocolSignStreamInput<V1StreamSignOptions>;
      return MajikSignatureRecordV1.signStream(args.source, args.key, args.options);
    }
    if (!key) throw new TypeError("signStream() requires a MajikKey");
    return MajikSignatureRecordV1.signStream(inputOrSource, key, options);
  }

  verify(input: ProtocolVerifyInput<MajikSignatureRecordV1 | MajikSignatureJSON, MajikSignerPublicKeys, Date>): VerificationResult;
  /** @deprecated Use verify({ content, signature, signer, options }). */
  verify(content: Uint8Array | string, signature: MajikSignatureRecordV1 | MajikSignatureJSON, signer: MajikSignerPublicKeys, options?: Date): VerificationResult;
  verify(inputOrContent: ProtocolVerifyInput<MajikSignatureRecordV1 | MajikSignatureJSON, MajikSignerPublicKeys, Date> | Uint8Array | string, signature?: MajikSignatureRecordV1 | MajikSignatureJSON, signer?: MajikSignerPublicKeys, options?: Date): VerificationResult {
    if (hasField(inputOrContent, "content")) {
      const args = inputOrContent as unknown as ProtocolVerifyInput<MajikSignatureRecordV1 | MajikSignatureJSON, MajikSignerPublicKeys, Date>;
      return MajikSignatureRecordV1.verify(args.content, args.signature, args.signer, args.options);
    }
    if (!signature || !signer) throw new TypeError("verify() requires a signature and signer public keys");
    return MajikSignatureRecordV1.verify(inputOrContent, signature, signer, options);
  }

  verifyStream(input: ProtocolVerifyStreamInput<MajikSignatureRecordV1 | MajikSignatureJSON, MajikSignerPublicKeys, V1StreamVerifyOptions>): Promise<VerificationResult>;
  /** @deprecated Use verifyStream({ source, signature, signer, options }). */
  verifyStream(source: StreamingByteSource, signature: MajikSignatureRecordV1 | MajikSignatureJSON, signer: MajikSignerPublicKeys, options?: V1StreamVerifyOptions): Promise<VerificationResult>;
  verifyStream(inputOrSource: ProtocolVerifyStreamInput<MajikSignatureRecordV1 | MajikSignatureJSON, MajikSignerPublicKeys, V1StreamVerifyOptions> | StreamingByteSource, signature?: MajikSignatureRecordV1 | MajikSignatureJSON, signer?: MajikSignerPublicKeys, options?: V1StreamVerifyOptions): Promise<VerificationResult> {
    if (hasField(inputOrSource, "source")) {
      const args = inputOrSource as unknown as ProtocolVerifyStreamInput<MajikSignatureRecordV1 | MajikSignatureJSON, MajikSignerPublicKeys, V1StreamVerifyOptions>;
      return MajikSignatureRecordV1.verifyStream(args.source, args.signature, args.signer, args.options);
    }
    if (!signature || !signer) throw new TypeError("verifyStream() requires a signature and signer public keys");
    return MajikSignatureRecordV1.verifyStream(inputOrSource, signature, signer, options);
  }

  fromJSON(input: unknown): MajikSignatureRecordV1 {
    return MajikSignatureRecordV1.fromJSON(input as MajikSignatureJSON | string);
  }

  expectedSignerFromKey(input: ProtocolExpectedSignerInput): ExpectedSigner;
  /** @deprecated Use expectedSignerFromKey({ key }). */
  expectedSignerFromKey(key: MajikKey, algorithms?: readonly string[]): ExpectedSigner;
  expectedSignerFromKey(inputOrKey: ProtocolExpectedSignerInput | MajikKey, algorithms?: readonly string[]): ExpectedSigner {
    const args = hasField(inputOrKey, "key")
      ? inputOrKey as unknown as ProtocolExpectedSignerInput
      : { key: inputOrKey as MajikKey, algorithms };
    if (args.algorithms && args.algorithms.length > 0) {
      throw new TypeError("The fixed v1 protocol does not accept a configurable signature algorithm set");
    }
    return MajikSignatureRecordV1.expectedSignerFromKey(args.key);
  }

  publicKeysFromMajikKey(input: ProtocolPublicKeysInput): MajikSignerPublicKeys;
  /** @deprecated Use publicKeysFromMajikKey({ key }). */
  publicKeysFromMajikKey(key: MajikKey): MajikSignerPublicKeys;
  publicKeysFromMajikKey(inputOrKey: ProtocolPublicKeysInput | MajikKey): MajikSignerPublicKeys {
    const key = hasField(inputOrKey, "key")
      ? (inputOrKey as unknown as ProtocolPublicKeysInput).key
      : inputOrKey as MajikKey;
    return MajikSignatureRecordV1.publicKeysFromMajikKey(key);
  }

  verifyWithKey(input: ProtocolVerifyWithKeyInput<MajikSignatureRecordV1 | MajikSignatureJSON>): VerificationResult;
  /** @deprecated Use verifyWithKey({ content, signature, key }). */
  verifyWithKey(content: Uint8Array | string, signature: MajikSignatureRecordV1 | MajikSignatureJSON, key: MajikKey): VerificationResult;
  verifyWithKey(inputOrContent: ProtocolVerifyWithKeyInput<MajikSignatureRecordV1 | MajikSignatureJSON> | Uint8Array | string, signature?: MajikSignatureRecordV1 | MajikSignatureJSON, key?: MajikKey): VerificationResult {
    if (hasField(inputOrContent, "content")) {
      const args = inputOrContent as unknown as ProtocolVerifyWithKeyInput<MajikSignatureRecordV1 | MajikSignatureJSON>;
      return MajikSignatureRecordV1.verifyWithKey(args.content, args.signature, args.key);
    }
    if (!signature || !key) throw new TypeError("verifyWithKey() requires a signature and MajikKey");
    return MajikSignatureRecordV1.verifyWithKey(inputOrContent, signature, key);
  }

  signFile(input: ProtocolFileSignInput<FileLike, V1FileSignOptions>): Promise<V1FileSignResult>;
  /** @deprecated Use signFile({ file, key, options }). */
  signFile(file: FileLike, key: MajikKey, options?: V1FileSignOptions): Promise<V1FileSignResult>;
  signFile(inputOrFile: ProtocolFileSignInput<FileLike, V1FileSignOptions> | FileLike, key?: MajikKey, options?: V1FileSignOptions): Promise<V1FileSignResult> {
    if (hasField(inputOrFile, "file")) {
      const args = inputOrFile as unknown as ProtocolFileSignInput<FileLike, V1FileSignOptions>;
      return MajikSignatureRecordV1.signFile(args.file, args.key, args.options);
    }
    if (!key) throw new TypeError("signFile() requires a MajikKey");
    return MajikSignatureRecordV1.signFile(inputOrFile, key, options);
  }

  signFileDetached(input: ProtocolFileDetachedSignInput<FileLike, V1DetachedSignOptions>): Promise<V1FileDetachedSignResult>;
  /** @deprecated Use signFileDetached({ file, key, options }). */
  signFileDetached(file: FileLike, key: MajikKey, options?: V1DetachedSignOptions): Promise<V1FileDetachedSignResult>;
  signFileDetached(inputOrFile: ProtocolFileDetachedSignInput<FileLike, V1DetachedSignOptions> | FileLike, key?: MajikKey, options?: V1DetachedSignOptions): Promise<V1FileDetachedSignResult> {
    if (hasField(inputOrFile, "file")) {
      const args = inputOrFile as unknown as ProtocolFileDetachedSignInput<FileLike, V1DetachedSignOptions>;
      return MajikSignatureRecordV1.signFileDetached(args.file, args.key, args.options);
    }
    if (!key) throw new TypeError("signFileDetached() requires a MajikKey");
    return MajikSignatureRecordV1.signFileDetached(inputOrFile, key, options);
  }

  verifyFile(input: VerifyFileV1Input): Promise<VerificationResult[]>;
  /** @deprecated Use verifyFile({ file, keyOrPublicKeys, options }). */
  verifyFile(file: FileLike, keyOrPublicKeys: MajikKey | MajikSignerPublicKeys, options?: V1VerifyFileOptions): Promise<VerificationResult[]>;
  verifyFile(inputOrFile: VerifyFileV1Input | FileLike, keyOrPublicKeys?: MajikKey | MajikSignerPublicKeys, options?: V1VerifyFileOptions): Promise<VerificationResult[]> {
    if (hasField(inputOrFile, "file")) {
      const args = inputOrFile as unknown as VerifyFileV1Input;
      return MajikSignatureRecordV1.verifyFile(args.file, args.keyOrPublicKeys, args.options);
    }
    if (!keyOrPublicKeys) throw new TypeError("verifyFile() requires signer public keys or MajikKey");
    return MajikSignatureRecordV1.verifyFile(inputOrFile, keyOrPublicKeys, options);
  }

  verifyFileDetached(input: VerifyFileDetachedV1Input): Promise<VerificationResult[]>;
  /** @deprecated Use verifyFileDetached({ file, envelope, keyOrPublicKeys, options }). */
  verifyFileDetached(file: FileLike, envelope: EnvelopeInput, keyOrPublicKeys: MajikKey | MajikSignerPublicKeys, options?: V1VerifyDetachedOptions): Promise<VerificationResult[]>;
  verifyFileDetached(inputOrFile: VerifyFileDetachedV1Input | FileLike, envelope?: EnvelopeInput, keyOrPublicKeys?: MajikKey | MajikSignerPublicKeys, options?: V1VerifyDetachedOptions): Promise<VerificationResult[]> {
    if (hasField(inputOrFile, "file")) {
      const args = inputOrFile as unknown as VerifyFileDetachedV1Input;
      return MajikSignatureRecordV1.verifyFileDetached(args.file, args.envelope, args.keyOrPublicKeys, args.options);
    }
    if (!envelope || !keyOrPublicKeys) throw new TypeError("verifyFileDetached() requires an envelope and signer keys");
    return MajikSignatureRecordV1.verifyFileDetached(inputOrFile, envelope, keyOrPublicKeys, options);
  }

  sealFile(input: ProtocolSealFileInput<FileLike, MajikKey, V1SealOptions>): Promise<V1SealResult>;
  /** @deprecated Use sealFile({ file, sealer, options }). */
  sealFile(file: FileLike, sealer: MajikKey, options?: V1SealOptions): Promise<V1SealResult>;
  sealFile(inputOrFile: ProtocolSealFileInput<FileLike, MajikKey, V1SealOptions> | FileLike, sealer?: MajikKey, options?: V1SealOptions): Promise<V1SealResult> {
    if (hasField(inputOrFile, "file")) {
      const args = inputOrFile as unknown as ProtocolSealFileInput<FileLike, MajikKey, V1SealOptions>;
      return MajikSignatureRecordV1.seal(args.file, args.sealer, args.options);
    }
    if (!sealer) throw new TypeError("sealFile() requires a sealer MajikKey");
    return MajikSignatureRecordV1.seal(inputOrFile, sealer, options);
  }

  signSessionFile(input: ProtocolSignSessionFileInput<FileLike, SessionFileSignOptions>): ReturnType<typeof MajikSignatureRecordV1.signSessionFile>;
  /** @deprecated Use signSessionFile({ file, key, options }). */
  signSessionFile(file: FileLike, key: MajikKey, options: SessionFileSignOptions): ReturnType<typeof MajikSignatureRecordV1.signSessionFile>;
  signSessionFile(inputOrFile: ProtocolSignSessionFileInput<FileLike, SessionFileSignOptions> | FileLike, key?: MajikKey, options?: SessionFileSignOptions) {
    if (hasField(inputOrFile, "file")) {
      const args = inputOrFile as unknown as ProtocolSignSessionFileInput<FileLike, SessionFileSignOptions>;
      return MajikSignatureRecordV1.signSessionFile(args.file, args.key, args.options);
    }
    if (!key || !options) throw new TypeError("signSessionFile() requires a key and options");
    return MajikSignatureRecordV1.signSessionFile(inputOrFile, key, options);
  }

  verifySessionFile(input: ProtocolVerifySessionFileInput<FileLike, EnvelopeInput, SessionFileVerifyOptions>): Promise<SessionFileVerificationResult>;
  /** @deprecated Use verifySessionFile({ file, envelope, options }). */
  verifySessionFile(file: FileLike, envelope: EnvelopeInput, options: SessionFileVerifyOptions): Promise<SessionFileVerificationResult>;
  verifySessionFile(inputOrFile: ProtocolVerifySessionFileInput<FileLike, EnvelopeInput, SessionFileVerifyOptions> | FileLike, envelope?: EnvelopeInput, options?: SessionFileVerifyOptions): Promise<SessionFileVerificationResult> {
    if (hasField(inputOrFile, "file")) {
      const args = inputOrFile as unknown as ProtocolVerifySessionFileInput<FileLike, EnvelopeInput, SessionFileVerifyOptions>;
      return MajikSignatureRecordV1.verifySessionFile(args.file, args.envelope, args.options);
    }
    if (!envelope || !options) throw new TypeError("verifySessionFile() requires an envelope and options");
    return MajikSignatureRecordV1.verifySessionFile(inputOrFile, envelope, options);
  }

  signTSA(input: ProtocolSignTSAInput<MajikTSARequest, { id: string; signerFingerprint: string }, { timestamp?: string }>): Promise<MajikTimestamp>;
  /** @deprecated Use signTSA({ request, key, tsa, options }). */
  signTSA(request: MajikTSARequest, key: MajikKey, tsa: { id: string; signerFingerprint: string }, options?: { timestamp?: string }): Promise<MajikTimestamp>;
  signTSA(inputOrRequest: ProtocolSignTSAInput<MajikTSARequest, { id: string; signerFingerprint: string }, { timestamp?: string }> | MajikTSARequest, key?: MajikKey, tsa?: { id: string; signerFingerprint: string }, options?: { timestamp?: string }): Promise<MajikTimestamp> {
    if (hasField(inputOrRequest, "request")) {
      const args = inputOrRequest as unknown as ProtocolSignTSAInput<MajikTSARequest, { id: string; signerFingerprint: string }, { timestamp?: string }>;
      return MajikSignatureRecordV1.signTSA(args.request, args.key, args.tsa, args.options);
    }
    if (!key || !tsa) throw new TypeError("signTSA() requires a key and TSA identity");
    return MajikSignatureRecordV1.signTSA(inputOrRequest, key, tsa, options);
  }

  /** Extract legacy v1 signer records from an embedded file. */
  extractFrom(file: FileLike, options?: { mimeType?: string }): Promise<MajikSignatureRecordV1[]> {
    return MajikSignatureRecordV1.extractFrom(file, options);
  }

  /** Remove the legacy v1 envelope while preserving canonical source bytes. */
  stripFrom(file: FileLike, options?: { mimeType?: string }): Promise<Blob> {
    return MajikSignatureRecordV1.stripFrom(file, options);
  }

  /** Read the legacy v1 signer allowlist from an embedded file. */
  getAllowlist(file: FileLike, options?: { mimeType?: string }) {
    return MajikSignatureRecordV1.getAllowlist(file, options);
  }

  /** Read seal metadata from a legacy v1 embedded file. */
  getSealInfo(file: FileLike, options?: { mimeType?: string }) {
    return MajikSignatureRecordV1.getSealInfo(file, options);
  }

  /** Verify the legacy v1 seal independently of its signer signatures. */
  verifySeal(file: FileLike, options?: { mimeType?: string }) {
    return MajikSignatureRecordV1.verifySeal(file, options);
  }

  /** Read general legacy v1 envelope metadata without performing verification. */
  getEnvelopeInfo(file: FileLike, options?: { mimeType?: string }) {
    return MajikSignatureRecordV1.getEnvelopeInfo(file, options);
  }

  /** Structural signed-state check for the legacy v1 file format. */
  isSigned(file: FileLike, options?: { mimeType?: string }): Promise<boolean> {
    return MajikSignatureRecordV1.isSigned(file, options);
  }
}

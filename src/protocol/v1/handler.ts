import type { MajikSignatureProtocolFacadeContract } from "../../core/implementations/contracts/protocol-facade.contract.js";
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
} from "../../core/hash/streaming/types.js";
import { MajikSignatureRecordV1 } from "./signature.js";
import { MajikSignatureEnvelope } from "./envelope.js";
import { MajikSignatureMap } from "./mjksmap.js";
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

/** Options for creating a legacy V1 signature and embedding it in a file. */
export interface V1FileSignOptions {
  contentType?: string;
  timestamp?: string;
  mimeType?: string;
  expectedSigners?: ExpectedSigner[];
  validUntil?: string;
  message?: string;
  priorSignedFile?: Blob;
}
/** Options for creating a legacy V1 detached signature and envelope. */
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
/** Verification options for files containing a legacy V1 envelope. */
export interface V1VerifyFileOptions {
  expectedSignerId?: string;
  mimeType?: string;
  now?: Date;
}
/** Verification options for a legacy V1 detached envelope. */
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

/** Named input for verifying a file with the V1 protocol handler. */
export interface VerifyFileV1Input {
  file: FileLike;
  keyOrPublicKeys: MajikKey | MajikSignerPublicKeys;
  options?: V1VerifyFileOptions;
}
/** Named input for verifying file bytes against a detached V1 envelope. */
export interface VerifyFileDetachedV1Input {
  file: FileLike;
  envelope: EnvelopeInput;
  keyOrPublicKeys: MajikKey | MajikSignerPublicKeys;
  options?: V1VerifyDetachedOptions;
}
/** Named input for creating a legacy V1 session-bound file signature. */
export interface SignSessionFileV1Input {
  file: FileLike;
  key: MajikKey;
  options: SessionFileSignOptions;
}
/** Named input for verifying a legacy V1 session-bound file signature. */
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

/**
 * Explicit legacy V1 handler. It preserves the V1 record and canonical-payload
 * semantics for compatibility; use the root facade or V2 handler for new writes.
 */
export class MajikSignatureV1 implements V1Contract, MajikSignatureProtocolFacadeContract<1, typeof MajikSignatureRecordV1, typeof MajikSignatureEnvelope> {
  readonly version = 1 as const;

  /**
   * Frozen V1 record model and protocol-specific helpers.
   *
   * These exports are lazy because the V1 record, envelope, and handler modules
   * intentionally reference one another. Eager static/instance field
   * initializers can observe a partially initialized ES module binding when
   * the root facade constructs its handler during module evaluation.
   */
  static get Signature(): typeof MajikSignatureRecordV1 {
    return MajikSignatureRecordV1;
  }
  /** Returns the V1 envelope implementation class. */
  static get Envelope(): typeof MajikSignatureEnvelope {
    return MajikSignatureEnvelope;
  }
  /** Returns the V1 MJKSMAP implementation class. */
  static get Map(): typeof MajikSignatureMap {
    return MajikSignatureMap;
  }
  /** Returns the V1 signature-record implementation class. */
  get Signature(): typeof MajikSignatureRecordV1 {
    return MajikSignatureRecordV1;
  }
  /** Returns the V1 envelope implementation class. */
  get Envelope(): typeof MajikSignatureEnvelope {
    return MajikSignatureEnvelope;
  }
  /** Returns the V1 MJKSMAP implementation class. */
  get Map(): typeof MajikSignatureMap {
    return MajikSignatureMap;
  }

  /** Create a V1 record using the fixed legacy signing profile. */
  sign(input: ProtocolSignInput<SignOptions>): Promise<MajikSignatureRecordV1>;
  /** @deprecated Use sign({ content, key, options }). */
  sign(content: Uint8Array | string, key: MajikKey, options?: SignOptions): Promise<MajikSignatureRecordV1>;
  /** Creates a V1 or V2 signature record for the supplied content and unlocked key. */
  sign(inputOrContent: ProtocolSignInput<SignOptions> | Uint8Array | string, key?: MajikKey, options?: SignOptions): Promise<MajikSignatureRecordV1> {
    if (hasField(inputOrContent, "content")) {
      const args = inputOrContent as unknown as ProtocolSignInput<SignOptions>;
      return MajikSignatureRecordV1.sign(args.content, args.key, args.options);
    }
    if (!key) throw new TypeError("sign() requires a MajikKey");
    return MajikSignatureRecordV1.sign(inputOrContent, key, options);
  }

  /** Create a V1 record from a streaming source using the legacy content-hash profile. */
  signStream(input: ProtocolSignStreamInput<V1StreamSignOptions>): Promise<MajikSignatureRecordV1>;
  /** @deprecated Use signStream({ source, key, options }). */
  signStream(source: StreamingByteSource, key: MajikKey, options?: V1StreamSignOptions): Promise<MajikSignatureRecordV1>;
  /** Creates a V1 or V2 signature record from a streaming content source. */
  signStream(inputOrSource: ProtocolSignStreamInput<V1StreamSignOptions> | StreamingByteSource, key?: MajikKey, options?: V1StreamSignOptions): Promise<MajikSignatureRecordV1> {
    if (hasField(inputOrSource, "source")) {
      const args = inputOrSource as unknown as ProtocolSignStreamInput<V1StreamSignOptions>;
      return MajikSignatureRecordV1.signStream(args.source, args.key, args.options);
    }
    if (!key) throw new TypeError("signStream() requires a MajikKey");
    return MajikSignatureRecordV1.signStream(inputOrSource, key, options);
  }

  /** Verify V1 content synchronously against caller-supplied signer public keys. */
  verify(input: ProtocolVerifyInput<MajikSignatureRecordV1 | MajikSignatureJSON, MajikSignerPublicKeys, Date>): VerificationResult;
  /** @deprecated Use verify({ content, signature, signer, options }). */
  verify(content: Uint8Array | string, signature: MajikSignatureRecordV1 | MajikSignatureJSON, signer: MajikSignerPublicKeys, options?: Date): VerificationResult;
  /** Verifies content against a signature record using caller-supplied trusted signer keys. */
  verify(inputOrContent: ProtocolVerifyInput<MajikSignatureRecordV1 | MajikSignatureJSON, MajikSignerPublicKeys, Date> | Uint8Array | string, signature?: MajikSignatureRecordV1 | MajikSignatureJSON, signer?: MajikSignerPublicKeys, options?: Date): VerificationResult {
    if (hasField(inputOrContent, "content")) {
      const args = inputOrContent as unknown as ProtocolVerifyInput<MajikSignatureRecordV1 | MajikSignatureJSON, MajikSignerPublicKeys, Date>;
      return MajikSignatureRecordV1.verify(args.content, args.signature, args.signer, args.options);
    }
    if (!signature || !signer) throw new TypeError("verify() requires a signature and signer public keys");
    return MajikSignatureRecordV1.verify(inputOrContent, signature, signer, options);
  }

  /** Verify V1 content supplied as a streaming byte source. */
  verifyStream(input: ProtocolVerifyStreamInput<MajikSignatureRecordV1 | MajikSignatureJSON, MajikSignerPublicKeys, V1StreamVerifyOptions>): Promise<VerificationResult>;
  /** @deprecated Use verifyStream({ source, signature, signer, options }). */
  verifyStream(source: StreamingByteSource, signature: MajikSignatureRecordV1 | MajikSignatureJSON, signer: MajikSignerPublicKeys, options?: V1StreamVerifyOptions): Promise<VerificationResult>;
  /** Verifies a signature record against a streaming content source without buffering the full content. */
  verifyStream(inputOrSource: ProtocolVerifyStreamInput<MajikSignatureRecordV1 | MajikSignatureJSON, MajikSignerPublicKeys, V1StreamVerifyOptions> | StreamingByteSource, signature?: MajikSignatureRecordV1 | MajikSignatureJSON, signer?: MajikSignerPublicKeys, options?: V1StreamVerifyOptions): Promise<VerificationResult> {
    if (hasField(inputOrSource, "source")) {
      const args = inputOrSource as unknown as ProtocolVerifyStreamInput<MajikSignatureRecordV1 | MajikSignatureJSON, MajikSignerPublicKeys, V1StreamVerifyOptions>;
      return MajikSignatureRecordV1.verifyStream(args.source, args.signature, args.signer, args.options);
    }
    if (!signature || !signer) throw new TypeError("verifyStream() requires a signature and signer public keys");
    return MajikSignatureRecordV1.verifyStream(inputOrSource, signature, signer, options);
  }

  /** Parse and validate a V1 signature record; this handler does not dispatch to V2. */
  fromJSON(input: unknown): MajikSignatureRecordV1 {
    return MajikSignatureRecordV1.fromJSON(input as MajikSignatureJSON | string);
  }

  /** Build the V1 expected-signer descriptor from a MajikKey. */
  expectedSignerFromKey(input: ProtocolExpectedSignerInput): ExpectedSigner;
  /** @deprecated Use expectedSignerFromKey({ key }). */
  expectedSignerFromKey(key: MajikKey, algorithms?: readonly string[]): ExpectedSigner;
  /** Builds the expected-signer descriptor for this protocol using public keys from the supplied Majik Key. */
  expectedSignerFromKey(inputOrKey: ProtocolExpectedSignerInput | MajikKey, algorithms?: readonly string[]): ExpectedSigner {
    const args = hasField(inputOrKey, "key")
      ? inputOrKey as unknown as ProtocolExpectedSignerInput
      : { key: inputOrKey as MajikKey, algorithms };
    if (args.algorithms && args.algorithms.length > 0) {
      throw new TypeError("The fixed v1 protocol does not accept a configurable signature algorithm set");
    }
    return MajikSignatureRecordV1.expectedSignerFromKey(args.key);
  }

  /** Extract the legacy V1 signer public-key shape from a MajikKey. */
  publicKeysFromMajikKey(input: ProtocolPublicKeysInput): MajikSignerPublicKeys;
  /** @deprecated Use publicKeysFromMajikKey({ key }). */
  publicKeysFromMajikKey(key: MajikKey): MajikSignerPublicKeys;
  /** Returns the V1 public-key structure derived from the supplied Majik Key. */
  publicKeysFromMajikKey(inputOrKey: ProtocolPublicKeysInput | MajikKey): MajikSignerPublicKeys {
    const key = hasField(inputOrKey, "key")
      ? (inputOrKey as unknown as ProtocolPublicKeysInput).key
      : inputOrKey as MajikKey;
    return MajikSignatureRecordV1.publicKeysFromMajikKey(key);
  }

  /** Verify a V1 record using public keys derived from the supplied MajikKey. */
  verifyWithKey(input: ProtocolVerifyWithKeyInput<MajikSignatureRecordV1 | MajikSignatureJSON>): VerificationResult;
  /** @deprecated Use verifyWithKey({ content, signature, key }). */
  verifyWithKey(content: Uint8Array | string, signature: MajikSignatureRecordV1 | MajikSignatureJSON, key: MajikKey): VerificationResult;
  /** Verifies content against a record using public keys from the supplied Majik Key. */
  verifyWithKey(inputOrContent: ProtocolVerifyWithKeyInput<MajikSignatureRecordV1 | MajikSignatureJSON> | Uint8Array | string, signature?: MajikSignatureRecordV1 | MajikSignatureJSON, key?: MajikKey): VerificationResult {
    if (hasField(inputOrContent, "content")) {
      const args = inputOrContent as unknown as ProtocolVerifyWithKeyInput<MajikSignatureRecordV1 | MajikSignatureJSON>;
      return MajikSignatureRecordV1.verifyWithKey(args.content, args.signature, args.key);
    }
    if (!signature || !key) throw new TypeError("verifyWithKey() requires a signature and MajikKey");
    return MajikSignatureRecordV1.verifyWithKey(inputOrContent, signature, key);
  }

  /** Sign a file and embed a V1 envelope. Retained for legacy write compatibility. */
  signFile(input: ProtocolFileSignInput<FileLike, V1FileSignOptions>): Promise<V1FileSignResult>;
  /** @deprecated Use signFile({ file, key, options }). */
  signFile(file: FileLike, key: MajikKey, options?: V1FileSignOptions): Promise<V1FileSignResult>;
  /** Signs a file and embeds the protocol-specific signature envelope when the format handler supports it. */
  signFile(inputOrFile: ProtocolFileSignInput<FileLike, V1FileSignOptions> | FileLike, key?: MajikKey, options?: V1FileSignOptions): Promise<V1FileSignResult> {
    if (hasField(inputOrFile, "file")) {
      const args = inputOrFile as unknown as ProtocolFileSignInput<FileLike, V1FileSignOptions>;
      return MajikSignatureRecordV1.signFile(args.file, args.key, args.options);
    }
    if (!key) throw new TypeError("signFile() requires a MajikKey");
    return MajikSignatureRecordV1.signFile(inputOrFile, key, options);
  }

  /** Create a detached V1 envelope while returning the clean file bytes. */
  signFileDetached(input: ProtocolFileDetachedSignInput<FileLike, V1DetachedSignOptions>): Promise<V1FileDetachedSignResult>;
  /** @deprecated Use signFileDetached({ file, key, options }). */
  signFileDetached(file: FileLike, key: MajikKey, options?: V1DetachedSignOptions): Promise<V1FileDetachedSignResult>;
  /** Signs a file without embedding the signature and returns a detached envelope. */
  signFileDetached(inputOrFile: ProtocolFileDetachedSignInput<FileLike, V1DetachedSignOptions> | FileLike, key?: MajikKey, options?: V1DetachedSignOptions): Promise<V1FileDetachedSignResult> {
    if (hasField(inputOrFile, "file")) {
      const args = inputOrFile as unknown as ProtocolFileDetachedSignInput<FileLike, V1DetachedSignOptions>;
      return MajikSignatureRecordV1.signFileDetached(args.file, args.key, args.options);
    }
    if (!key) throw new TypeError("signFileDetached() requires a MajikKey");
    return MajikSignatureRecordV1.signFileDetached(inputOrFile, key, options);
  }

  /** Extract and verify all V1 signatures embedded in a file. */
  verifyFile(input: VerifyFileV1Input): Promise<VerificationResult[]>;
  /** @deprecated Use verifyFile({ file, keyOrPublicKeys, options }). */
  verifyFile(file: FileLike, keyOrPublicKeys: MajikKey | MajikSignerPublicKeys, options?: V1VerifyFileOptions): Promise<VerificationResult[]>;
  /** Verifies signatures embedded in a file using the supplied signer or key requirements. */
  verifyFile(inputOrFile: VerifyFileV1Input | FileLike, keyOrPublicKeys?: MajikKey | MajikSignerPublicKeys, options?: V1VerifyFileOptions): Promise<VerificationResult[]> {
    if (hasField(inputOrFile, "file")) {
      const args = inputOrFile as unknown as VerifyFileV1Input;
      return MajikSignatureRecordV1.verifyFile(args.file, args.keyOrPublicKeys, args.options);
    }
    if (!keyOrPublicKeys) throw new TypeError("verifyFile() requires signer public keys or MajikKey");
    return MajikSignatureRecordV1.verifyFile(inputOrFile, keyOrPublicKeys, options);
  }

  /** Verify file bytes against a detached V1 envelope. */
  verifyFileDetached(input: VerifyFileDetachedV1Input): Promise<VerificationResult[]>;
  /** @deprecated Use verifyFileDetached({ file, envelope, keyOrPublicKeys, options }). */
  verifyFileDetached(file: FileLike, envelope: EnvelopeInput, keyOrPublicKeys: MajikKey | MajikSignerPublicKeys, options?: V1VerifyDetachedOptions): Promise<VerificationResult[]>;
  /** Verifies file bytes against a separately supplied signature envelope. */
  verifyFileDetached(inputOrFile: VerifyFileDetachedV1Input | FileLike, envelope?: EnvelopeInput, keyOrPublicKeys?: MajikKey | MajikSignerPublicKeys, options?: V1VerifyDetachedOptions): Promise<VerificationResult[]> {
    if (hasField(inputOrFile, "file")) {
      const args = inputOrFile as unknown as VerifyFileDetachedV1Input;
      return MajikSignatureRecordV1.verifyFileDetached(args.file, args.envelope, args.keyOrPublicKeys, args.options);
    }
    if (!envelope || !keyOrPublicKeys) throw new TypeError("verifyFileDetached() requires an envelope and signer keys");
    return MajikSignatureRecordV1.verifyFileDetached(inputOrFile, envelope, keyOrPublicKeys, options);
  }

  /** Apply the legacy V1 envelope seal to a file. */
  sealFile(input: ProtocolSealFileInput<FileLike, MajikKey, V1SealOptions>): Promise<V1SealResult>;
  /** @deprecated Use sealFile({ file, sealer, options }). */
  sealFile(file: FileLike, sealer: MajikKey, options?: V1SealOptions): Promise<V1SealResult>;
  /** Applies the protocol-specific envelope seal and returns the updated file bytes. */
  sealFile(inputOrFile: ProtocolSealFileInput<FileLike, MajikKey, V1SealOptions> | FileLike, sealer?: MajikKey, options?: V1SealOptions): Promise<V1SealResult> {
    if (hasField(inputOrFile, "file")) {
      const args = inputOrFile as unknown as ProtocolSealFileInput<FileLike, MajikKey, V1SealOptions>;
      return MajikSignatureRecordV1.seal(args.file, args.sealer, args.options);
    }
    if (!sealer) throw new TypeError("sealFile() requires a sealer MajikKey");
    return MajikSignatureRecordV1.seal(inputOrFile, sealer, options);
  }

  /** Create a legacy V1 session-bound detached file signature. */
  signSessionFile(input: ProtocolSignSessionFileInput<FileLike, SessionFileSignOptions>): ReturnType<typeof MajikSignatureRecordV1.signSessionFile>;
  /** @deprecated Use signSessionFile({ file, key, options }). */
  signSessionFile(file: FileLike, key: MajikKey, options: SessionFileSignOptions): ReturnType<typeof MajikSignatureRecordV1.signSessionFile>;
  /** Signs a file with the protocol-specific SignRoom session context. */
  signSessionFile(inputOrFile: ProtocolSignSessionFileInput<FileLike, SessionFileSignOptions> | FileLike, key?: MajikKey, options?: SessionFileSignOptions) {
    if (hasField(inputOrFile, "file")) {
      const args = inputOrFile as unknown as ProtocolSignSessionFileInput<FileLike, SessionFileSignOptions>;
      return MajikSignatureRecordV1.signSessionFile(args.file, args.key, args.options);
    }
    if (!key || !options) throw new TypeError("signSessionFile() requires a key and options");
    return MajikSignatureRecordV1.signSessionFile(inputOrFile, key, options);
  }

  /** Verify a legacy V1 session-bound file and its envelope. */
  verifySessionFile(input: ProtocolVerifySessionFileInput<FileLike, EnvelopeInput, SessionFileVerifyOptions>): Promise<SessionFileVerificationResult>;
  /** @deprecated Use verifySessionFile({ file, envelope, options }). */
  verifySessionFile(file: FileLike, envelope: EnvelopeInput, options: SessionFileVerifyOptions): Promise<SessionFileVerificationResult>;
  /** Verifies a file together with its protocol-specific session context. */
  verifySessionFile(inputOrFile: ProtocolVerifySessionFileInput<FileLike, EnvelopeInput, SessionFileVerifyOptions> | FileLike, envelope?: EnvelopeInput, options?: SessionFileVerifyOptions): Promise<SessionFileVerificationResult> {
    if (hasField(inputOrFile, "file")) {
      const args = inputOrFile as unknown as ProtocolVerifySessionFileInput<FileLike, EnvelopeInput, SessionFileVerifyOptions>;
      return MajikSignatureRecordV1.verifySessionFile(args.file, args.envelope, args.options);
    }
    if (!envelope || !options) throw new TypeError("verifySessionFile() requires an envelope and options");
    return MajikSignatureRecordV1.verifySessionFile(inputOrFile, envelope, options);
  }

  /** Issue a legacy V1 TSA token using the supplied TSA key and identity. */
  signTSA(input: ProtocolSignTSAInput<MajikTSARequest, { id: string; signerFingerprint: string }, { timestamp?: string }>): Promise<MajikTimestamp>;
  /** @deprecated Use signTSA({ request, key, tsa, options }). */
  signTSA(request: MajikTSARequest, key: MajikKey, tsa: { id: string; signerFingerprint: string }, options?: { timestamp?: string }): Promise<MajikTimestamp>;
  /** Creates a protocol-specific timestamp token for a validated timestamp request. */
  signTSA(inputOrRequest: ProtocolSignTSAInput<MajikTSARequest, { id: string; signerFingerprint: string }, { timestamp?: string }> | MajikTSARequest, key?: MajikKey, tsa?: { id: string; signerFingerprint: string }, options?: { timestamp?: string }): Promise<MajikTimestamp> {
    if (hasField(inputOrRequest, "request")) {
      const args = inputOrRequest as unknown as ProtocolSignTSAInput<MajikTSARequest, { id: string; signerFingerprint: string }, { timestamp?: string }>;
      return MajikSignatureRecordV1.signTSA(args.request, args.key, args.tsa, args.options);
    }
    if (!key || !tsa) throw new TypeError("signTSA() requires a key and TSA identity");
    return MajikSignatureRecordV1.signTSA(inputOrRequest, key, tsa, options);
  }

  /** Extract legacy V1 signature records from a supported embedded file; extraction does not verify signer signatures. */
  extractFrom(file: FileLike, options?: { mimeType?: string }): Promise<MajikSignatureRecordV1[]> {
    return MajikSignatureRecordV1.extractFrom(file, options);
  }

  /** Return a copy of the file with its embedded V1 signature metadata removed, preserving unrelated file data. */
  stripFrom(file: FileLike, options?: { mimeType?: string }): Promise<Blob> {
    return MajikSignatureRecordV1.stripFrom(file, options);
  }

  /** Read the V1 signer allowlist from an embedded file; the allowlist is metadata, not an independent identity trust source. */
  getAllowlist(file: FileLike, options?: { mimeType?: string }) {
    return MajikSignatureRecordV1.getAllowlist(file, options);
  }

  /** Read V1 envelope seal metadata without recomputing or verifying the seal. */
  getSealInfo(file: FileLike, options?: { mimeType?: string }) {
    return MajikSignatureRecordV1.getSealInfo(file, options);
  }

  /** Recompute and compare the V1 envelope seal commitment; this is separate from verifying individual signer signatures. */
  verifySeal(file: FileLike, options?: { mimeType?: string }) {
    return MajikSignatureRecordV1.verifySeal(file, options);
  }

  /** Summarize the embedded V1 envelope and signer state without performing cryptographic verification. */
  getEnvelopeInfo(file: FileLike, options?: { mimeType?: string }) {
    return MajikSignatureRecordV1.getEnvelopeInfo(file, options);
  }

  /** Check whether a V1 signature envelope is structurally present; this does not verify its signatures. */
  isSigned(file: FileLike, options?: { mimeType?: string }): Promise<boolean> {
    return MajikSignatureRecordV1.isSigned(file, options);
  }
}

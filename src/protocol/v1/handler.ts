/**
 * V1 protocol handler.
 *
 * This adapter implements the common protocol contract while preserving the
 * legacy record class and all of its frozen wire-format behavior.
 */
import type { MajikKey } from "@majikah/majik-key";
import type { ProtocolHandler } from "../protocol-handler.js";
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

type V1FileSignOptions = {
  contentType?: string;
  timestamp?: string;
  mimeType?: string;
  expectedSigners?: ExpectedSigner[];
  validUntil?: string;
  message?: string;
  priorSignedFile?: Blob;
};
type V1DetachedSignOptions = {
  contentType?: string;
  timestamp?: string;
  mimeType?: string;
  expectedSigners?: ExpectedSigner[];
  validUntil?: string;
  existingEnvelope?: EnvelopeInput;
  tsa?: MajikTimestamp;
  priorFile?: FileLike;
  message?: string;
};
type V1VerifyFileOptions = {
  expectedSignerId?: string;
  mimeType?: string;
  now?: Date;
};
type V1VerifyDetachedOptions = {
  expectedSignerId?: string;
  mimeType?: string;
  now?: Date;
  requireCanonical?: boolean;
};
type V1FileSignResult = Awaited<ReturnType<typeof MajikSignatureRecordV1.signFile>>;
type V1FileDetachedSignResult = Awaited<ReturnType<typeof MajikSignatureRecordV1.signFileDetached>>;
type V1SealOptions = { mimeType?: string; timestamp?: string };
type V1SealResult = Awaited<ReturnType<typeof MajikSignatureRecordV1.seal>>;
type V1StreamSignOptions = SignOptions & { streaming?: StreamingHashOptions };
type V1StreamVerifyOptions = { now?: Date; streaming?: StreamingHashOptions };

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
  [file: FileLike, keyOrPublicKeys: MajikKey | MajikSignerPublicKeys, options?: V1VerifyFileOptions],
  [file: FileLike, envelope: EnvelopeInput, keyOrPublicKeys: MajikKey | MajikSignerPublicKeys, options?: V1VerifyDetachedOptions],
  MajikKey,
  V1SealOptions,
  V1SealResult,
  MajikTSARequest,
  { timestamp?: string },
  MajikTimestamp
>;

export class MajikSignatureV1 implements V1Contract {
  readonly version = 1 as const;

  /** Frozen V1 record model and protocol-specific helpers. */
  static readonly Signature = MajikSignatureRecordV1;
  static readonly Envelope = MajikSignatureEnvelope;
  static readonly Map = MajikSignatureMap;
  readonly Signature = MajikSignatureRecordV1;
  readonly Envelope = MajikSignatureEnvelope;
  readonly Map = MajikSignatureMap;

  sign(content: Uint8Array | string, key: MajikKey, options?: SignOptions): Promise<MajikSignatureRecordV1> {
    return MajikSignatureRecordV1.sign(content, key, options);
  }

  signStream(source: StreamingByteSource, key: MajikKey, options?: V1StreamSignOptions): Promise<MajikSignatureRecordV1> {
    return MajikSignatureRecordV1.signStream(source, key, options);
  }

  verify(content: Uint8Array | string, signature: MajikSignatureRecordV1 | MajikSignatureJSON, signer: MajikSignerPublicKeys, options?: Date): VerificationResult {
    return MajikSignatureRecordV1.verify(content, signature, signer, options);
  }

  verifyStream(source: StreamingByteSource, signature: MajikSignatureRecordV1 | MajikSignatureJSON, signer: MajikSignerPublicKeys, options?: V1StreamVerifyOptions): Promise<VerificationResult> {
    return MajikSignatureRecordV1.verifyStream(source, signature, signer, options);
  }

  fromJSON(input: unknown): MajikSignatureRecordV1 {
    return MajikSignatureRecordV1.fromJSON(input as MajikSignatureJSON | string);
  }

  expectedSignerFromKey(key: MajikKey, algorithms?: readonly string[]): ExpectedSigner {
    if (algorithms && algorithms.length > 0) {
      throw new TypeError("The fixed v1 protocol does not accept a configurable signature algorithm set");
    }
    return MajikSignatureRecordV1.expectedSignerFromKey(key);
  }

  publicKeysFromMajikKey(key: MajikKey): MajikSignerPublicKeys {
    return MajikSignatureRecordV1.publicKeysFromMajikKey(key);
  }

  verifyWithKey(
    content: Uint8Array | string,
    signature: MajikSignatureRecordV1 | MajikSignatureJSON,
    key: MajikKey,
  ): VerificationResult {
    return MajikSignatureRecordV1.verifyWithKey(content, signature, key);
  }

  signFile(file: FileLike, key: MajikKey, options?: V1FileSignOptions): Promise<V1FileSignResult> {
    return MajikSignatureRecordV1.signFile(file, key, options);
  }

  signFileDetached(file: FileLike, key: MajikKey, options?: V1DetachedSignOptions): Promise<V1FileDetachedSignResult> {
    return MajikSignatureRecordV1.signFileDetached(file, key, options);
  }

  verifyFile(file: FileLike, keyOrPublicKeys: MajikKey | MajikSignerPublicKeys, options?: V1VerifyFileOptions): Promise<VerificationResult[]> {
    return MajikSignatureRecordV1.verifyFile(file, keyOrPublicKeys, options);
  }

  verifyFileDetached(file: FileLike, envelope: EnvelopeInput, keyOrPublicKeys: MajikKey | MajikSignerPublicKeys, options?: V1VerifyDetachedOptions): Promise<VerificationResult[]> {
    return MajikSignatureRecordV1.verifyFileDetached(file, envelope, keyOrPublicKeys, options);
  }

  sealFile(file: FileLike, sealer: MajikKey, options?: V1SealOptions): Promise<V1SealResult> {
    return MajikSignatureRecordV1.seal(file, sealer, options);
  }

  signSessionFile(
    file: FileLike,
    key: MajikKey,
    options: SessionFileSignOptions,
  ) {
    return MajikSignatureRecordV1.signSessionFile(file, key, options);
  }

  verifySessionFile(
    file: FileLike,
    envelope: EnvelopeInput,
    options: SessionFileVerifyOptions,
  ): Promise<SessionFileVerificationResult> {
    return MajikSignatureRecordV1.verifySessionFile(file, envelope, options);
  }

  signTSA(
    request: MajikTSARequest,
    key: MajikKey,
    tsa: { id: string; signerFingerprint: string },
    options?: { timestamp?: string },
  ): Promise<MajikTimestamp> {
    return MajikSignatureRecordV1.signTSA(request, key, tsa, options);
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

/**
 * Stable Majik Signature facade.
 *
 * Package 2.x writes the algorithm-agile v2 protocol by default. Legacy v1
 * writers and readers are available explicitly through MajikSignature.v1.
 * Verification dispatches only from the declared wire version; a failed v2
 * verification is never retried as v1.
 */
import type { MajikKey } from "@majikah/majik-key";
import { MajikSignatureV1 } from "./protocol/v1/majik-signature-v1.js";
import { MajikSignatureV2 } from "./protocol/v2/majik-signature-v2.js";
import { MajikSignatureEnvelopeV2 } from "./protocol/v2/majik-signature-envelope-v2.js";
import { MajikSignatureEmbedV2 } from "./protocol/v2/majik-embed-v2.js";
import { MajikSignatureMapV2 } from "./protocol/v2/mjksmap-v2.js";
import { MajikSignatureSessionV2 } from "./protocol/v2/session.js";
import type {
  MajikSignatureJSON,
  MajikSignerPublicKeys,
  VerificationResult,
  FileLike,
} from "./protocol/v1/types.js";
import type {
  ExpectedSignerV2,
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
} from "./protocol/v2/majik-signature-v2.js";
import type {
  SignFileV2Options,
  SignFileV2Result,
  SignFileDetachedV2Result,
  VerifyFileV2Options,
  FileVerificationV2,
  EnvelopeInputV2,
} from "./protocol/v2/majik-embed-v2.js";
import type {
  StreamingByteSource,
  StreamingHashOptions,
} from "./core/streaming/types.js";

export type SignatureInput =
  | MajikSignatureV1
  | MajikSignatureJSON
  | MajikSignatureV2
  | MajikSignatureV2JSON;

function declaredWireVersion(value: unknown): number | undefined {
  if (typeof value !== "object" || value === null || !("version" in value)) {
    return undefined;
  }
  const version = (value as { version?: unknown }).version;
  return typeof version === "number" ? version : undefined;
}

function assertSupportedWireVersion(value: unknown): void {
  const version = declaredWireVersion(value);
  if (version !== undefined && version !== 1 && version !== 2) {
    throw new TypeError(`Unsupported signature schema version: ${version}`);
  }
}

function isV2Signature(
  value: SignatureInput,
): value is MajikSignatureV2 | MajikSignatureV2JSON {
  return value instanceof MajikSignatureV2 || declaredWireVersion(value) === 2;
}

function isExpectedSignerV2(
  value: ExpectedSignerV2 | MajikSignerPublicKeys,
): value is ExpectedSignerV2 {
  return typeof value === "object" &&
    value !== null &&
    Array.isArray((value as ExpectedSignerV2).keys);
}

/**
 * V2-default high-level API. Use `MajikSignature.v1` for explicit legacy
 * writes, or `MajikSignature.v2` for the version-specific low-level API.
 */
export class MajikSignature {
  /** Explicit, frozen v1 reader/writer API. */
  static readonly v1 = MajikSignatureV1;

  /** Version-specific v2 primitives and format orchestrators. */
  static readonly v2 = Object.freeze({
    Signature: MajikSignatureV2,
    Envelope: MajikSignatureEnvelopeV2,
    Embed: MajikSignatureEmbedV2,
    Map: MajikSignatureMapV2,
    Session: MajikSignatureSessionV2,
    sign: MajikSignatureV2.sign.bind(MajikSignatureV2),
    signStream: MajikSignatureV2.signStream.bind(MajikSignatureV2),
    verify: MajikSignatureV2.verify.bind(MajikSignatureV2),
    verifyStream: MajikSignatureV2.verifyStream.bind(MajikSignatureV2),
    verifyCommitment: MajikSignatureV2.verifyCommitment.bind(MajikSignatureV2),
  });

  private constructor() {}

  /** Create a native v2 signature record using the selected handler profile. */
  static sign(
    content: Uint8Array | string,
    key: MajikKey,
    options: SignOptionsV2 = {},
  ): Promise<MajikSignatureV2> {
    return MajikSignatureV2.sign(content, key, options);
  }

  /** Sign a stream using the selected v2 hash and signature algorithms. */
  static signStream(
    source: StreamingByteSource,
    key: MajikKey,
    options: SignOptionsV2 & { streaming?: StreamingHashOptions } = {},
  ): Promise<MajikSignatureV2> {
    return MajikSignatureV2.signStream(source, key, options);
  }

  static verify(
    content: Uint8Array | string,
    signature: MajikSignatureV2 | MajikSignatureV2JSON,
    expectedSigner: ExpectedSignerV2,
    options?: VerifyOptionsV2,
  ): Promise<VerificationResultV2>;
  static verify(
    content: Uint8Array | string,
    signature: MajikSignatureV1 | MajikSignatureJSON,
    publicKeys: MajikSignerPublicKeys,
    now?: Date,
  ): VerificationResult;
  /**
   * Verify according to the explicitly declared record version. A v2 record
   * is never retried as v1 when parsing or cryptographic verification fails.
   */
  static verify(
    content: Uint8Array | string,
    signature: SignatureInput,
    trustedSigner: ExpectedSignerV2 | MajikSignerPublicKeys,
    optionsOrNow: VerifyOptionsV2 | Date = {},
  ): Promise<VerificationResultV2> | VerificationResult {
    assertSupportedWireVersion(signature);
    if (isV2Signature(signature)) {
      if (!isExpectedSignerV2(trustedSigner)) {
        throw new TypeError("V2 verification requires an ExpectedSignerV2 key set");
      }
      return MajikSignatureV2.verify(
        content,
        signature,
        trustedSigner,
        optionsOrNow instanceof Date ? { now: optionsOrNow } : optionsOrNow,
      );
    }
    if (isExpectedSignerV2(trustedSigner)) {
      throw new TypeError("V1 verification requires MajikSignerPublicKeys");
    }
    return MajikSignatureV1.verify(
      content,
      signature as MajikSignatureV1 | MajikSignatureJSON,
      trustedSigner,
      optionsOrNow instanceof Date ? optionsOrNow : new Date(),
    );
  }

  static verifyStream(
    source: StreamingByteSource,
    signature: MajikSignatureV2 | MajikSignatureV2JSON,
    expectedSigner: ExpectedSignerV2,
    options?: VerifyOptionsV2 & { streaming?: StreamingHashOptions },
  ): Promise<VerificationResultV2>;
  static verifyStream(
    source: StreamingByteSource,
    signature: MajikSignatureV1 | MajikSignatureJSON,
    publicKeys: MajikSignerPublicKeys,
    options?: { now?: Date; streaming?: StreamingHashOptions },
  ): Promise<VerificationResult>;
  static verifyStream(
    source: StreamingByteSource,
    signature: SignatureInput,
    trustedSigner: ExpectedSignerV2 | MajikSignerPublicKeys,
    options: (VerifyOptionsV2 & { streaming?: StreamingHashOptions }) | { now?: Date; streaming?: StreamingHashOptions } = {},
  ): Promise<VerificationResultV2> | Promise<VerificationResult> {
    assertSupportedWireVersion(signature);
    if (isV2Signature(signature)) {
      if (!isExpectedSignerV2(trustedSigner)) {
        throw new TypeError("V2 stream verification requires an ExpectedSignerV2 key set");
      }
      return MajikSignatureV2.verifyStream(source, signature, trustedSigner, options);
    }
    if (isExpectedSignerV2(trustedSigner)) {
      throw new TypeError("V1 stream verification requires MajikSignerPublicKeys");
    }
    return MajikSignatureV1.verifyStream(
      source,
      signature as MajikSignatureV1 | MajikSignatureJSON,
      trustedSigner,
      options,
    );
  }

  /** Parse a signature record by its declared schema version. */
  static fromJSON(input: unknown): MajikSignatureV1 | MajikSignatureV2 {
    const value = typeof input === "string" ? JSON.parse(input) as unknown : input;
    if (typeof value !== "object" || value === null || Array.isArray(value)) {
      throw new TypeError("Signature JSON must be an object");
    }
    const version = declaredWireVersion(value);
    if (version === 2) return MajikSignatureV2.fromJSON(value);
    if (version !== undefined && version !== 1) {
      throw new TypeError(`Unsupported signature schema version: ${version}`);
    }
    return MajikSignatureV1.fromJSON(value as MajikSignatureJSON);
  }

  /** Normalize a validated v1 record without re-signing its legacy payload. */
  static migrateV1ToV2(
    signature: MajikSignatureV1 | MajikSignatureJSON,
  ): MajikSignatureV2 {
    return MajikSignatureV2.fromLegacyJSON(
      signature instanceof MajikSignatureV1 ? signature.toJSON() : signature,
    );
  }

  /** Build an algorithm-specific trusted signer record from a MajikKey. */
  static expectedSignerFromKey(
    key: MajikKey,
    algorithms?: readonly string[],
  ): ExpectedSignerV2 {
    return MajikSignatureEmbedV2.expectedSignerFromKey(key, algorithms);
  }

  /** Write a new embedded file using the v2 envelope and signer schema. */
  static signFile(
    file: FileLike,
    key: MajikKey,
    options: SignFileV2Options = {},
  ): Promise<SignFileV2Result> {
    return MajikSignatureEmbedV2.signFile(file, key, options);
  }

  /** Create a detached v2 signature sidecar without modifying the source file. */
  static signFileDetached(
    file: FileLike,
    key: MajikKey,
    options: SignFileV2Options = {},
  ): Promise<SignFileDetachedV2Result> {
    return MajikSignatureEmbedV2.signFileDetached(file, key, options);
  }

  /** Verify embedded v2 files, including migrated v1 envelopes. */
  static verifyFile(
    file: FileLike,
    options: VerifyFileV2Options = {},
  ): Promise<FileVerificationV2> {
    return MajikSignatureEmbedV2.verifyFile(file, options);
  }

  /** Verify an unmodified file against a v2 or migrated v1 detached envelope. */
  static verifyFileDetached(
    file: FileLike,
    envelope: EnvelopeInputV2,
    options: VerifyFileV2Options = {},
  ): Promise<FileVerificationV2> {
    return MajikSignatureEmbedV2.verifyFileDetached(file, envelope, options);
  }

  /** Extract a v2 runtime envelope from a file. */
  static extractEnvelope(
    file: FileLike,
    options: { mimeType?: string; forceFallback?: boolean } = {},
  ) {
    return MajikSignatureEmbedV2.extractEnvelope(file, options);
  }

  /** Seal an embedded v2 envelope using the selected commitment hash. */
  static sealFile(
    file: FileLike,
    sealedBy: string,
    options: { timestamp?: string; mimeType?: string; forceFallback?: boolean; hashAlgorithm?: SignOptionsV2["hashAlgorithm"] } = {},
  ) {
    return MajikSignatureEmbedV2.sealFile(file, sealedBy, options);
  }

  /** Sign a detached SignRoom document with a signer-specific one-time context. */
  static signSessionFile(
    file: FileLike,
    key: MajikKey,
    options: SessionFileSignOptionsV2,
  ) {
    return MajikSignatureSessionV2.signFile(file, key, options);
  }

  /** Verify a v2 SignRoom document against authoritative server contexts and keys. */
  static verifySessionFile(
    file: FileLike,
    envelope: EnvelopeInputV2,
    options: SessionFileVerifyOptionsV2,
  ): Promise<SessionFileVerificationResultV2> {
    return MajikSignatureSessionV2.verifyFile(file, envelope, options);
  }

  /** Issue a v2 TSA record for a caller-selected digest scope and algorithm. */
  static signTSA(
    request: MajikTSARequestV2,
    key: MajikKey,
    tsa: { id: string; signerFingerprint: string },
    options: SignTSAOptionsV2 = {},
  ): Promise<MajikTimestampV2> {
    return MajikSignatureV2.signTSA(request, key, tsa, options);
  }


  /** Backwards-compatible explicit alias for v2 signer construction. */
  static expectedSignerFromKeyV2(key: MajikKey, algorithms?: readonly string[]): ExpectedSignerV2 {
    return MajikSignature.expectedSignerFromKey(key, algorithms);
  }

  /** Explicit protocol-named aliases retained for SDK 1.x-to-2.x migrations. */
  static signFileV2(file: FileLike, key: MajikKey, options: SignFileV2Options = {}) {
    return MajikSignature.signFile(file, key, options);
  }

  static signFileDetachedV2(file: FileLike, key: MajikKey, options: SignFileV2Options = {}) {
    return MajikSignature.signFileDetached(file, key, options);
  }

  static verifyFileV2(file: FileLike, options: VerifyFileV2Options = {}) {
    return MajikSignature.verifyFile(file, options);
  }

  static verifyFileDetachedV2(file: FileLike, envelope: EnvelopeInputV2, options: VerifyFileV2Options = {}) {
    return MajikSignature.verifyFileDetached(file, envelope, options);
  }

  static extractEnvelopeV2(file: FileLike, options: { mimeType?: string; forceFallback?: boolean } = {}) {
    return MajikSignature.extractEnvelope(file, options);
  }

  static sealFileV2(file: FileLike, sealedBy: string, options: {
    timestamp?: string;
    mimeType?: string;
    forceFallback?: boolean;
    hashAlgorithm?: SignOptionsV2["hashAlgorithm"];
  } = {}) {
    return MajikSignature.sealFile(file, sealedBy, options);
  }

  static signTSAV2(
    request: MajikTSARequestV2,
    key: MajikKey,
    tsa: { id: string; signerFingerprint: string },
    options: SignTSAOptionsV2 = {},
  ) {
    return MajikSignature.signTSA(request, key, tsa, options);
  }

  static signSessionFileV2(
    file: FileLike,
    key: MajikKey,
    options: SessionFileSignOptionsV2,
  ) {
    return MajikSignatureSessionV2.signFile(file, key, options);
  }

  static verifySessionFileV2(
    file: FileLike,
    envelope: EnvelopeInputV2,
    options: SessionFileVerifyOptionsV2,
  ): Promise<SessionFileVerificationResultV2> {
    return MajikSignatureSessionV2.verifyFile(file, envelope, options);
  }

  /** Compatibility alias: package 2.x `signV2` is identical to `sign`. */
  static signV2(content: Uint8Array | string, key: MajikKey, options: SignOptionsV2 = {}) {
    return MajikSignature.sign(content, key, options);
  }

  /** Compatibility alias: verifies by the explicitly declared V2 schema. */
  static verifyV2(
    content: Uint8Array | string,
    signature: MajikSignatureV2 | MajikSignatureV2JSON,
    expectedSigner: ExpectedSignerV2,
    options: VerifyOptionsV2 = {},
  ) {
    return MajikSignatureV2.verify(content, signature, expectedSigner, options);
  }
}

Object.freeze(MajikSignature);

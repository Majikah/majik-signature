/**
 * Stable Majik Signature facade.
 *
 * The latest protocol (v2) is used for new operations. Use
 * `MajikSignature.v1` when a workflow explicitly requires legacy v1.
 * Verification dispatches only from the declared signature version and never
 * retries a failed v2 verification as v1.
 */
import type { MajikKey } from "@majikah/majik-key";
import { MAX_SIGNATURE_RECORD_JSON_BYTES } from "./core/constants.js";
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
import { MajikSignatureEnvelopeV2 } from "./protocol/v2/envelope.js";
import { MajikSignatureMapV2 } from "./protocol/v2/mjksmap.js";
import { MajikSignatureSessionV2 } from "./protocol/v2/session.js";
import type {
  MajikSignatureJSON,
  MajikSignerPublicKeys,
  VerificationResult,
  FileLike,
  MajikSignatureCompactJSON,
} from "./protocol/v1/types.js";
import type {
  ExpectedSignerV2,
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
  SignFileV2Options,
  SignFileV2Result,
  SignFileDetachedV2Result,
  VerifyFileV2Options,
  FileVerificationV2,
  EnvelopeInputV2,
} from "./protocol/v2/embed.js";
import type {
  StreamingByteSource,
  StreamingHashOptions,
} from "./core/hash/streaming/types.js";

export type SignatureInput =
  | MajikSignatureRecordV1
  | MajikSignatureJSON
  | MajikSignatureRecordV2
  | MajikSignatureV2JSON;

function declaredWireVersion(value: unknown): number | undefined {
  if (MajikSignatureRecordV1.isRecordInstance(value)) return 1;
  if (MajikSignatureRecordV2.isRecordInstance(value)) return 2;
  if (!isPlainDataRecord(value)) return undefined;
  const version = getOwnDataProperty(value, "version");
  return typeof version === "number" ? version : undefined;
}

function assertSupportedWireVersion(value: unknown): 1 | 2 {
  const version = declaredWireVersion(value);
  if (version !== 1 && version !== 2) {
    throw new TypeError(
      version === undefined
        ? "Signature schema version is required"
        : `Unsupported signature schema version: ${version}`,
    );
  }
  return version;
}

function isExpectedSignerV2(
  value: ExpectedSignerV2 | MajikSignerPublicKeys,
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

/**
 * Stable, version-neutral API. All unsuffixed operations use protocol v2.
 * The explicit v1 handler is available under `MajikSignature.v1`.
 */
export class MajikSignature {
  static readonly currentProtocolVersion = 2 as const;
  static readonly v1 = Object.freeze(new MajikSignatureV1());
  static readonly v2 = Object.freeze(new MajikSignatureV2());

  /** The latest envelope and map models. */
  static readonly Envelope = MajikSignatureEnvelopeV2;
  static readonly Map = MajikSignatureMapV2;
  static readonly Session = MajikSignatureSessionV2;

  private constructor() {}

  static sign(
    content: Uint8Array | string,
    key: MajikKey,
    options: SignOptionsV2 = {},
  ): Promise<MajikSignatureRecordV2> {
    return MajikSignature.v2.sign(content, key, options);
  }

  static signStream(
    source: StreamingByteSource,
    key: MajikKey,
    options: SignOptionsV2 & { streaming?: StreamingHashOptions } = {},
  ): Promise<MajikSignatureRecordV2> {
    return MajikSignature.v2.signStream(source, key, options);
  }

  static verify(
    content: Uint8Array | string,
    signature: MajikSignatureRecordV2 | MajikSignatureV2JSON,
    expectedSigner: ExpectedSignerV2,
    options?: VerifyOptionsV2,
  ): Promise<VerificationResultV2>;
  static verify(
    content: Uint8Array | string,
    signature: MajikSignatureRecordV1 | MajikSignatureJSON,
    publicKeys: MajikSignerPublicKeys,
    now?: Date,
  ): VerificationResult;
  static verify(
    content: Uint8Array | string,
    signature: SignatureInput,
    signer: ExpectedSignerV2 | MajikSignerPublicKeys,
    optionsOrNow: VerifyOptionsV2 | Date = {},
  ): Promise<VerificationResultV2> | VerificationResult {
    const version = assertSupportedWireVersion(signature);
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
        optionsOrNow instanceof Date ? { now: optionsOrNow } : optionsOrNow,
      );
    }
    if (isExpectedSignerV2(signer)) {
      throw new TypeError("V1 verification requires MajikSignerPublicKeys");
    }
    return MajikSignature.v1.verify(
      content,
      signature as MajikSignatureRecordV1 | MajikSignatureJSON,
      signer,
      optionsOrNow instanceof Date ? optionsOrNow : new Date(),
    );
  }

  static verifyStream(
    source: StreamingByteSource,
    signature: MajikSignatureRecordV2 | MajikSignatureV2JSON,
    expectedSigner: ExpectedSignerV2,
    options?: VerifyOptionsV2 & { streaming?: StreamingHashOptions },
  ): Promise<VerificationResultV2>;
  static verifyStream(
    source: StreamingByteSource,
    signature: MajikSignatureRecordV1 | MajikSignatureJSON,
    publicKeys: MajikSignerPublicKeys,
    options?: { now?: Date; streaming?: StreamingHashOptions },
  ): Promise<VerificationResult>;
  static verifyStream(
    source: StreamingByteSource,
    signature: SignatureInput,
    signer: ExpectedSignerV2 | MajikSignerPublicKeys,
    options:
      | (VerifyOptionsV2 & { streaming?: StreamingHashOptions })
      | { now?: Date; streaming?: StreamingHashOptions } = {},
  ): Promise<VerificationResultV2> | Promise<VerificationResult> {
    const version = assertSupportedWireVersion(signature);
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
    if (isExpectedSignerV2(signer)) {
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

  /** Parse a record only when it explicitly declares a supported schema version. */
  static fromJSON(
    input: unknown,
  ): MajikSignatureRecordV1 | MajikSignatureRecordV2 {
    if (
      MajikSignatureRecordV1.isRecordInstance(input) ||
      MajikSignatureRecordV2.isRecordInstance(input)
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

  static expectedSignerFromKey(
    key: MajikKey,
    algorithms?: readonly string[],
  ): ExpectedSignerV2 {
    return MajikSignature.v2.expectedSignerFromKey(key, algorithms);
  }

  static signFile(
    file: FileLike,
    key: MajikKey,
    options: SignFileV2Options = {},
  ): Promise<SignFileV2Result> {
    return MajikSignature.v2.signFile(file, key, options);
  }

  static signFileDetached(
    file: FileLike,
    key: MajikKey,
    options: SignFileV2Options = {},
  ): Promise<SignFileDetachedV2Result> {
    return MajikSignature.v2.signFileDetached(file, key, options);
  }

  static verifyFile(
    file: FileLike,
    options: VerifyFileV2Options = {},
  ): Promise<FileVerificationV2> {
    return MajikSignature.v2.verifyFile(file, options);
  }

  static verifyFileDetached(
    file: FileLike,
    envelope: EnvelopeInputV2,
    options: VerifyFileV2Options = {},
  ): Promise<FileVerificationV2> {
    return MajikSignature.v2.verifyFileDetached(file, envelope, options);
  }

  static extractEnvelope(
    file: FileLike,
    options: { mimeType?: string; forceFallback?: boolean } = {},
  ) {
    return MajikSignature.v2.extractEnvelope(file, options);
  }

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

  static signSessionFile(
    file: FileLike,
    key: MajikKey,
    options: SessionFileSignOptionsV2,
  ) {
    return MajikSignature.v2.signSessionFile(file, key, options);
  }

  static verifySessionFile(
    file: FileLike,
    envelope: EnvelopeInputV2,
    options: SessionFileVerifyOptionsV2,
  ): Promise<SessionFileVerificationResultV2> {
    return MajikSignature.v2.verifySessionFile(file, envelope, options);
  }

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

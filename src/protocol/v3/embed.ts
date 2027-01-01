/**
 * V3 file orchestration over the shared FormatHandler adapters.
 *
 * This layer signs the exact bytes returned by the selected format handler's
 * strip operation. It refuses to reinterpret V1/V2 embedded envelopes as V3.
 */
import type { KeyId, MajikKey } from "@majikah/majik-key";
import type { FileLike } from "../v1/types.js";
import type { FormatHandler } from "../../core/embed/types.js";
import { FormatHandlerRegistry } from "../../core/embed/registry.js";
import {
  PdfHandler,
  PngHandler,
  JpegHandler,
  WavHandler,
  Mp3Handler,
  Mp4Handler,
  FlacHandler,
  MkvHandler,
  OfficeHandler,
  TextHandler,
  MsixHandler,
} from "../../core/embed/handlers/index.js";
import { FallbackHandler } from "../../core/embed/fallback.js";
import {
  bytesToBlob,
  detectMimeType,
  normalizeToBytes,
} from "../../core/embed/utils.js";
import { MajikSignatureValidationError } from "../../core/errors.js";
import { MajikSignatureEnvelopeV3 } from "./envelope.js";
import { MajikSignatureRecordV3 } from "./signature.js";
import type {
  ExpectedSignerV3,
  MultiSigEnvelopeV3JSON,
  EnvelopePolicyOptionsV3,
  VerifyEnvelopeOptionsV3,
  EnvelopeVerificationV3,
  SealVerificationV3,
  MajikTimestampV3,
  TSAVerificationOptionsV3,
} from "./types.js";
import type { CreateEnvelopeV3Options } from "./handler.js";
import { MajikSignatureV3 } from "./handler.js";
import { serializeEmbeddedEnvelopeV3, parseEmbeddedEnvelopeV3 } from "../../core/embed/embedded-envelope-codec-v3.js";

const REGISTRY = new FormatHandlerRegistry()
  .register(new PdfHandler())
  .register(new PngHandler())
  .register(new JpegHandler())
  .register(new WavHandler())
  .register(new Mp3Handler())
  .register(new Mp4Handler())
  .register(new FlacHandler())
  .register(new MkvHandler())
  .register(new OfficeHandler())
  .register(new TextHandler())
  .register(new MsixHandler());

async function prepare(
  file: FileLike,
  options: { mimeType?: string; forceFallback?: boolean } = {},
): Promise<{ bytes: Uint8Array; mimeType: string; handler: FormatHandler }> {
  const bytes = await normalizeToBytes(file);
  const declaredType = typeof Blob !== "undefined" && file instanceof Blob ? file.type : undefined;
  const mimeType = options.mimeType ?? detectMimeType(bytes, declaredType);
  const handler = options.forceFallback ? new FallbackHandler() : REGISTRY.resolve(bytes, mimeType);
  return { bytes, mimeType, handler };
}

async function stripDetached(handler: FormatHandler, bytes: Uint8Array): Promise<Uint8Array> {
  return handler.stripDetached ? handler.stripDetached(bytes) : handler.strip(bytes);
}

async function embeddedEnvelope(
  handler: FormatHandler,
  bytes: Uint8Array,
): Promise<MajikSignatureEnvelopeV3 | undefined> {
  const raw = await handler.extract(bytes);
  if (!raw) return undefined;
  try {
    return parseEmbeddedEnvelopeV3(raw);
  } catch (error) {
    throw new MajikSignatureValidationError(
      "The file contains a non-V3 or malformed embedded signature. Verify it with its declared V1/V2 handler or preserve it as legacy migration evidence before starting a V3 workflow.",
      "envelope",
      error,
    );
  }
}

/** Input accepted by V3 envelope parsing and file verification. Values may be an envelope object, its JSON representation, a binary CBOR encoding, or a detached MJKSIG sidecar. */
export type EnvelopeInputV3 =
  | MajikSignatureEnvelopeV3
  | MultiSigEnvelopeV3JSON
  | Blob
  | Uint8Array
  | ArrayBuffer;

/** Options for preparing and signing an embedded or detached V3 file, including the selected algorithms, issuer policy, MIME type, and format-handler fallback behavior. */
export interface SignFileV3Options extends Omit<CreateEnvelopeV3Options, "signers" | "algorithms"> {
  /** Algorithm set for this signer; defaults to the issuer's committed profile. */
  algorithms?: readonly KeyId[];
  /** Issuer-authenticated V3 policy for a new envelope. */
  policy?: EnvelopePolicyOptionsV3;
  /** Existing V3 envelope to extend; legacy envelopes are not accepted here. */
  existingEnvelope?: EnvelopeInputV3;
  mimeType?: string;
  forceFallback?: boolean;
}

/** Options for verifying a V3 file envelope. Signer, sealer, TSA, timestamp, quorum, and algorithm-trust requirements remain controlled by the caller. */
export interface VerifyFileV3Options extends Omit<VerifyEnvelopeOptionsV3, "content"> {
  mimeType?: string;
  forceFallback?: boolean;
}

/** Result of embedded V3 file signing, including the signed file bytes, immutable envelope, final signer record, and selected handler metadata. */
export interface SignFileV3Result {
  blob: Blob;
  envelope: MajikSignatureEnvelopeV3;
  signature: MajikSignatureRecordV3;
  handler: string;
  mimeType: string;
}

/** Result of detached V3 file signing. `blob` contains the canonical unsigned file bytes and `mjksig` contains the serialized detached envelope sidecar. */
export interface SignFileDetachedV3Result {
  blob: Blob;
  envelope: MajikSignatureEnvelopeV3;
  signature: MajikSignatureRecordV3;
  mjksig: Blob;
  handler: string;
  mimeType: string;
}

/** V3 file-verification result combined with the parsed envelope and the file handler information used for processing. */
export interface FileVerificationV3 extends EnvelopeVerificationV3 {
  envelope: MajikSignatureEnvelopeV3;
  handler: string;
  mimeType: string;
}

async function resolveEnvelope(input: EnvelopeInputV3): Promise<MajikSignatureEnvelopeV3> {
  if (input instanceof MajikSignatureEnvelopeV3) return input;
  if (input instanceof Blob || input instanceof Uint8Array || input instanceof ArrayBuffer) {
    return MajikSignatureEnvelopeV3.fromMJKSIG(input);
  }
  return MajikSignatureEnvelopeV3.fromJSON(input);
}

/** Version-3 file signing, detached signing, verification, and sealing operations. */
export class MajikSignatureEmbedV3 {
  /**
   * Return the canonical unsigned bytes used by V3 detached signing and
   * verification. Batch workflows use this shared format-aware boundary so
   * existing embedded metadata is stripped consistently before hashing.
   */
  static async prepareDetachedContent(
    file: FileLike,
    options: { mimeType?: string; forceFallback?: boolean } = {},
  ): Promise<{ content: Uint8Array; handler: string; mimeType: string }> {
    const prepared = await prepare(file, options);
    const content = await stripDetached(prepared.handler, prepared.bytes);
    return {
      content: Uint8Array.from(content),
      handler: prepared.handler.name,
      mimeType: prepared.mimeType,
    };
  }

  /** Sign and embed a V3 envelope into a supported file format. */
  static async signFile(
    file: FileLike,
    key: MajikKey,
    options: SignFileV3Options = {},
  ): Promise<SignFileV3Result> {
    const prepared = await prepare(file, options);
    const existingEmbedded = await embeddedEnvelope(prepared.handler, prepared.bytes);
    const original = await prepared.handler.strip(prepared.bytes);
    const suppliedEnvelope = options.existingEnvelope
      ? await resolveEnvelope(options.existingEnvelope)
      : undefined;
    let envelope = suppliedEnvelope ?? existingEmbedded;
    if (suppliedEnvelope && existingEmbedded &&
        options.existingEnvelope !== existingEmbedded) {
      // An explicitly supplied envelope may be authoritative, but the embedded
      // payload must still be V3 and valid. Avoid ambiguous double-envelope state.
      if (JSON.stringify(existingEmbedded.toJSON()) !== JSON.stringify(suppliedEnvelope.toJSON())) {
        throw new TypeError("Supplied V3 envelope does not match the envelope already embedded in the file");
      }
    }
    if (envelope && options.policy) {
      throw new TypeError("A V3 co-sign operation cannot replace the issuer policy");
    }
    const protocol = new MajikSignatureV3();
    if (envelope) {
      envelope = await protocol.coSign(original, envelope, key, {
        ...(options.algorithms !== undefined ? { algorithms: options.algorithms } : {}),
        ...(options.hashAlgorithm !== undefined ? { hashAlgorithm: options.hashAlgorithm } : {}),
        ...(options.timestamp !== undefined ? { timestamp: options.timestamp } : {}),
        contentType: options.contentType ?? prepared.mimeType,
        ...(options.validUntil !== undefined ? { validUntil: options.validUntil } : {}),
        ...(options.sessionContextHash ? { sessionContextHash: options.sessionContextHash } : {}),
        ...(options.algorithmPolicyProvider ? { algorithmPolicyProvider: options.algorithmPolicyProvider } : {}),
      });
    } else {
      const policy = options.policy ?? {
        signers: { mode: "open" as const },
        algorithms: { mode: "issuer" as const },
      };
      envelope = await protocol.createEnvelope(original, key, {
        ...policy,
        ...(options.issuerAlgorithms !== undefined || options.algorithms !== undefined ? { issuerAlgorithms: options.issuerAlgorithms ?? options.algorithms } : {}),
        ...(options.hashAlgorithm !== undefined ? { hashAlgorithm: options.hashAlgorithm } : {}),
        ...(options.timestamp !== undefined ? { timestamp: options.timestamp } : {}),
        contentType: options.contentType ?? prepared.mimeType,
        ...(options.validUntil !== undefined ? { validUntil: options.validUntil } : {}),
        ...(options.sessionContextHash ? { sessionContextHash: options.sessionContextHash } : {}),
        ...(options.algorithmPolicyProvider ? { algorithmPolicyProvider: options.algorithmPolicyProvider } : {}),
      });
    }
    const signature = envelope.signatures.find((entry) => entry.signerId === key.fingerprint);
    if (!signature) throw new Error("V3 signing operation did not append the caller's signature");
    const embedded = await prepared.handler.embed(original, serializeEmbeddedEnvelopeV3(envelope));
    return {
      blob: bytesToBlob(embedded, prepared.mimeType),
      envelope,
      signature,
      handler: prepared.handler.name,
      mimeType: prepared.mimeType,
    };
  }

  /** Sign a file without embedding; return the V3 envelope as a detached MJKSIG file. */
  static async signFileDetached(
    file: FileLike,
    key: MajikKey,
    options: SignFileV3Options = {},
  ): Promise<SignFileDetachedV3Result> {
    const prepared = await prepare(file, options);
    const existingEmbedded = await embeddedEnvelope(prepared.handler, prepared.bytes);
    const original = await stripDetached(prepared.handler, prepared.bytes);
    const suppliedEnvelope = options.existingEnvelope
      ? await resolveEnvelope(options.existingEnvelope)
      : undefined;
    let envelope = suppliedEnvelope ?? existingEmbedded;
    if (suppliedEnvelope && existingEmbedded &&
        JSON.stringify(existingEmbedded.toJSON()) !== JSON.stringify(suppliedEnvelope.toJSON())) {
      throw new TypeError("Supplied V3 envelope does not match the envelope already embedded in the file");
    }
    if (options.policy && envelope) {
      throw new TypeError("A V3 co-sign operation cannot replace the issuer policy");
    }
    const protocol = new MajikSignatureV3();
    if (envelope) {
      envelope = await protocol.coSign(original, envelope, key, {
        ...(options.algorithms !== undefined ? { algorithms: options.algorithms } : {}),
        ...(options.hashAlgorithm !== undefined ? { hashAlgorithm: options.hashAlgorithm } : {}),
        ...(options.timestamp !== undefined ? { timestamp: options.timestamp } : {}),
        contentType: options.contentType ?? prepared.mimeType,
        ...(options.validUntil !== undefined ? { validUntil: options.validUntil } : {}),
        ...(options.sessionContextHash ? { sessionContextHash: options.sessionContextHash } : {}),
        ...(options.algorithmPolicyProvider ? { algorithmPolicyProvider: options.algorithmPolicyProvider } : {}),
      });
    } else {
      const policy = options.policy ?? {
        signers: { mode: "open" as const },
        algorithms: { mode: "issuer" as const },
      };
      envelope = await protocol.createEnvelope(original, key, {
        ...policy,
        ...(options.issuerAlgorithms !== undefined || options.algorithms !== undefined
          ? { issuerAlgorithms: options.issuerAlgorithms ?? options.algorithms }
          : {}),
        ...(options.hashAlgorithm !== undefined ? { hashAlgorithm: options.hashAlgorithm } : {}),
        ...(options.timestamp !== undefined ? { timestamp: options.timestamp } : {}),
        contentType: options.contentType ?? prepared.mimeType,
        ...(options.validUntil !== undefined ? { validUntil: options.validUntil } : {}),
        ...(options.sessionContextHash ? { sessionContextHash: options.sessionContextHash } : {}),
        ...(options.algorithmPolicyProvider ? { algorithmPolicyProvider: options.algorithmPolicyProvider } : {}),
      });
    }
    const signature = envelope.signatures.find((entry) => entry.signerId === key.fingerprint);
    if (!signature) throw new Error("V3 detached signing did not append the caller's signature");
    return {
      blob: bytesToBlob(original, prepared.mimeType),
      envelope,
      signature,
      mjksig: envelope.toMJKSIG(),
      handler: prepared.handler.name,
      mimeType: prepared.mimeType,
    };
  }

  /**
   * Verify an embedded V3 file while pinning one signer to a caller-held key.
   * Other participants may still be checked with their embedded keys; use
   * verifyFile() with a complete trusted signer set when every identity must
   * be independently trusted.
   */
  static async verifyFileWithKey(
    file: FileLike,
    key: MajikKey,
    options: Omit<VerifyFileV3Options, "expectedSigners" | "allowEmbeddedSigners" | "requireTrustedSigners"> = {},
  ): Promise<FileVerificationV3> {
    const { envelope } = await this.extractEnvelope(file, options);
    if (!envelope) {
      throw new MajikSignatureValidationError("No V3 envelope is embedded in this file", "file");
    }
    const signature = envelope.signatures.find((entry) => entry.signerId === key.fingerprint);
    if (!signature) {
      throw new TypeError("The supplied Majik Key does not identify a signer in the V3 envelope");
    }
    const expectedSigner = MajikSignatureRecordV3.expectedSignerFromKey(key, signature.algorithms);
    return this.verifyFile(file, {
      ...options,
      expectedSigners: [expectedSigner],
      requiredSigners: [...(options.requiredSigners ?? []), key.fingerprint],
      allowEmbeddedSigners: true,
    });
  }

  /** Verify detached V3 file bytes while pinning one signer to a caller-held key. */
  static async verifyFileDetachedWithKey(
    file: FileLike,
    input: EnvelopeInputV3,
    key: MajikKey,
    options: Omit<VerifyFileV3Options, "expectedSigners" | "allowEmbeddedSigners" | "requireTrustedSigners"> = {},
  ): Promise<FileVerificationV3> {
    const envelope = await resolveEnvelope(input);
    const signature = envelope.signatures.find((entry) => entry.signerId === key.fingerprint);
    if (!signature) {
      throw new TypeError("The supplied Majik Key does not identify a signer in the V3 envelope");
    }
    const expectedSigner = MajikSignatureRecordV3.expectedSignerFromKey(key, signature.algorithms);
    return this.verifyFileDetached(file, input, {
      ...options,
      expectedSigners: [expectedSigner],
      requiredSigners: [...(options.requiredSigners ?? []), key.fingerprint],
      allowEmbeddedSigners: true,
    });
  }

  /** Verify an embedded V3 envelope against the current unsigned file bytes. */
  static async verifyFile(file: FileLike, options: VerifyFileV3Options = {}): Promise<FileVerificationV3> {
    const prepared = await prepare(file, options);
    const envelope = await embeddedEnvelope(prepared.handler, prepared.bytes);
    if (!envelope) {
      throw new MajikSignatureValidationError("No V3 envelope is embedded in this file", "file");
    }
    const content = await prepared.handler.strip(prepared.bytes);
    const verification = await envelope.verify({ ...options, content });
    return {
      ...verification,
      envelope,
      handler: prepared.handler.name,
      mimeType: prepared.mimeType,
    };
  }

  /** Verify file bytes against a detached V3 envelope or MJKSIG sidecar. */
  static async verifyFileDetached(
    file: FileLike,
    input: EnvelopeInputV3,
    options: VerifyFileV3Options = {},
  ): Promise<FileVerificationV3> {
    const prepared = await prepare(file, options);
    const embedded = await prepared.handler.extract(prepared.bytes);
    const embeddedV3 = embedded ? await embeddedEnvelope(prepared.handler, prepared.bytes) : undefined;
    const envelope = await resolveEnvelope(input);
    if (embeddedV3 &&
        JSON.stringify(embeddedV3.toJSON()) !== JSON.stringify(envelope.toJSON())) {
      throw new TypeError("Supplied detached V3 envelope conflicts with the V3 envelope embedded in the file");
    }
    const content = await stripDetached(prepared.handler, prepared.bytes);
    const verification = await envelope.verify({ ...options, content });
    return {
      ...verification,
      envelope,
      handler: prepared.handler.name,
      mimeType: prepared.mimeType,
    };
  }

  /** Apply a signer-authenticated V3 seal and re-embed the immutable envelope. */
  static async sealFile(
    file: FileLike,
    sealer: MajikKey,
    options: {
      mimeType?: string;
      forceFallback?: boolean;
      timestamp?: string;
      hashAlgorithm?: import("../../core/hash/index.js").HashAlgorithmId;
      algorithmPolicyProvider?: import("../../core/algorithm-policy/types.js").SignatureAlgorithmPolicyProvider;
    } = {},
  ): Promise<{ blob: Blob; envelope: MajikSignatureEnvelopeV3; handler: string; mimeType: string }> {
    const prepared = await prepare(file, options);
    const envelope = await embeddedEnvelope(prepared.handler, prepared.bytes);
    if (!envelope) {
      throw new MajikSignatureValidationError("Cannot seal a file without a V3 embedded envelope", "file");
    }
    const sealed = await envelope.withSeal(sealer, options);
    const original = await prepared.handler.strip(prepared.bytes);
    const bytes = await prepared.handler.embed(original, serializeEmbeddedEnvelopeV3(sealed));
    return {
      blob: bytesToBlob(bytes, prepared.mimeType),
      envelope: sealed,
      handler: prepared.handler.name,
      mimeType: prepared.mimeType,
    };
  }

  /**
   * Attach a V3 timestamp token to an embedded signer record and re-embed the
   * updated immutable envelope. A token must be attached before sealing.
   */
  static async attachTSAFile(
    file: FileLike,
    signerId: string,
    timestamp: MajikTimestampV3,
    options: { mimeType?: string; forceFallback?: boolean } & TSAVerificationOptionsV3 = {},
  ): Promise<{ blob: Blob; envelope: MajikSignatureEnvelopeV3; handler: string; mimeType: string }> {
    const prepared = await prepare(file, options);
    const envelope = await embeddedEnvelope(prepared.handler, prepared.bytes);
    if (!envelope) {
      throw new MajikSignatureValidationError("Cannot attach a V3 TSA token without an embedded V3 envelope", "file");
    }
    const updated = await envelope.withTSA(signerId, timestamp, options);
    const original = await prepared.handler.strip(prepared.bytes);
    const bytes = await prepared.handler.embed(original, serializeEmbeddedEnvelopeV3(updated));
    return {
      blob: bytesToBlob(bytes, prepared.mimeType),
      envelope: updated,
      handler: prepared.handler.name,
      mimeType: prepared.mimeType,
    };
  }

  /** Verify only the authenticated V3 seal; signer trust remains caller-controlled. */
  static async verifySealFile(
    file: FileLike,
    options: { mimeType?: string; forceFallback?: boolean; expectedSealer?: ExpectedSignerV3 } = {},
  ): Promise<SealVerificationV3> {
    const prepared = await prepare(file, options);
    const envelope = await embeddedEnvelope(prepared.handler, prepared.bytes);
    if (!envelope) return {
      valid: false,
      cryptographicallyValid: false,
      trusted: false,
      reason: "No V3 envelope is embedded in this file",
    };
    return envelope.verifySeal(options.expectedSealer);
  }

  static async extractEnvelope(
    file: FileLike,
    options: { mimeType?: string; forceFallback?: boolean } = {},
  ): Promise<{ envelope: MajikSignatureEnvelopeV3 | null; handler: string; mimeType: string }> {
    const prepared = await prepare(file, options);
    const envelope = await embeddedEnvelope(prepared.handler, prepared.bytes);
    return { envelope: envelope ?? null, handler: prepared.handler.name, mimeType: prepared.mimeType };
  }
}

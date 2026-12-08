/**
 * Lightweight Majik Signature artifact inspection.
 *
 * Default binary inspection reads only the fixed-size header for Blob/File
 * inputs. Enable validate to run the existing versioned readers over the
 * entire payload. Structural validity is not signer trust or authenticity.
 */
import {
  MAX_ENVELOPE_BYTES,
  MAX_MJKSMAP_BYTES,
  MJKSIG_CBOR_VERSION,
  MJKSIG_HEADER_LEN,
  MJKSIG_JSON_VERSION,
  MJKSIG_MAGIC,
  MJKSIG_MAGIC_LEN,
  MJKSIG_SUPPORTED_VERSIONS,
  MJKSMAP_CBOR_VERSION,
  MJKSMAP_HEADER_LEN,
  MJKSMAP_JSON_VERSION,
  MJKSMAP_MAGIC,
  MJKSMAP_MAGIC_LEN,
  MJKSMAP_SUPPORTED_VERSIONS,
} from "../core/constants.js";
import { MajikSignatureEnvelope } from "../protocol/v1/envelope.js";
import { MajikSignatureRecordV1 } from "../protocol/v1/signature.js";
import { MajikSignatureMap } from "../protocol/v1/mjksmap.js";
import { MajikSignatureRecordV2 } from "../protocol/v2/signature.js";
import { MajikSignatureEnvelopeV2 } from "../protocol/v2/envelope.js";
import { MajikSignatureMapV2 } from "../protocol/v2/mjksmap.js";

/** Logical kind recognized by the artifact inspector. */
export type MajikArtifactKind =
  | "signature"
  | "envelope"
  | "mjksig"
  | "mjksmap"
  | "unknown";
/** Input encoding or model form identified by the inspector. */
export type MajikArtifactEncoding = "json" | "cbor" | "object" | "unknown";
/** Whether full structural validation was skipped, passed, or failed. */
export type MajikArtifactValidation = "not-requested" | "valid" | "invalid";

/** Inspection result; support and structural validity are distinct from cryptographic trust. */
export interface MajikArtifactInspection {
  kind: MajikArtifactKind;
  schemaVersion?: number;
  /** Binary container version; independent of the logical schema version. */
  containerVersion?: number;
  encoding: MajikArtifactEncoding;
  supported: boolean;
  validation: MajikArtifactValidation;
  error?: string;
}

/** Options controlling the depth of artifact inspection. */
export interface InspectMajikArtifactOptions {
  /** Parse the entire artifact with its existing V1/V2 reader. Defaults to false. */
  validate?: boolean;
}

type BinaryInput = Blob | Uint8Array | ArrayBuffer;

function isRecord(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function errorMessage(error: unknown): string {
  return error instanceof Error ? error.message : String(error);
}

function startsWith(bytes: Uint8Array, magic: readonly number[]): boolean {
  if (bytes.byteLength < magic.length) return false;
  for (let index = 0; index < magic.length; index++) {
    if (bytes[index] !== magic[index]) return false;
  }
  return true;
}

async function readPrefix(
  input: BinaryInput,
  length: number,
): Promise<{ prefix: Uint8Array; size: number }> {
  if (input instanceof Uint8Array) {
    return { prefix: input.subarray(0, length), size: input.byteLength };
  }
  if (input instanceof ArrayBuffer) {
    return {
      prefix: new Uint8Array(input, 0, Math.min(input.byteLength, length)),
      size: input.byteLength,
    };
  }
  return {
    prefix: new Uint8Array(await input.slice(0, length).arrayBuffer()),
    size: input.size,
  };
}

function invalidHeader(
  kind: "mjksig" | "mjksmap",
  encoding: MajikArtifactEncoding,
  containerVersion: number,
  error: string,
): MajikArtifactInspection {
  return {
    kind,
    encoding,
    containerVersion,
    supported: false,
    validation: "invalid",
    error,
  };
}

async function inspectBinary(
  input: BinaryInput,
  validate: boolean,
): Promise<MajikArtifactInspection> {
  const { prefix, size } = await readPrefix(
    input,
    Math.max(MJKSIG_HEADER_LEN, MJKSMAP_HEADER_LEN),
  );
  const isSignature = startsWith(prefix, MJKSIG_MAGIC);
  const isMap = startsWith(prefix, MJKSMAP_MAGIC);
  if (!isSignature && !isMap) {
    return {
      kind: "unknown",
      encoding: "unknown",
      supported: false,
      validation: validate ? "invalid" : "not-requested",
      ...(validate ? { error: "No recognized Majik Signature magic bytes" } : {}),
    };
  }

  const kind = isSignature ? "mjksig" : "mjksmap";
  const magicLength = isSignature ? MJKSIG_MAGIC_LEN : MJKSMAP_MAGIC_LEN;
  const headerLength = isSignature ? MJKSIG_HEADER_LEN : MJKSMAP_HEADER_LEN;
  const maxPayload = isSignature ? MAX_ENVELOPE_BYTES : MAX_MJKSMAP_BYTES;
  const version = prefix[magicLength]!;
  const supportedVersions = isSignature
    ? MJKSIG_SUPPORTED_VERSIONS
    : MJKSMAP_SUPPORTED_VERSIONS;
  const jsonVersion = isSignature ? MJKSIG_JSON_VERSION : MJKSMAP_JSON_VERSION;
  const cborVersion = isSignature ? MJKSIG_CBOR_VERSION : MJKSMAP_CBOR_VERSION;
  const encoding: MajikArtifactEncoding =
    version === jsonVersion ? "json" : version === cborVersion ? "cbor" : "unknown";

  if (size < headerLength + 1 || prefix.byteLength < headerLength) {
    return invalidHeader(kind, encoding, version, "Container is shorter than its header and payload");
  }
  if (!(supportedVersions as readonly number[]).includes(version)) {
    return invalidHeader(
      kind,
      encoding,
      version,
      "Unsupported " + kind.toUpperCase() + " container version: " + version,
    );
  }
  if (prefix[magicLength + 1] !== 0) {
    return invalidHeader(kind, encoding, version, "Reserved container header byte must be zero");
  }

  const payloadLength = new DataView(
    prefix.buffer,
    prefix.byteOffset,
    prefix.byteLength,
  ).getUint32(magicLength + 2, false);
  if (
    payloadLength === 0 ||
    payloadLength > maxPayload ||
    headerLength + payloadLength !== size
  ) {
    return invalidHeader(
      kind,
      encoding,
      version,
      "Declared container payload length is invalid or does not match input size",
    );
  }

  const base: MajikArtifactInspection = {
    kind,
    containerVersion: version,
    encoding,
    supported: true,
    validation: "not-requested",
  };
  if (!validate) return base;

  try {
    if (isSignature) {
      try {
        await MajikSignatureEnvelope.fromMJKSIG(input);
        return { ...base, schemaVersion: 1, validation: "valid" };
      } catch {
        await MajikSignatureEnvelopeV2.fromMJKSIG(input);
        return { ...base, schemaVersion: 2, validation: "valid" };
      }
    }

    const bytes = input instanceof ArrayBuffer ? new Uint8Array(input) : input;
    try {
      await MajikSignatureMap.fromMJKSMAP(bytes);
      return { ...base, schemaVersion: 1, validation: "valid" };
    } catch {
      await MajikSignatureMapV2.fromMJKSMAP(bytes);
      return { ...base, schemaVersion: 2, validation: "valid" };
    }
  } catch (error) {
    return {
      ...base,
      supported: false,
      validation: "invalid",
      error: errorMessage(error),
    };
  }
}

function classifyModel(
  input: Record<string, unknown>,
): { kind: MajikArtifactKind; schemaVersion?: number } {
  if (typeof input.createdAt === "string" && Array.isArray(input.entries)) {
    return {
      kind: "mjksmap",
      ...(typeof input.version === "number" ? { schemaVersion: input.version } : {}),
    };
  }
  if (
    typeof input.signerId === "string" &&
    (typeof input.edSignature === "string" ||
      (Array.isArray(input.keys) && Array.isArray(input.signatures)))
  ) {
    return {
      kind: "signature",
      ...(typeof input.version === "number" ? { schemaVersion: input.version } : {}),
    };
  }
  if (Array.isArray(input.signatures)) {
    return {
      kind: "envelope",
      ...(typeof input.version === "number" ? { schemaVersion: input.version } : {}),
    };
  }
  return { kind: "unknown" };
}

async function validateModel(
  input: Record<string, unknown>,
  kind: MajikArtifactKind,
  version: number | undefined,
): Promise<void> {
  if (version !== 1 && version !== 2) {
    throw new TypeError("Unsupported or missing logical schema version");
  }
  if (kind === "signature") {
    if (version === 1) MajikSignatureRecordV1.fromJSON(input as never);
    else MajikSignatureRecordV2.fromJSON(input);
    return;
  }
  if (kind === "envelope") {
    if (version === 1) MajikSignatureEnvelope.fromJSON(input as never);
    else MajikSignatureEnvelopeV2.fromJSON(input);
    return;
  }
  if (kind === "mjksmap") {
    if (version === 1) MajikSignatureMap.fromJSON(input as never);
    else MajikSignatureMapV2.fromJSON(input as never);
    return;
  }
  throw new TypeError("Unrecognized Majik Signature model");
}

/**
 * Inspect an artifact. Header-only mode does not claim the payload is valid;
 * set validate: true to parse and validate the complete logical structure.
 */
/**
 * Identify a Majik Signature model or binary container.
 * In the default mode, binary inputs are checked using their fixed header only;
 * set validate to true to parse and structurally validate the full artifact.
 * This function does not verify signatures or establish trust.
 */
export async function inspectMajikArtifact(
  input: unknown,
  options: InspectMajikArtifactOptions = {},
): Promise<MajikArtifactInspection> {
  const validate = options.validate ?? false;

  const inspectInstance = (
    kind: MajikArtifactKind,
    schemaVersion: number,
    validateInstance: () => void,
  ): MajikArtifactInspection => {
    if (!validate) {
      return {
        kind,
        schemaVersion,
        encoding: "object",
        supported: true,
        validation: "not-requested",
      };
    }
    try {
      validateInstance();
      return {
        kind,
        schemaVersion,
        encoding: "object",
        supported: true,
        validation: "valid",
      };
    } catch (error) {
      return {
        kind,
        schemaVersion,
        encoding: "object",
        supported: false,
        validation: "invalid",
        error: errorMessage(error),
      };
    }
  };

  if (input instanceof MajikSignatureRecordV1) {
    return inspectInstance("signature", 1, () => input.validate());
  }
  if (input instanceof MajikSignatureRecordV2) {
    return inspectInstance("signature", 2, () => input.validate());
  }
  if (input instanceof MajikSignatureEnvelope) {
    return inspectInstance("envelope", 1, () => input.validate());
  }
  if (input instanceof MajikSignatureEnvelopeV2) {
    return inspectInstance("envelope", 2, () => {
      MajikSignatureEnvelopeV2.fromJSON(input.toJSON());
    });
  }
  if (input instanceof MajikSignatureMap) {
    return inspectInstance("mjksmap", 1, () => input.validate());
  }
  if (input instanceof MajikSignatureMapV2) {
    return inspectInstance("mjksmap", 2, () => input.validate());
  }
  if (
    input instanceof Uint8Array ||
    input instanceof ArrayBuffer ||
    (typeof Blob !== "undefined" && input instanceof Blob)
  ) {
    return inspectBinary(input, validate);
  }

  if (typeof input === "string") {
    let parsed: unknown;
    try {
      parsed = JSON.parse(input);
    } catch (error) {
      return {
        kind: "unknown",
        encoding: "json",
        supported: false,
        validation: "invalid",
        error: errorMessage(error),
      };
    }
    if (!isRecord(parsed)) {
      return {
        kind: "unknown",
        encoding: "json",
        supported: false,
        validation: "invalid",
        error: "JSON root must be an object",
      };
    }
    const classified = classifyModel(parsed);
    const supported =
      classified.kind !== "unknown" &&
      (classified.schemaVersion === 1 || classified.schemaVersion === 2);
    if (!validate) {
      return { ...classified, encoding: "json", supported, validation: "not-requested" };
    }
    if (!supported) {
      return {
        ...classified,
        encoding: "json",
        supported: false,
        validation: "invalid",
        error: "Unsupported or unrecognized Majik Signature JSON model",
      };
    }
    try {
      await validateModel(parsed, classified.kind, classified.schemaVersion);
      return { ...classified, encoding: "json", supported: true, validation: "valid" };
    } catch (error) {
      return {
        ...classified,
        encoding: "json",
        supported: false,
        validation: "invalid",
        error: errorMessage(error),
      };
    }
  }

  if (!isRecord(input)) {
    return {
      kind: "unknown",
      encoding: "unknown",
      supported: false,
      validation: validate ? "invalid" : "not-requested",
      ...(validate ? { error: "Input is not a recognized Majik Signature artifact" } : {}),
    };
  }

  const classified = classifyModel(input);
  const supported =
    classified.kind !== "unknown" &&
    (classified.schemaVersion === 1 || classified.schemaVersion === 2);
  if (!validate) {
    return { ...classified, encoding: "object", supported, validation: "not-requested" };
  }
  if (!supported) {
    return {
      ...classified,
      encoding: "object",
      supported: false,
      validation: "invalid",
      error: "Unsupported or unrecognized Majik Signature object model",
    };
  }
  try {
    await validateModel(input, classified.kind, classified.schemaVersion);
    return { ...classified, encoding: "object", supported: true, validation: "valid" };
  } catch (error) {
    return {
      ...classified,
      encoding: "object",
      supported: false,
      validation: "invalid",
      error: errorMessage(error),
    };
  }
}

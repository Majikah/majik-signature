/**
 * Migration helpers for versioned Majik Signature records and containers.
 * Schema migration never re-signs content: migrated V1 records remain
 * payloadVersion 1 and retain their original verification semantics.
 */
import { MajikSignatureEnvelope } from "../protocol/v1/envelope.js";
import { MajikSignatureRecordV1 } from "../protocol/v1/signature.js";
import { MajikSignatureMap } from "../protocol/v1/mjksmap.js";
import { MajikSignatureRecordV2 } from "../protocol/v2/signature.js";
import { MajikSignatureEnvelopeV2 } from "../protocol/v2/envelope.js";
import { MajikSignatureMapV2 } from "../protocol/v2/mjksmap.js";
import type {
  FileLike,
  MajikSignatureEnvelopeJSON,
  MajikSignatureJSON,
  MjksMapJSON,
} from "../protocol/v1/types.js";
import type {
  MajikSignatureV2JSON,
  MultiSigEnvelopeV2JSON,
} from "../protocol/v2/types.js";
import type { MjksMapV2JSON } from "../protocol/v2/mjksmap.js";
import { inspectMajikArtifact } from "./inspection.js";

/** V1 signature record instance or its JSON wire representation. */
export type SignatureV1Input = MajikSignatureRecordV1 | MajikSignatureJSON;
/** Supported V1 envelope/record forms accepted by the envelope migration helper. */
export type EnvelopeV1Input =
  | MajikSignatureEnvelope
  | MajikSignatureRecordV1
  | MajikSignatureEnvelopeJSON
  | MajikSignatureJSON
  | string;
/** Supported legacy manifest model, JSON, or binary-container inputs. */
export type MjksMapV1Input =
  | MajikSignatureMap
  | MjksMapJSON
  | string
  | Blob
  | Uint8Array
  | ArrayBuffer;

/** Union of supported in-memory, JSON, and binary artifacts accepted by migrateToLatest(). */
export type MigrateToLatestInput =
  | FileLike
  | string
  | SignatureV1Input
  | MajikSignatureV2JSON
  | MajikSignatureRecordV2
  | EnvelopeV1Input
  | MultiSigEnvelopeV2JSON
  | MajikSignatureEnvelopeV2
  | MjksMapV1Input
  | MjksMapV2JSON
  | MajikSignatureMapV2;

/** Discriminated result containing the normalized V2 artifact and current bytes when applicable. */
export type MigratedMajikArtifact =
  | { kind: "signature"; value: MajikSignatureRecordV2 }
  | { kind: "envelope"; value: MajikSignatureEnvelopeV2 }
  | { kind: "mjksig"; value: MajikSignatureEnvelopeV2; bytes: Uint8Array }
  | { kind: "mjksmap"; value: MajikSignatureMapV2; bytes?: Uint8Array };

function isRecord(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function isBinaryInput(value: unknown): value is Blob | Uint8Array | ArrayBuffer {
  return value instanceof Uint8Array ||
    value instanceof ArrayBuffer ||
    (typeof Blob !== "undefined" && value instanceof Blob);
}

/** Normalize a V1 signature record without re-signing it. */
export function migrateSignatureV1ToV2(
  input: SignatureV1Input,
): MajikSignatureRecordV2 {
  const legacy = input instanceof MajikSignatureRecordV1 ? input.toJSON() : input;
  return MajikSignatureRecordV2.fromLegacyJSON(legacy);
}

/**
 * Normalize a V1 envelope, preserving signatures and legacy commitments while
 * converting policy, seal, anchor, and revision metadata to the V2 model.
 */
export function migrateEnvelopeV1ToV2(
  input: EnvelopeV1Input,
): MajikSignatureEnvelopeV2 {
  let legacy: MajikSignatureEnvelope;
  if (input instanceof MajikSignatureEnvelope) {
    legacy = input;
  } else if (input instanceof MajikSignatureRecordV1) {
    legacy = MajikSignatureEnvelope.fromJSON(input.toJSON());
  } else {
    legacy = MajikSignatureEnvelope.fromJSON(input);
  }
  return MajikSignatureEnvelopeV2.fromLegacyJSON(legacy.toJSON());
}

/**
 * Migrate a V1 manifest from a model, JSON string, Blob, Uint8Array, or
 * ArrayBuffer. V2 map construction computes a new SHA3-512 root hash from the
 * normalized V2 payload; no legacy hash is trusted or copied.
 */
export async function migrateMjksmapV1ToV2(
  input: MjksMapV1Input,
): Promise<MajikSignatureMapV2> {
  const normalized = input instanceof ArrayBuffer ? new Uint8Array(input) : input;
  let legacy: MajikSignatureMap;
  if (normalized instanceof MajikSignatureMap) {
    legacy = normalized;
  } else if (typeof normalized === "string") {
    legacy = MajikSignatureMap.fromJSON(normalized);
  } else {
    legacy = await MajikSignatureMap.from(normalized);
  }
  return MajikSignatureMapV2.fromLegacyJSON(legacy.toJSON());
}

/** Migrate a V1 MJKSMAP directly to the current CBOR container bytes. */
/** Migrate a V1 MJKSMAP to its current CBOR container representation. */
export async function migrateMjksmapV1ToV2Bytes(
  input: MjksMapV1Input,
): Promise<Uint8Array> {
  return (await migrateMjksmapV1ToV2(input)).toMJKSMAPBytes();
}

/**
 * Migrate a V1 .mjksig file/container to current V2 CBOR bytes.
 * .mjksig is the serialized envelope, so this validates the source through
 * the V1 parser and delegates the actual conversion to migrateEnvelopeV1ToV2.
 */
export async function migrateMjksigV1ToV2(
  input: FileLike,
): Promise<Uint8Array> {
  const containerVersion = await MajikSignatureEnvelope.getMJKSIGVersion(input);
  if (containerVersion === null) {
    throw new TypeError("Input does not contain an MJKSIG container header");
  }
  const legacy = await MajikSignatureEnvelope.fromMJKSIG(input);
  if (legacy.version !== 1) {
    throw new TypeError(
      "Expected a V1 MJKSIG envelope, received logical version " + legacy.version,
    );
  }
  return migrateEnvelopeV1ToV2(legacy).toMJKSIGBytes();
}

/**
 * Identify and normalize a supported artifact to its latest logical
 * representation. Binary results also contain current CBOR bytes ready to
 * persist. This does not verify signer trust, TSA trust, or cryptographic
 * authenticity.
 */
export async function migrateToLatest(
  input: MigrateToLatestInput,
): Promise<MigratedMajikArtifact> {
  if (typeof input === "string") {
    let parsed: unknown;
    try {
      parsed = JSON.parse(input);
    } catch (error) {
      throw new TypeError(
        "migrateToLatest() expects JSON text when given a string input",
        { cause: error },
      );
    }
    return migrateToLatest(parsed as MigrateToLatestInput);
  }

  if (isBinaryInput(input)) {
    const inspection = await inspectMajikArtifact(input);
    if (!inspection.supported) {
      throw new TypeError(
        inspection.error ?? "Input is not a supported Majik Signature binary container",
      );
    }
    if (inspection.kind === "mjksig") {
      const value = await MajikSignatureEnvelopeV2.fromMJKSIG(input);
      return { kind: "mjksig", value, bytes: value.toMJKSIGBytes() };
    }
    if (inspection.kind === "mjksmap") {
      const bytes = input instanceof ArrayBuffer ? new Uint8Array(input) : input;
      const value = await MajikSignatureMapV2.fromMJKSMAP(bytes);
      return { kind: "mjksmap", value, bytes: value.toMJKSMAPBytes() };
    }
    throw new TypeError("Unsupported Majik Signature binary artifact");
  }

  if (input instanceof MajikSignatureRecordV1) {
    return { kind: "signature", value: migrateSignatureV1ToV2(input) };
  }
  if (input instanceof MajikSignatureRecordV2) {
    return { kind: "signature", value: input };
  }
  if (input instanceof MajikSignatureEnvelope) {
    return { kind: "envelope", value: migrateEnvelopeV1ToV2(input) };
  }
  if (input instanceof MajikSignatureEnvelopeV2) {
    return { kind: "envelope", value: input };
  }
  if (input instanceof MajikSignatureMap) {
    return { kind: "mjksmap", value: await migrateMjksmapV1ToV2(input) };
  }
  if (input instanceof MajikSignatureMapV2) {
    return { kind: "mjksmap", value: input };
  }

  if (!isRecord(input)) {
    throw new TypeError("Unsupported Majik Signature artifact input");
  }

  if (
    typeof input.createdAt === "string" &&
    Array.isArray(input.entries) &&
    (input.version === 1 || input.version === 2)
  ) {
    if (input.version === 1) {
      const legacy = MajikSignatureMap.fromJSON(input as unknown as MjksMapJSON);
      return { kind: "mjksmap", value: await migrateMjksmapV1ToV2(legacy) };
    }
    return {
      kind: "mjksmap",
      value: MajikSignatureMapV2.fromJSON(input as unknown as MjksMapV2JSON),
    };
  }

  if (
    typeof input.signerId === "string" &&
    (typeof input.edSignature === "string" ||
      (Array.isArray(input.keys) && Array.isArray(input.signatures)))
  ) {
    if (input.version === 1) {
      return {
        kind: "signature",
        value: migrateSignatureV1ToV2(input as unknown as MajikSignatureJSON),
      };
    }
    if (input.version === 2) {
      return {
        kind: "signature",
        value: MajikSignatureRecordV2.fromJSON(input as unknown as MajikSignatureV2JSON),
      };
    }
  }

  if (Array.isArray(input.signatures)) {
    if (input.version === 1) {
      return {
        kind: "envelope",
        value: migrateEnvelopeV1ToV2(input as unknown as MajikSignatureEnvelopeJSON),
      };
    }
    if (input.version === 2) {
      return {
        kind: "envelope",
        value: MajikSignatureEnvelopeV2.fromJSON(input as unknown as MultiSigEnvelopeV2JSON),
      };
    }
  }

  throw new TypeError(
    "Unrecognized Majik Signature artifact; expected a signature, envelope, .mjksig, or MJKSMAP",
  );
}

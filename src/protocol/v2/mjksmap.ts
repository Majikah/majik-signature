import type { MajikSignatureMapContract } from "../../core/implementations/contracts/map.contract.js";
/**
 * mjksmap-v2.ts
 *
 * Algorithm-agile MJKSMAP runtime. The outer container framing is unchanged;
 * the logical manifest schema is version 2 and each entry carries a typed
 * HashEntry plus a v2 signature envelope.
 */

import {
  MajikSignatureSerializationError,
  MajikSignatureValidationError,
} from "../../core/errors.js";
import { encodeCBOR, decodeCBOR } from "../../core/cbor/cbor.js";

import { MajikSignatureEnvelopeV2 } from "./envelope.js";
import { mjksMapFromCBOR } from "../../core/cbor/cbor-wire.js";
import type { MjksMapEntry, MjksMapJSON } from "../v1/types.js";
import  {
  type HashEntry,
  type HashAlgorithmId,
  type MajikHashJSON,
  HASH_ALGORITHM_ID,
  MajikHash,
} from "../../core/hash/index.js";
import type { MultiSigEnvelopeV2JSON } from "./types.js";
import {
  MAX_MJKSMAP_BYTES,
  MAX_MJKSMAP_ENTRIES,
  MAX_MJKSMAP_JSON_BYTES,
  MAX_MJKSMAP_PATH_CHARS,
  MJKSMAP_HEADER_LEN,
  MJKSMAP_MAGIC,
  MJKSMAP_MAGIC_LEN,
  MJKSMAP_MEDIA_TYPE,
  MJKSMAP_SUPPORTED_VERSIONS,
  MJKSMAP_VERSION,
  MJKSMAP_JSON_VERSION,
} from "../../core/constants.js";

/** One manifest record binding a normalized file path and digest to its signature envelope. */
export interface MjksMapEntryV2 {
  path: string;
  contentHash: HashEntry;
  size?: number;
  mimeType?: string;
  envelope: MultiSigEnvelopeV2JSON;
}

/**
 * Canonical payload committed by the schema-v2 MJKSMAP integrity hash.
 * The count must equal entries.length; the hash field itself is deliberately
 * excluded from this preimage.
 */
export interface MjksMapV2HashPayload {
  version: 2;
  createdAt: string;
  entries: MjksMapEntryV2[];
  count: number;
}

/** V1-compatible relocation classification for V2 manifests. */
export type MjksMapResolveStatusV2 =
  | "path_match"
  | "path_tampered"
  | "relocated"
  | "not_found";

/** V2 path/content resolution result. */
export interface MjksMapResolveResultV2 {
  status: MjksMapResolveStatusV2;
  entry?: MjksMapEntryV2;
  originalPath?: string;
}

/** JSON representation of a schema-v2 MJKSMAP manifest. */
export interface MjksMapV2JSON {
  version: 2;
  createdAt: string;
  entries: MjksMapEntryV2[];
  hash: MajikHashJSON;
}

/** Read-only V2 manifest input without a supplied root hash; parsing derives it. */
export type MjksMapV2LegacyJSON = Omit<MjksMapV2JSON, "hash">;

/** Result returned when resolving a path or content digest against the manifest. */
export interface MjksMapV2FindResult {
  found: boolean;
  entry?: MjksMapEntryV2;
  hashMatches?: boolean;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return (
    value !== null &&
    typeof value === "object" &&
    !Array.isArray(value) &&
    !(value instanceof Uint8Array)
  );
}

function normalizePath(path: unknown): string {
  if (typeof path !== "string") return "";
  return path
    .replace(/\\/g, "/")
    .trim()
    .replace(/^[a-zA-Z]:/, "")
    .replace(/^\/+/, "");
}

function validatePath(path: unknown): string {
  if (typeof path !== "string" || path.trim().length === 0) {
    throw new MajikSignatureValidationError(
      "MJKSMAP path must be a non-empty string",
      "path",
    );
  }
  if (
    path.length > MAX_MJKSMAP_PATH_CHARS ||
    /[\u0000-\u001f\u007f\u202a-\u202e\u2066-\u2069]/u.test(path)
  ) {
    throw new MajikSignatureValidationError(
      "MJKSMAP path exceeds the supported length or contains unsafe characters",
      "path",
    );
  }
  const normalized = normalizePath(path);
  if (
    !normalized ||
    normalized
      .split("/")
      .some(
        (segment) =>
          segment === ".." || segment === "." || segment.length === 0,
      )
  ) {
    throw new MajikSignatureValidationError(
      "MJKSMAP path must be a safe, normalized relative path",
      "path",
    );
  }
  return normalized;
}

function validateTimestamp(value: unknown): asserts value is string {
  if (
    typeof value !== "string" ||
    !Number.isFinite(Date.parse(value)) ||
    new Date(Date.parse(value)).toISOString() !== value
  ) {
    throw new MajikSignatureValidationError(
      "MJKSMAP.createdAt must be a canonical ISO 8601 timestamp",
      "createdAt",
    );
  }
}

function copyEntry(entry: MjksMapEntryV2): MjksMapEntryV2 {
  return {
    path: entry.path,
    contentHash: { ...entry.contentHash },
    ...(entry.size !== undefined ? { size: entry.size } : {}),
    ...(entry.mimeType !== undefined ? { mimeType: entry.mimeType } : {}),
    envelope: JSON.parse(
      JSON.stringify(entry.envelope),
    ) as MultiSigEnvelopeV2JSON,
  };
}

function hashKey(hash: HashEntry): string {
  return `${hash.alg}:${hash.hash}`;
}

/** Recursively sort JSON object keys while preserving every array's order. */
function sortJsonObjectKeys(value: unknown): unknown {
  if (Array.isArray(value)) return value.map(sortJsonObjectKeys);
  if (!isRecord(value)) return value;

  return Object.fromEntries(
    Object.keys(value)
      .sort()
      .map((key) => [key, sortJsonObjectKeys(value[key])]),
  );
}

function createHashPayload(
  createdAt: string,
  entries: readonly MjksMapEntryV2[],
): MjksMapV2HashPayload {
  return {
    version: 2,
    createdAt,
    entries: entries.map(copyEntry),
    count: entries.length,
  };
}

function computeManifestHash(payload: MjksMapV2HashPayload): MajikHash {
  const canonical = JSON.stringify(sortJsonObjectKeys(payload));
  if (typeof canonical !== "string") {
    throw new MajikSignatureSerializationError(
      "MJKSMAP hash payload could not be serialized",
    );
  }
  return MajikHash.digest(canonical, HASH_ALGORITHM_ID.SHA3_512);
}

function parseEntry(value: unknown, index: number): MjksMapEntryV2 {
  if (!isRecord(value)) {
    throw new MajikSignatureValidationError(
      `MJKSMAP.entries[${index}] must be an object`,
      `entries[${index}]`,
    );
  }

  const path = validatePath(value.path);
  const contentHash = MajikHash.fromJSON(value.contentHash).toJSON();
  const size = value.size;
  const mimeType = value.mimeType;

  if (
    size !== undefined &&
    (typeof size !== "number" || !Number.isSafeInteger(size) || size < 0)
  ) {
    throw new MajikSignatureValidationError(
      `MJKSMAP.entries[${index}].size must be a non-negative safe integer`,
      `entries[${index}].size`,
    );
  }
  if (mimeType !== undefined && typeof mimeType !== "string") {
    throw new MajikSignatureValidationError(
      `MJKSMAP.entries[${index}].mimeType must be a string`,
      `entries[${index}].mimeType`,
    );
  }

  const envelope = MajikSignatureEnvelopeV2.fromJSON(value.envelope);
  if (envelope.signatures.length === 0) {
    throw new MajikSignatureValidationError(
      `MJKSMAP.entries[${index}].envelope must contain at least one signature`,
      `entries[${index}].envelope`,
    );
  }

  return {
    path,
    contentHash,
    ...(size !== undefined ? { size: size as number } : {}),
    ...(mimeType !== undefined ? { mimeType: mimeType as string } : {}),
    envelope: envelope.toJSON(),
  };
}

function legacyEntryToV2(entry: MjksMapEntry): MjksMapEntryV2 {
  return {
    path: validatePath(entry.path),
    contentHash: MajikHash.fromLegacyBase64(
      entry.contentHash,
      "hash:sha-256",
    ).toJSON(),
    ...(entry.size !== undefined ? { size: entry.size } : {}),
    ...(entry.mimeType !== undefined ? { mimeType: entry.mimeType } : {}),
    envelope: MajikSignatureEnvelopeV2.fromLegacyJSON(entry.envelope).toJSON(),
  };
}

function entryToCBOR(entry: MjksMapEntryV2): Record<string, unknown> {
  return {
    path: entry.path,
    contentHash: MajikHash.fromJSON(entry.contentHash).toCBOR(),
    ...(entry.size !== undefined ? { size: entry.size } : {}),
    ...(entry.mimeType !== undefined ? { mimeType: entry.mimeType } : {}),
    envelope: decodeCBOR(
      MajikSignatureEnvelopeV2.fromJSON(entry.envelope).toCBOR(),
    ),
  };
}

/**
 * Immutable, path-indexed v2 batch manifest. It is structural only: resolving
 * a path and checking the file digest does not replace verifying its nested
 * signature envelope with trusted public keys.
 */
export class MajikSignatureMapV2 implements MajikSignatureMapContract<2, MjksMapEntryV2, unknown> {
  readonly #version = 2 as const;
  readonly #createdAt: string;
  readonly #entries: readonly MjksMapEntryV2[];
  readonly #hash: MajikHash;
  readonly #byPath: ReadonlyMap<string, MjksMapEntryV2>;
  readonly #byHash: ReadonlyMap<string, readonly MjksMapEntryV2[]>;

  /** Construct only from normalized and validated manifest data. */
  private constructor(data: MjksMapV2LegacyJSON & { hash?: MajikHashJSON }) {
    const serialized = JSON.stringify(data);
    if (
      typeof serialized !== "string" ||
      new TextEncoder().encode(serialized).byteLength > MAX_MJKSMAP_JSON_BYTES
    ) {
      throw new MajikSignatureSerializationError(
        `MJKSMAP JSON model exceeds the maximum supported size of ${MAX_MJKSMAP_JSON_BYTES} bytes`,
      );
    }

    const entries = data.entries.map((entry, index) =>
      parseEntry(entry, index),
    );
    if (entries.length > MAX_MJKSMAP_ENTRIES) {
      throw new MajikSignatureValidationError(
        `MJKSMAP entry count exceeds the maximum of ${MAX_MJKSMAP_ENTRIES}`,
        "entries",
      );
    }
    const byPath = new Map<string, MjksMapEntryV2>();
    const byHash = new Map<string, MjksMapEntryV2[]>();
    for (const entry of entries) {
      if (byPath.has(entry.path)) {
        throw new MajikSignatureValidationError(
          `Duplicate MJKSMAP path: ${entry.path}`,
          "entries",
        );
      }
      byPath.set(entry.path, entry);
      const key = hashKey(entry.contentHash);
      const existing = byHash.get(key);
      if (existing) existing.push(entry);
      else byHash.set(key, [entry]);
    }

    const expectedHash = computeManifestHash(
      createHashPayload(data.createdAt, entries),
    );
    if (data.hash !== undefined) {
      const suppliedHash = MajikHash.fromJSON(data.hash);
      if (!suppliedHash.equals(expectedHash)) {
        throw new MajikSignatureValidationError(
          "MJKSMAP hash does not match the canonical manifest payload",
          "hash",
        );
      }
    }

    this.#createdAt = data.createdAt;
    this.#entries = Object.freeze(
      entries.map((entry) => Object.freeze(copyEntry(entry))),
    );
    this.#hash = expectedHash;
    this.#byPath = byPath;
    this.#byHash = new Map(
      [...byHash].map(([key, values]) => [key, Object.freeze(values)]),
    );
    Object.freeze(this);
  }

  /** Logical manifest schema version. */
  get version(): 2 {
    return this.#version;
  }
  /** ISO 8601 creation time retained by this manifest. */
  get createdAt(): string {
    return this.#createdAt;
  }
  /** Immutable entries in canonical manifest order. */
  get entries(): readonly MjksMapEntryV2[] {
    return Object.freeze(this.#entries.map(copyEntry));
  }
  /** Number of entries in the manifest. */
  get size(): number {
    return this.#entries.length;
  }
  /** SHA3-512 commitment to this map's canonical manifest payload. */
  get hash(): MajikHashJSON {
    return this.#hash.toJSON();
  }
  /** Immutable SHA3-512 digest value object. */
  get hashValue(): MajikHash {
    return this.#hash;
  }

  /** Create an empty manifest with the supplied timestamp or the current time. */
  static empty(
    createdAt: string = new Date().toISOString(),
  ): MajikSignatureMapV2 {
    validateTimestamp(createdAt);
    return new MajikSignatureMapV2({ version: 2, createdAt, entries: [] });
  }

  /** Parse a JSON object/string as a V2 manifest and validate its root commitment. */
  static fromJSON(
    input: MjksMapV2JSON | MjksMapV2LegacyJSON | string,
  ): MajikSignatureMapV2 {
    let parsed: unknown;
    try {
      if (typeof input === "string") {
        if (
          new TextEncoder().encode(input).byteLength > MAX_MJKSMAP_JSON_BYTES
        ) {
          throw new MajikSignatureSerializationError(
            "MJKSMAP JSON model exceeds its configured size limit",
          );
        }
        parsed = JSON.parse(input);
      } else {
        parsed = JSON.parse(JSON.stringify(input));
      }
    } catch (error) {
      if (error instanceof MajikSignatureSerializationError) throw error;
      throw new MajikSignatureSerializationError(
        "MJKSMAP v2 payload is not valid JSON",
        error,
      );
    }

    if (
      !isRecord(parsed) ||
      parsed.version !== 2 ||
      typeof parsed.createdAt !== "string" ||
      !Array.isArray(parsed.entries)
    ) {
      throw new MajikSignatureSerializationError(
        "Invalid MJKSMAP v2 JSON model",
      );
    }
    const unsupportedField = Object.keys(parsed).find(
      (key) => !["version", "createdAt", "entries", "hash"].includes(key),
    );
    if (unsupportedField) {
      throw new MajikSignatureSerializationError(
        `MJKSMAP v2 JSON contains unsupported field: ${unsupportedField}`,
      );
    }
    validateTimestamp(parsed.createdAt);
    return new MajikSignatureMapV2(
      parsed as unknown as MjksMapV2LegacyJSON & { hash?: MajikHashJSON },
    );
  }

  /** Normalize a legacy logical schema-v1 manifest into the v2 runtime model. */
  static fromLegacyJSON(input: MjksMapJSON): MajikSignatureMapV2 {
    if (!input || input.version !== 1 || !Array.isArray(input.entries)) {
      throw new MajikSignatureSerializationError(
        "Invalid legacy MJKSMAP schema-v1 model",
      );
    }
    validateTimestamp(input.createdAt);
    return MajikSignatureMapV2.fromJSON({
      version: 2,
      createdAt: input.createdAt,
      entries: input.entries.map(legacyEntryToV2),
    });
  }

  /** Parse a V1 or V2 manifest model/container and normalize it to the V2 runtime model. */
  static async from(
    input:
      | MajikSignatureMapV2
      | MjksMapV2JSON
      | MjksMapJSON
      | Blob
      | Uint8Array,
  ): Promise<MajikSignatureMapV2> {
    if (input instanceof MajikSignatureMapV2) return input;
    if (input instanceof Blob || input instanceof Uint8Array) {
      return MajikSignatureMapV2.fromMJKSMAP(input);
    }
    if ((input as MjksMapV2JSON).version === 2) {
      return MajikSignatureMapV2.fromJSON(input as MjksMapV2JSON);
    }
    return MajikSignatureMapV2.fromLegacyJSON(input as MjksMapJSON);
  }

  /** Append or replace by path, preserving all other entries and insertion order. */
  withEntry(entry: MjksMapEntryV2): MajikSignatureMapV2 {
    const normalized = parseEntry(entry, this.#entries.length);
    const found = this.#entries.findIndex(
      (item) => item.path === normalized.path,
    );
    const next =
      found < 0
        ? [...this.#entries, normalized]
        : this.#entries.map((item, index) =>
            index === found ? normalized : item,
          );
    return MajikSignatureMapV2.fromJSON({
      version: 2,
      createdAt: this.#createdAt,
      entries: next,
    });
  }

  /** Return a new manifest with the normalized path removed; the current instance is unchanged. */
  withoutPath(path: string): MajikSignatureMapV2 {
    const normalized = validatePath(path);
    return MajikSignatureMapV2.fromJSON({
      version: 2,
      createdAt: this.#createdAt,
      entries: this.#entries.filter((entry) => entry.path !== normalized),
    });
  }

  /** Resolve one entry by its normalized path, returning undefined when not present. */
  getByPath(path: string): MjksMapEntryV2 | undefined {
    const normalized = validatePath(path);
    const entry = this.#byPath.get(normalized);
    return entry ? copyEntry(entry) : undefined;
  }

  /** Raw entry lookup by validated path; returns a detached copy. */
  getEntry(path: string): MjksMapEntryV2 | undefined {
    return this.getByPath(path);
  }

  /** Whether the validated path exists in this manifest. */
  hasEntry(path: string): boolean {
    return this.#byPath.has(validatePath(path));
  }

  /** Immutable V1-compatible removal alias. */
  withoutEntry(path: string): MajikSignatureMapV2 {
    return this.withoutPath(path);
  }

  /** Resolve the V2 envelope model stored for a path. */
  getEnvelope(path: string): MajikSignatureEnvelopeV2 | null {
    const entry = this.getByPath(path);
    return entry ? MajikSignatureEnvelopeV2.fromJSON(entry.envelope) : null;
  }

  /** Resolve every map entry as a rich V2 envelope model. */
  getAllEnvelopes(): Array<{ path: string; envelope: MajikSignatureEnvelopeV2 }> {
    return this.#entries.map((entry) => ({
      path: entry.path,
      envelope: MajikSignatureEnvelopeV2.fromJSON(entry.envelope),
    }));
  }

  /** Compare file bytes with the entry at an exact path using its digest algorithm. */
  async findEntry(path: string, file: Blob): Promise<MjksMapV2FindResult> {
    const entry = this.getEntry(path);
    if (!entry) return { found: false };
    const bytes = new Uint8Array(await file.arrayBuffer());
    const actual = MajikHash.digest(bytes, entry.contentHash.alg);
    return {
      found: true,
      entry,
      hashMatches: actual.equals(MajikHash.fromJSON(entry.contentHash)),
    };
  }

  /** Find all entries whose algorithm-tagged content hash matches this file. */
  async findEntriesByHash(file: Blob): Promise<MjksMapEntryV2[]> {
    const bytes = new Uint8Array(await file.arrayBuffer());
    const byAlgorithm = new Map<HashAlgorithmId, MajikHash>();
    const matches: MjksMapEntryV2[] = [];
    for (const entry of this.#entries) {
      let digest = byAlgorithm.get(entry.contentHash.alg);
      if (!digest) {
        digest = MajikHash.digest(bytes, entry.contentHash.alg);
        byAlgorithm.set(entry.contentHash.alg, digest);
      }
      if (digest.equals(MajikHash.fromJSON(entry.contentHash))) {
        matches.push(copyEntry(entry));
      }
    }
    return matches;
  }

  /** Resolve by path first, then content digest for relocated files. */
  async resolveEntry(path: string, file: Blob): Promise<MjksMapResolveResultV2> {
    const direct = await this.findEntry(path, file);
    if (direct.found && direct.entry) {
      return direct.hashMatches
        ? { status: "path_match", entry: direct.entry }
        : { status: "path_tampered", entry: direct.entry };
    }
    const matches = await this.findEntriesByHash(file);
    return matches.length > 0
      ? {
          status: "relocated",
          entry: matches[0],
          originalPath: matches[0].path,
        }
      : { status: "not_found" };
  }

  /** Return every entry whose algorithm-tagged content digest equals the supplied hash. */
  findByHash(hash: MajikHash | MajikHashJSON): readonly MjksMapEntryV2[] {
    const normalized =
      hash instanceof MajikHash
        ? hash.toJSON()
        : MajikHash.fromJSON(hash).toJSON();
    return Object.freeze(
      (this.#byHash.get(hashKey(normalized)) ?? []).map(copyEntry),
    );
  }

  /** Check whether bytes at a path match the entry's explicitly tagged digest. */
  resolve(path: string, bytes: Uint8Array): MjksMapV2FindResult {
    const entry = this.getByPath(path);
    if (!entry) return { found: false };
    const actual = MajikHash.digest(bytes, entry.contentHash.alg);
    return {
      found: true,
      entry,
      hashMatches: actual.equals(MajikHash.fromJSON(entry.contentHash)),
    };
  }

  /** Revalidate all entries and the canonical manifest root commitment. */
  validate(): void {
    // Re-run every boundary check against detached JSON copies.
    MajikSignatureMapV2.fromJSON(this.toJSON());
  }

  /** Return whether this manifest passes structural and root-hash validation. */
  isValid(): boolean {
    try {
      this.validate();
      return true;
    } catch {
      return false;
    }
  }

  /** Return a detached JSON snapshot of the V2 manifest. */
  toJSON(): MjksMapV2JSON {
    return {
      version: 2,
      createdAt: this.#createdAt,
      entries: this.#entries.map(copyEntry),
      hash: this.#hash.toJSON(),
    };
  }

  /** Serialize the schema-v2 manifest in the standard CBOR MJKSMAP container. */
  toMJKSMAPBytes(): Uint8Array {
    const payload = encodeCBOR({
      version: 2,
      createdAt: this.#createdAt,
      entries: this.#entries.map(entryToCBOR),
      hash: this.#hash.toCBOR(),
    });
    if (payload.byteLength > MAX_MJKSMAP_BYTES) {
      throw new MajikSignatureSerializationError(
        `MJKSMAP CBOR payload exceeds ${MAX_MJKSMAP_BYTES} bytes`,
      );
    }
    const output = new Uint8Array(MJKSMAP_HEADER_LEN + payload.byteLength);
    output.set(MJKSMAP_MAGIC, 0);
    output[MJKSMAP_MAGIC_LEN] = MJKSMAP_VERSION;
    output[MJKSMAP_MAGIC_LEN + 1] = 0;
    new DataView(output.buffer, output.byteOffset, output.byteLength).setUint32(
      MJKSMAP_MAGIC_LEN + 2,
      payload.byteLength,
      false,
    );
    output.set(payload, MJKSMAP_HEADER_LEN);
    return output;
  }

  /** Return a Blob containing the V2 CBOR MJKSMAP container. */
  toMJKSMAP(): Blob {
    const bytes = this.toMJKSMAPBytes();
    const owned = Uint8Array.from(bytes).buffer as ArrayBuffer;
    return new Blob([owned], { type: MJKSMAP_MEDIA_TYPE });
  }

  /** Check only the MJKSMAP magic prefix; this does not validate its header or payload. */
  static async isMJKSMAP(input: Blob | Uint8Array): Promise<boolean> {
    const header =
      input instanceof Blob
        ? new Uint8Array(await input.slice(0, MJKSMAP_MAGIC_LEN).arrayBuffer())
        : input;
    if (header.length < MJKSMAP_MAGIC_LEN) return false;
    for (let index = 0; index < MJKSMAP_MAGIC_LEN; index++) {
      if (header[index] !== MJKSMAP_MAGIC[index]) return false;
    }
    return true;
  }

  /** Parse a JSON-V1 or CBOR-V2 MJKSMAP container and normalize it to a V2 manifest. */
  static async fromMJKSMAP(
    input: Blob | Uint8Array,
  ): Promise<MajikSignatureMapV2> {
    let raw: Uint8Array;
    if (input instanceof Blob) {
      if (input.size > MAX_MJKSMAP_BYTES + MJKSMAP_HEADER_LEN) {
        throw new MajikSignatureSerializationError(
          "MJKSMAP input exceeds its size limit",
        );
      }
      raw = new Uint8Array(await input.arrayBuffer());
    } else {
      if (input.byteLength > MAX_MJKSMAP_BYTES + MJKSMAP_HEADER_LEN) {
        throw new MajikSignatureSerializationError(
          "MJKSMAP input exceeds its size limit",
        );
      }
      raw = Uint8Array.from(input);
    }

    if (raw.byteLength < MJKSMAP_HEADER_LEN + 1) {
      throw new MajikSignatureSerializationError("MJKSMAP input is too short");
    }
    for (let i = 0; i < MJKSMAP_MAGIC_LEN; i++) {
      if (raw[i] !== MJKSMAP_MAGIC[i]) {
        throw new MajikSignatureSerializationError(
          "Malformed MJKSMAP: magic bytes do not match",
        );
      }
    }
    const containerVersion = raw[MJKSMAP_MAGIC_LEN];
    if (
      !(MJKSMAP_SUPPORTED_VERSIONS as readonly number[]).includes(
        containerVersion,
      )
    ) {
      throw new MajikSignatureSerializationError(
        `Unsupported MJKSMAP container version: ${containerVersion}`,
      );
    }
    if (raw[MJKSMAP_MAGIC_LEN + 1] !== 0) {
      throw new MajikSignatureSerializationError(
        "Malformed MJKSMAP: reserved byte is non-zero",
      );
    }
    const length = new DataView(
      raw.buffer,
      raw.byteOffset,
      raw.byteLength,
    ).getUint32(MJKSMAP_MAGIC_LEN + 2, false);
    const end = MJKSMAP_HEADER_LEN + length;
    if (length === 0 || length > MAX_MJKSMAP_BYTES || end !== raw.byteLength) {
      throw new MajikSignatureSerializationError(
        "Malformed MJKSMAP: invalid payload length",
      );
    }
    const payload = raw.subarray(MJKSMAP_HEADER_LEN, end);

    if (containerVersion === MJKSMAP_JSON_VERSION) {
      let decoded: unknown;
      try {
        decoded = JSON.parse(
          new TextDecoder("utf-8", { fatal: true }).decode(payload),
        );
      } catch (error) {
        throw new MajikSignatureSerializationError(
          "MJKSMAP v1 payload is not valid JSON",
          error,
        );
      }
      return MajikSignatureMapV2.fromLegacyJSON(decoded as MjksMapJSON);
    }

    let decoded: unknown;
    try {
      decoded = decodeCBOR(payload);
    } catch (error) {
      throw new MajikSignatureSerializationError(
        "MJKSMAP v2 payload is not valid CBOR",
        error,
      );
    }
    if (!isRecord(decoded) || !Array.isArray(decoded.entries)) {
      throw new MajikSignatureSerializationError(
        "MJKSMAP CBOR payload has an invalid schema",
      );
    }

    if (decoded.version === 2) {
      const entries = decoded.entries.map((entry, index) => {
        if (!isRecord(entry)) {
          throw new MajikSignatureSerializationError(
            `MJKSMAP.entries[${index}] is malformed`,
          );
        }
        const hash = MajikHash.fromCBOR(entry.contentHash).toJSON();
        let envelope: MultiSigEnvelopeV2JSON;
        if (entry.envelope instanceof Uint8Array) {
          envelope = MajikSignatureEnvelopeV2.fromCBOR(entry.envelope).toJSON();
        } else if (isRecord(entry.envelope)) {
          // A nested CBOR map is the usual decoded representation.
          envelope = MajikSignatureEnvelopeV2.fromCBOR(
            encodeCBOR(entry.envelope),
          ).toJSON();
        } else {
          throw new MajikSignatureSerializationError(
            `MJKSMAP.entries[${index}].envelope is malformed`,
          );
        }
        return {
          path: entry.path as string,
          contentHash: hash,
          ...(entry.size !== undefined ? { size: entry.size as number } : {}),
          ...(entry.mimeType !== undefined
            ? { mimeType: entry.mimeType as string }
            : {}),
          envelope,
        };
      });
      const hash =
        decoded.hash === undefined
          ? undefined
          : MajikHash.fromCBOR(decoded.hash).toJSON();
      return MajikSignatureMapV2.fromJSON({
        version: 2,
        createdAt: decoded.createdAt as string,
        entries,
        ...(hash ? { hash } : {}),
      });
    }

    if (decoded.version === 1) {
      const legacy = mjksMapFromCBOR(decoded);
      return MajikSignatureMapV2.fromLegacyJSON(legacy);
    }

    throw new MajikSignatureSerializationError(
      "Unsupported MJKSMAP logical schema version",
    );
  }
}

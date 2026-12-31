import type { MajikSignatureMapContract } from "../../core/implementations/contracts/map.contract.js";
/**
 * Authenticated V3 MJKSMAP manifest.
 *
 * The outer MJKSMAP binary header retains its existing CBOR container version.
 * The logical manifest schema is version 3 and contains V3 per-file envelopes
 * plus a separate V3 root envelope that authenticates the path/digest index.
 */
import type { KeyId, MajikKey } from "@majikah/majik-key";
import {
  MajikSignatureSerializationError,
  MajikSignatureValidationError,
} from "../../core/errors.js";
import {
  HASH_ALGORITHM_ID,
  MajikHash,
  type HashAlgorithmId,
} from "../../core/hash/index.js";
import {
  MAX_MJKSMAP_BYTES,
  MAX_MJKSMAP_ENTRIES,
  MAX_MJKSMAP_JSON_BYTES,
  MAX_MJKSMAP_PATH_CHARS,
  MJKSMAP_CBOR_VERSION,
  MJKSMAP_HEADER_LEN,
  MJKSMAP_MAGIC,
  MJKSMAP_MAGIC_LEN,
  MJKSMAP_MEDIA_TYPE,
} from "../../core/constants.js";
import {
  buildMJKSMAPManifestPayloadV3,
} from "../../core/payload-v3.js";
import {
  decodeDeterministicCBOR,
  encodeDeterministicCBOR,
} from "../../core/cbor/deterministic.js";
import { MajikSignatureEnvelopeV3 } from "./envelope.js";
import { MajikSignatureV3 } from "./handler.js";
import type {
  EnvelopePolicyOptionsV3,
  EnvelopeVerificationV3,
  ExpectedSignerV3,
  MjksMapEntryV3,
  MjksMapEntryVerificationV3,
  MjksMapResolveResultV3,
  MjksMapV3JSON,
  VerifyEnvelopeOptionsV3,
} from "./types.js";

const ROOT_HASH_ALGORITHM: HashAlgorithmId = HASH_ALGORITHM_ID.SHA3_512;

function isRecord(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === "object" &&
    !Array.isArray(value) && !(value instanceof Uint8Array);
}

function exactKeys(value: Record<string, unknown>, allowed: readonly string[], field: string): void {
  const allowedSet = new Set(allowed);
  const unsupported = Object.keys(value).filter((key) => !allowedSet.has(key));
  if (unsupported.length > 0) {
    throw new MajikSignatureSerializationError(
      field + " contains unsupported field(s): " + unsupported.join(", "),
    );
  }
}

function compareText(a: string, b: string): number {
  return a < b ? -1 : a > b ? 1 : 0;
}

function validateTimestamp(value: unknown, field: string): asserts value is string {
  if (typeof value !== "string" || !Number.isFinite(Date.parse(value)) ||
      new Date(Date.parse(value)).toISOString() !== value) {
    throw new MajikSignatureValidationError(
      field + " must be a canonical ISO 8601 UTC timestamp",
      field,
    );
  }
}

function normalizePath(value: unknown): string {
  if (typeof value !== "string" || value.length === 0 ||
      value.length > MAX_MJKSMAP_PATH_CHARS ||
      /[\u0000-\u001f\u007f\u202a-\u202e\u2066-\u2069]/u.test(value)) {
    throw new MajikSignatureValidationError(
      "MJKSMAP V3 path is empty, too long, or contains unsafe characters",
      "path",
    );
  }
  const path = value.replace(/\\/g, "/").trim().replace(/^[a-zA-Z]:/, "").replace(/^\/+/, "");
  const segments = path.split("/");
  if (!path || segments.some((segment) => segment.length === 0 || segment === "." || segment === "..")) {
    throw new MajikSignatureValidationError(
      "MJKSMAP V3 path must be a safe relative path without dot segments",
      "path",
    );
  }
  return path;
}

function copyEntry(entry: MjksMapEntryV3): MjksMapEntryV3 {
  return {
    path: entry.path,
    contentHash: { ...entry.contentHash },
    ...(entry.size !== undefined ? { size: entry.size } : {}),
    ...(entry.mimeType !== undefined ? { mimeType: entry.mimeType } : {}),
    envelope: JSON.parse(JSON.stringify(entry.envelope)) as MjksMapEntryV3["envelope"],
  };
}

function canonicalEntry(input: unknown, index: number): MjksMapEntryV3 {
  if (!isRecord(input)) {
    throw new MajikSignatureSerializationError("MJKSMAP V3 entry " + index + " is malformed");
  }
  exactKeys(input, ["path", "contentHash", "size", "mimeType", "envelope"], "MJKSMAP V3 entry " + index);
  const path = normalizePath(input.path);
  if (!isRecord(input.contentHash)) {
    throw new MajikSignatureSerializationError("MJKSMAP V3 entry " + index + " contentHash is malformed");
  }
  const contentHash = MajikHash.fromJSON(input.contentHash).toJSON();
  if (input.size !== undefined &&
      (!Number.isSafeInteger(input.size) || (input.size as number) < 0)) {
    throw new MajikSignatureValidationError("MJKSMAP V3 entry size must be a non-negative safe integer", "size");
  }
  if (input.mimeType !== undefined &&
      (typeof input.mimeType !== "string" || input.mimeType.length === 0 || input.mimeType.length > 1024)) {
    throw new MajikSignatureValidationError("MJKSMAP V3 entry mimeType is malformed", "mimeType");
  }
  const envelope = MajikSignatureEnvelopeV3.fromJSON(input.envelope).toJSON();
  if (envelope.signatures.length === 0) {
    throw new MajikSignatureValidationError("MJKSMAP V3 entry envelope must contain at least one signature", "envelope");
  }
  for (const signature of envelope.signatures) {
    if (!MajikHash.fromJSON(signature.contentHash).equals(MajikHash.fromJSON(contentHash))) {
      throw new MajikSignatureValidationError(
        "MJKSMAP V3 entry digest does not match every nested signature content commitment",
        "contentHash",
      );
    }
  }
  return {
    path,
    contentHash,
    ...(input.size !== undefined ? { size: input.size as number } : {}),
    ...(input.mimeType !== undefined ? { mimeType: input.mimeType as string } : {}),
    envelope,
  };
}

function entryToCBOR(entry: MjksMapEntryV3): Record<string, unknown> {
  return {
    path: entry.path,
    contentHash: MajikHash.fromJSON(entry.contentHash).toCBOR(),
    ...(entry.size !== undefined ? { size: entry.size } : {}),
    ...(entry.mimeType !== undefined ? { mimeType: entry.mimeType } : {}),
    envelope: decodeDeterministicCBOR(MajikSignatureEnvelopeV3.fromJSON(entry.envelope).toCBOR()),
  };
}

function entryFromCBOR(input: unknown, index: number): MjksMapEntryV3 {
  if (!isRecord(input) || !isRecord(input.contentHash)) {
    throw new MajikSignatureSerializationError("MJKSMAP V3 CBOR entry " + index + " or its hash map is malformed");
  }
  const hash = MajikHash.fromCBOR(input.contentHash).toJSON();
  if (!isRecord(input.envelope)) {
    throw new MajikSignatureSerializationError("MJKSMAP V3 CBOR entry " + index + " envelope is malformed");
  }
  const envelope = MajikSignatureEnvelopeV3.fromCBOR(encodeDeterministicCBOR(input.envelope)).toJSON();
  return canonicalEntry({
    path: input.path,
    contentHash: hash,
    ...(input.size !== undefined ? { size: input.size } : {}),
    ...(input.mimeType !== undefined ? { mimeType: input.mimeType } : {}),
    envelope,
  }, index);
}

/** Options for creating a V3 MJKSMAP manifest, including its creation time and issuer-selected signing algorithms. */
export interface CreateMjksMapV3Options {
  createdAt?: string;
  issuerAlgorithms?: readonly KeyId[];
  hashAlgorithm?: HashAlgorithmId;
  policy?: EnvelopePolicyOptionsV3;
  timestamp?: string;
  algorithmPolicyProvider?: import("../../core/algorithm-policy/types.js").SignatureAlgorithmPolicyProvider;
}

function canonicalEntries(entries: readonly MjksMapEntryV3[]): MjksMapEntryV3[] {
  if (!Array.isArray(entries) || entries.length > MAX_MJKSMAP_ENTRIES) {
    throw new MajikSignatureValidationError("MJKSMAP V3 entry count exceeds the configured limit", "entries");
  }
  const normalized = entries.map((entry, index) => canonicalEntry(entry, index))
    .sort((a, b) => compareText(a.path, b.path));
  if (new Set(normalized.map((entry) => entry.path)).size !== normalized.length) {
    throw new MajikSignatureValidationError("MJKSMAP V3 paths must be unique", "entries");
  }
  return normalized;
}

/** V3 MJKSMAP builder and verifier. It creates a canonical path-to-content manifest authenticated by an issuer envelope. */
export class MajikSignatureMapV3 implements MajikSignatureMapContract<3, MjksMapEntryV3, unknown> {
  readonly #createdAt: string;
  readonly #entries: readonly MjksMapEntryV3[];
  readonly #rootHash: ReturnType<MajikHash["toJSON"]>;
  readonly #rootEnvelope: MajikSignatureEnvelopeV3;

  private constructor(input: {
    createdAt: string;
    entries: readonly MjksMapEntryV3[];
    rootHash: ReturnType<MajikHash["toJSON"]>;
    rootEnvelope: MajikSignatureEnvelopeV3;
  }) {
    validateTimestamp(input.createdAt, "MJKSMAP V3 createdAt");
    this.#createdAt = input.createdAt;
    this.#entries = Object.freeze(input.entries.map((entry) => Object.freeze(copyEntry(entry))));
    this.#rootHash = Object.freeze({ ...input.rootHash });
    this.#rootEnvelope = input.rootEnvelope;
    Object.freeze(this);
  }

  /** Returns the protocol version implemented by this facade. */
  get version(): 3 { return 3; }
  /** Returns the canonical creation timestamp committed by this manifest. */
  get createdAt(): string { return this.#createdAt; }
  /** Returns the number of file entries in this manifest. */
  get size(): number { return this.#entries.length; }
  /** Returns the normalized, path-sorted V3 manifest entries. */
  get entries(): readonly MjksMapEntryV3[] {
    return Object.freeze(this.#entries.map(copyEntry));
  }
  /** Returns the algorithm-tagged digest committed by the V3 manifest root. */
  get rootHash(): ReturnType<MajikHash["toJSON"]> { return { ...this.#rootHash }; }
  /** Returns the issuer-authenticated envelope that signs the V3 manifest root. */
  get rootEnvelope(): MajikSignatureEnvelopeV3 {
    return MajikSignatureEnvelopeV3.fromJSON(this.#rootEnvelope.toJSON());
  }

  private manifestEntriesCBOR(): Record<string, unknown>[] {
    return this.#entries.map(entryToCBOR);
  }

  private manifestPayload(): Uint8Array {
    return buildMJKSMAPManifestPayloadV3({
      version: 3,
      createdAt: this.#createdAt,
      count: this.#entries.length,
      entries: this.manifestEntriesCBOR(),
    });
  }

  /** Creates a V3 MJKSMAP manifest using the supplied file entries and issuer key. */
  static async create(
    entries: readonly MjksMapEntryV3[],
    issuer: MajikKey,
    options: CreateMjksMapV3Options = {},
  ): Promise<MajikSignatureMapV3> {
    const createdAt = options.createdAt ?? new Date().toISOString();
    validateTimestamp(createdAt, "MJKSMAP V3 createdAt");
    const normalized = canonicalEntries(entries);
    const payload = buildMJKSMAPManifestPayloadV3({
      version: 3,
      createdAt,
      count: normalized.length,
      entries: normalized.map(entryToCBOR),
    });
    const rootHash = MajikHash.digest(payload, ROOT_HASH_ALGORITHM);
    const rootEnvelope = await new MajikSignatureV3().createEnvelope(
      payload,
      issuer,
      {
        ...(options.policy ?? {
          signers: { mode: "open" as const },
          algorithms: { mode: "issuer" as const },
        }),
        ...(options.issuerAlgorithms ? { issuerAlgorithms: options.issuerAlgorithms } : {}),
        hashAlgorithm: options.hashAlgorithm ?? HASH_ALGORITHM_ID.SHA3_512,
        ...(options.timestamp !== undefined ? { timestamp: options.timestamp } : {}),
        contentType: "application/vnd.majikah.mjksmap.manifest.v3",
        ...(options.algorithmPolicyProvider ? { algorithmPolicyProvider: options.algorithmPolicyProvider } : {}),
      },
    );
    return new MajikSignatureMapV3({ createdAt, entries: normalized, rootHash: rootHash.toJSON(), rootEnvelope });
  }

  /** Parses and validates a V3 MJKSMAP JSON representation. */
  static fromJSON(input: MjksMapV3JSON | string): MajikSignatureMapV3 {
    let value: unknown;
    try {
      if (typeof input === "string") {
        if (new TextEncoder().encode(input).byteLength > MAX_MJKSMAP_JSON_BYTES) {
          throw new MajikSignatureSerializationError("MJKSMAP V3 JSON exceeds the configured size limit");
        }
        value = JSON.parse(input);
      } else {
        value = JSON.parse(JSON.stringify(input));
      }
    } catch (error) {
      if (error instanceof MajikSignatureSerializationError) throw error;
      throw new MajikSignatureSerializationError("MJKSMAP V3 input is not valid JSON", error);
    }
    if (!isRecord(value) || value.version !== 3 || typeof value.createdAt !== "string" ||
        !Array.isArray(value.entries) || !isRecord(value.rootHash) || !isRecord(value.rootEnvelope)) {
      throw new MajikSignatureSerializationError("Invalid MJKSMAP V3 JSON model");
    }
    exactKeys(value, ["version", "createdAt", "entries", "rootHash", "rootEnvelope"], "MJKSMAP V3");
    validateTimestamp(value.createdAt, "MJKSMAP V3 createdAt");
    const entries = canonicalEntries(value.entries as MjksMapEntryV3[]);
    const rootHash = MajikHash.fromJSON(value.rootHash).toJSON();
    const rootEnvelope = MajikSignatureEnvelopeV3.fromJSON(value.rootEnvelope);
    const manifest = new MajikSignatureMapV3({ createdAt: value.createdAt, entries, rootHash, rootEnvelope });
    if (!MajikHash.digest(manifest.manifestPayload(), MajikHash.fromJSON(rootHash).alg).equals(MajikHash.fromJSON(rootHash))) {
      throw new MajikSignatureSerializationError("MJKSMAP V3 root hash does not match the canonical manifest payload");
    }
    return manifest;
  }

  /** Returns the canonical JSON representation of this V3 MJKSMAP manifest. */
  toJSON(): MjksMapV3JSON {
    return {
      version: 3,
      createdAt: this.#createdAt,
      entries: this.#entries.map(copyEntry),
      rootHash: { ...this.#rootHash },
      rootEnvelope: this.#rootEnvelope.toJSON(),
    };
  }

  /** Encodes the V3 MJKSMAP manifest using deterministic CBOR. */
  toCBOR(): Uint8Array {
    return encodeDeterministicCBOR({
      version: 3,
      createdAt: this.#createdAt,
      count: this.#entries.length,
      entries: this.manifestEntriesCBOR(),
      rootHash: MajikHash.fromJSON(this.#rootHash).toCBOR(),
      rootEnvelope: decodeDeterministicCBOR(this.#rootEnvelope.toCBOR()),
    });
  }

  /** Encodes this V3 manifest as a complete MJKSMAP container byte sequence. */
  toMJKSMAPBytes(): Uint8Array {
    const payload = this.toCBOR();
    if (payload.byteLength === 0 || payload.byteLength > MAX_MJKSMAP_BYTES) {
      throw new MajikSignatureSerializationError("MJKSMAP V3 payload is empty or exceeds the configured size limit");
    }
    const output = new Uint8Array(MJKSMAP_HEADER_LEN + payload.byteLength);
    output.set(MJKSMAP_MAGIC, 0);
    output[MJKSMAP_MAGIC_LEN] = MJKSMAP_CBOR_VERSION;
    output[MJKSMAP_MAGIC_LEN + 1] = 0;
    new DataView(output.buffer, output.byteOffset, output.byteLength).setUint32(
      MJKSMAP_MAGIC_LEN + 2, payload.byteLength, false,
    );
    output.set(payload, MJKSMAP_HEADER_LEN);
    return output;
  }

  /** Returns this V3 manifest as a Blob containing the MJKSMAP container. */
  toMJKSMAP(): Blob {
    const bytes = this.toMJKSMAPBytes();
    const owned = Uint8Array.from(bytes).buffer as ArrayBuffer;
    return new Blob([owned], { type: MJKSMAP_MEDIA_TYPE });
  }

  /** Decodes and validates a V3 MJKSMAP deterministic-CBOR payload. */
  static fromCBOR(input: Uint8Array | ArrayBuffer): MajikSignatureMapV3 {
    const decoded = decodeDeterministicCBOR(input);
    if (!isRecord(decoded) || decoded.version !== 3 || typeof decoded.createdAt !== "string" ||
        !Array.isArray(decoded.entries) || !isRecord(decoded.rootHash) ||
        !isRecord(decoded.rootEnvelope)) {
      throw new MajikSignatureSerializationError("Invalid MJKSMAP V3 deterministic-CBOR payload");
    }
    exactKeys(decoded, ["version", "createdAt", "count", "entries", "rootHash", "rootEnvelope"], "MJKSMAP V3 CBOR");
    if (decoded.count !== decoded.entries.length || decoded.entries.length > MAX_MJKSMAP_ENTRIES) {
      throw new MajikSignatureSerializationError("MJKSMAP V3 count does not match its bounded entry array");
    }
    const entries = decoded.entries.map(entryFromCBOR);
    const rootEnvelope = MajikSignatureEnvelopeV3.fromCBOR(encodeDeterministicCBOR(decoded.rootEnvelope));
    const rootHash = MajikHash.fromCBOR(decoded.rootHash).toJSON();
    return MajikSignatureMapV3.fromJSON({
      version: 3,
      createdAt: decoded.createdAt,
      entries,
      rootHash,
      rootEnvelope: rootEnvelope.toJSON(),
    });
  }

  /** Decodes a complete MJKSMAP container and parses its V3 manifest. */
  static async fromMJKSMAP(input: Blob | Uint8Array): Promise<MajikSignatureMapV3> {
    const raw = input instanceof Blob
      ? new Uint8Array(await input.arrayBuffer())
      : Uint8Array.from(input);
    if (raw.byteLength < MJKSMAP_HEADER_LEN + 1 ||
        raw.byteLength > MAX_MJKSMAP_BYTES + MJKSMAP_HEADER_LEN) {
      throw new MajikSignatureSerializationError("MJKSMAP V3 input length is invalid");
    }
    for (let i = 0; i < MJKSMAP_MAGIC_LEN; i++) {
      if (raw[i] !== MJKSMAP_MAGIC[i]) throw new MajikSignatureSerializationError("MJKSMAP magic does not match");
    }
    if (raw[MJKSMAP_MAGIC_LEN] !== MJKSMAP_CBOR_VERSION || raw[MJKSMAP_MAGIC_LEN + 1] !== 0) {
      throw new MajikSignatureSerializationError("MJKSMAP V3 requires the supported CBOR container version and zero reserved byte");
    }
    const length = new DataView(raw.buffer, raw.byteOffset, raw.byteLength)
      .getUint32(MJKSMAP_MAGIC_LEN + 2, false);
    if (length === 0 || length > MAX_MJKSMAP_BYTES || MJKSMAP_HEADER_LEN + length !== raw.byteLength) {
      throw new MajikSignatureSerializationError("MJKSMAP V3 payload length is invalid");
    }
    return MajikSignatureMapV3.fromCBOR(raw.subarray(MJKSMAP_HEADER_LEN));
  }

  /** Verifies the canonical manifest root commitment and its issuer envelope. */
  async verifyRoot(options: VerifyEnvelopeOptionsV3 = {}): Promise<EnvelopeVerificationV3> {
    const computed = MajikHash.digest(this.manifestPayload(), MajikHash.fromJSON(this.#rootHash).alg);
    if (!computed.equals(MajikHash.fromJSON(this.#rootHash))) {
      throw new MajikSignatureValidationError("MJKSMAP V3 root hash is invalid", "rootHash");
    }
    return this.#rootEnvelope.verify({
      ...options,
      content: this.manifestPayload(),
    });
  }

  /** Returns the manifest entry whose normalized path matches the supplied path. */
  getByPath(path: string): MjksMapEntryV3 | undefined {
    const normalized = normalizePath(path);
    const entry = this.#entries.find((candidate) => candidate.path === normalized);
    return entry ? copyEntry(entry) : undefined;
  }

  /** Returns the V3 signature envelope associated with the supplied file path. */
  getEnvelope(path: string): MajikSignatureEnvelopeV3 | null {
    const entry = this.getByPath(path);
    return entry ? MajikSignatureEnvelopeV3.fromJSON(entry.envelope) : null;
  }

  /** Resolves a file's bytes against the manifest path and content commitments. */
  async resolveEntry(path: string, content: Uint8Array | Blob): Promise<MjksMapResolveResultV3> {
    const normalized = normalizePath(path);
    const bytes = content instanceof Blob ? new Uint8Array(await content.arrayBuffer()) : content;
    const direct = this.getByPath(normalized);
    if (direct) {
      const actual = MajikHash.digest(bytes, MajikHash.fromJSON(direct.contentHash).alg);
      return actual.equals(MajikHash.fromJSON(direct.contentHash))
        ? { status: "path_match", entry: direct }
        : { status: "path_tampered", entry: direct };
    }
    const matches = this.#entries.filter((entry) =>
      MajikHash.digest(bytes, MajikHash.fromJSON(entry.contentHash).alg)
        .equals(MajikHash.fromJSON(entry.contentHash)),
    );
    return matches.length > 0
      ? { status: "relocated", entry: copyEntry(matches[0]!), originalPath: matches[0]!.path }
      : { status: "not_found" };
  }

  /** Verifies the manifest root, path resolution, file content, and the selected entry envelope. */
  async verifyEntry(
    path: string,
    content: Uint8Array | Blob,
    options: VerifyEnvelopeOptionsV3 = {},
  ): Promise<MjksMapEntryVerificationV3> {
    const rootVerification = await this.verifyRoot(options);
    const resolved = await this.resolveEntry(path, content);
    if (!resolved.entry || (resolved.status !== "path_match" && resolved.status !== "relocated")) {
      return {
        valid: false,
        status: resolved.status,
        rootVerification,
        ...(resolved.entry ? { entry: resolved.entry } : {}),
        ...(resolved.originalPath ? { originalPath: resolved.originalPath } : {}),
        reason: resolved.status === "path_tampered"
          ? "MJKSMAP V3 content does not match the digest committed at this path"
          : "MJKSMAP V3 entry was not found",
      };
    }
    const entryEnvelope = MajikSignatureEnvelopeV3.fromJSON(resolved.entry.envelope);
    const bytes = content instanceof Blob ? new Uint8Array(await content.arrayBuffer()) : content;
    const entryVerification = await entryEnvelope.verify({ ...options, content: bytes });
    return {
      valid: rootVerification.valid && entryVerification.valid,
      status: resolved.status,
      rootVerification,
      entryVerification,
      entry: resolved.entry,
      ...(resolved.originalPath ? { originalPath: resolved.originalPath } : {}),
      ...(!rootVerification.valid ? { reason: rootVerification.reason ?? "MJKSMAP V3 root authentication failed" } : {}),
      ...(rootVerification.valid && !entryVerification.valid ? { reason: entryVerification.reason ?? "MJKSMAP V3 file signature verification failed" } : {}),
    };
  }

  /** Returns a new V3 manifest with the supplied file entry added or replaced. */
  async withEntry(
    entry: MjksMapEntryV3,
    issuer: MajikKey,
    options: CreateMjksMapV3Options = {},
  ): Promise<MajikSignatureMapV3> {
    const next = this.#entries.filter((candidate) => candidate.path !== normalizePath(entry.path)).map(copyEntry);
    next.push(canonicalEntry(entry, next.length));
    return MajikSignatureMapV3.create(next, issuer, {
      ...options,
      createdAt: options.createdAt ?? this.#createdAt,
    });
  }

  /** Returns a new V3 manifest with the selected normalized path removed. */
  async withoutPath(
    path: string,
    issuer: MajikKey,
    options: CreateMjksMapV3Options = {},
  ): Promise<MajikSignatureMapV3> {
    const normalized = normalizePath(path);
    return MajikSignatureMapV3.create(
      this.#entries.filter((entry) => entry.path !== normalized).map(copyEntry),
      issuer,
      { ...options, createdAt: options.createdAt ?? this.#createdAt },
    );
  }
}

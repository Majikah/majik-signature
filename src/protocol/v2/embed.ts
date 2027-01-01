/**
 * majik-embed-v2.ts
 *
 * V2-first file orchestration using the established FormatHandler adapters
 * and the algorithm-agile MajikSignatureRecordV2 / envelope runtime.
 */

import type { MajikKey } from "@majikah/majik-key";
import type { MajikKeyFingerprint } from "@majikah/majik-key";
import type {
  FileLike,
  MajikSignerPublicKeys,
  RevisionCheckStatus,
  RevisionSetVerification,
} from "../v1/types.js";
import type { SignatureOrderResultV2, VerifySignatureOrderV2Options } from "./order.js";
import { verifySignatureOrderV2 } from "./order.js";
import type {
  ExpectedSignerV2,
  FileVersionV2Input,
  MultiSigEnvelopeV2JSON,
  MajikSignatureV2JSON,
  EnvelopePolicyOptionsV2,
  EnvelopeQuorumV2,
  PolicyIntegrityV2,
  PolicyEvaluationV2,
  ChainAnchorV2,
  FileChainVerificationV2,
  RevisionCommitmentResultV2,
  SignatoryInfoV2,
  SignatoriesResultV2,
  SignatoriesFilterV2,
  EnvelopeInfoV2,
  SealInfoV2,
} from "./types.js";
import {
  DEFAULT_SIGNATURE_ALGORITHMS,
  resolveSignatureAlgorithms,
} from "../../core/signature/index.js";
import {
  HASH_ALGORITHM_ID,
  MajikHash,
  type HashAlgorithmId,
  type MajikHashJSON,
} from "../../core/hash/index.js";
import { MAJIK_NOTARY_MEMO_DOMAIN } from "../../core/constants.js";
import {
  MajikSignatureRecordV2,
  type SignOptionsV2,
  type VerificationResultV2,
  type VerifyOptionsV2,
} from "./signature.js";
import {
  MajikSignatureEnvelopeV2,
  type SealVerificationV2,
} from "./envelope.js";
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
import { serializeEmbeddedEnvelopeV2, parseEmbeddedEnvelopeV2 } from "../../core/embed/embedded-envelope-codec-v2.js";
import { MajikSignatureValidationError } from "../../core/errors.js";
import { bytesToBase64 } from "../../core/hash/index.js";

async function stripDetachedBytes(
  handler: FormatHandler,
  bytes: Uint8Array,
): Promise<Uint8Array> {
  return handler.stripDetached
    ? handler.stripDetached(bytes)
    : handler.strip(bytes);
}

function equalBytes(left: Uint8Array, right: Uint8Array): boolean {
  if (left.byteLength !== right.byteLength) return false;
  for (let index = 0; index < left.byteLength; index++) {
    if (left[index] !== right[index]) return false;
  }
  return true;
}

/**
 * Determine whether a detached byte candidate matches the content commitment
 * before deciding that verification is finished. fileContentValid alone is
 * not sufficient for ordinary (non-revisioned) envelopes, where it defaults
 * to true and per-signature hash mismatches are reported in results instead.
 */
function matchesDetachedContentHash(
  bytes: Uint8Array,
  envelope: MajikSignatureEnvelopeV2,
): boolean {
  const latestVersion = envelope.fileVersions.at(-1);
  if (latestVersion) {
    return MajikHash.digest(bytes, latestVersion.contentHash.alg).equals(
      latestVersion.contentHash,
    );
  }

  return (
    envelope.signatures.length > 0 &&
    envelope.signatures.every((signature) =>
      MajikHash.digest(bytes, signature.contentHash.alg).equals(signature.contentHash),
    )
  );
}

/**
 * Return detached byte representations in verification order. New signatures
 * use the primary exact-byte representation; legacy representations are only
 * attempted when the primary candidate does not verify.
 */
async function* detachedByteCandidates(
  handler: FormatHandler,
  bytes: Uint8Array,
  envelope?: MajikSignatureEnvelopeV2,
): AsyncGenerator<Uint8Array> {
  const primary = await stripDetachedBytes(handler, bytes);
  yield primary;

  // Generate legacy ZIP representations lazily. A candidate is only passed
  // to the cryptographic verifier when its digest matches the signed content
  // commitment, avoiding repeated Ed25519/ML-DSA checks for unrelated offsets.
  if (handler.stripDetachedLegacyCandidates) {
    for await (const legacy of handler.stripDetachedLegacyCandidates(bytes)) {
      if (equalBytes(primary, legacy)) continue;
      if (envelope && !matchesDetachedContentHash(legacy, envelope)) continue;
      yield legacy;
    }
    return;
  }

  if (handler.stripDetachedLegacy) {
    const legacy = await handler.stripDetachedLegacy(bytes);
    if (
      !equalBytes(primary, legacy) &&
      (!envelope || matchesDetachedContentHash(legacy, envelope))
    ) {
      yield legacy;
    }
  }
}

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

/** Options for creating or extending a V2 embedded or detached file signature. */
export interface SignFileV2Options extends SignOptionsV2 {
  /** Existing detached or embedded v2 envelope to extend. */
  existingEnvelope?: EnvelopeInputV2;
  /** Exact revision entry supplied by a workflow service; validated against file bytes. */
  fileVersion?: FileVersionV2Input;
  mimeType?: string;
  forceFallback?: boolean;
  /** One versioned issuer policy containing signer admission and algorithm rules. */
  policy?: EnvelopePolicyOptionsV2;
  /** @deprecated Maps to policy.signers when establishing a new envelope. */
  expectedSigners?: readonly ExpectedSignerV2[];
  message?: string;
}

/** Options that define signer trust and format handling during V2 file verification. */
export interface VerifyFileV2Options extends VerifyOptionsV2 {
  /** Verify non-listed signers with embedded keys while keeping their trust source explicit. */
  allowEmbeddedSigners?: boolean;
  /**
   * Require caller-supplied/resolved trusted public keys for every signature.
   * This overrides allowEmbeddedSigners. The cryptographic result remains
   * available separately as cryptographicallyValid.
   */
  requireTrustedSigners?: boolean;
  /** Additional caller-required signer fingerprints; requirements are additive to issuer policy. */
  requiredSigners?: readonly MajikKeyFingerprint[];
  /** Additional caller-required minimum of distinct valid signers. */
  quorum?: EnvelopeQuorumV2;
  mimeType?: string;
  expectedSigners?: readonly ExpectedSignerV2[];
  forceFallback?: boolean;
}

/** Per-signature V2 file result, including where the verification key came from. */
export interface FileSignatureVerificationV2 extends VerificationResultV2 {
  /** Whether the key was supplied by the caller rather than embedded in the envelope. */
  trusted: boolean;
  /** Signature/content verification result before applying signer-trust requirements. */
  cryptographicallyValid: boolean;
  /** Why the signer did not meet a requested trust requirement, when applicable. */
  trustReason?: string;
  keySource: "caller" | "embedded";
  handler: string;
  /** True when this historical signature was checked against its signed commitment, not current bytes. */
  commitmentOnly?: true;
  /** File-version entry matched by this signature, when the envelope is revision-aware. */
  revisionVersion?: number;
}

/** Aggregate outcome for verifying all signatures and envelope integrity in a file. */
export interface FileVerificationV2 {
  /** Overall result after all requested verification and trust requirements. */
  valid: boolean;
  /** Cryptographic and envelope-integrity result, excluding signer identity trust. */
  cryptographicallyValid: boolean;
  /** True only when every signature was checked against caller-supplied trusted keys. */
  trusted: boolean;
  results: FileSignatureVerificationV2[];
  envelope?: MajikSignatureEnvelopeV2;
  handler?: string;
  mimeType?: string;
  policyIntegrity: PolicyIntegrityV2;
  policyEvaluation: PolicyEvaluationV2;
  versionChainIntegrity: { valid: boolean; reason?: string };
  sealIntegrity: SealVerificationV2;
  /** Whether the envelope carries fileVersions and uses revision-aware verification. */
  revisionAware: boolean;
  /** Whether the supplied current file bytes match the latest recorded revision. */
  fileContentValid: boolean;
  reason?: string;
}

/** V2 signing-order options, including caller-trusted TSA public keys. */
export interface VerifyFileOrderV2Options extends VerifyFileV2Options {
  strict?: boolean;
  trustedTsaSigners?: readonly ExpectedSignerV2[];
}

/** Resolver for algorithm-agile V2 signer identities. */
export type ResolveExpectedSignerV2 = (
  signerId: string,
) => ExpectedSignerV2 | MajikSignerPublicKeys | Promise<ExpectedSignerV2 | MajikSignerPublicKeys>;

/** Archive-assisted per-revision result with algorithm and trust-source metadata. */
export interface RevisionCheckResultV2 {
  version: number;
  status: RevisionCheckStatus;
  signerId?: MajikKeyFingerprint;
  reason?: string;
  contentHash?: ReturnType<MajikHash["toJSON"]>;
  keySource?: "caller" | "embedded";
}

/** V2 archive-assisted result. All revision bytes are verified, not just the final file. */
export interface RevisionSetVerificationV2 extends RevisionSetVerification {
  version: 2;
  results: RevisionCheckResultV2[];
  policyIntegrity: PolicyIntegrityV2;
  policyEvaluation: PolicyEvaluationV2;
  versionChainIntegrity: { valid: boolean; reason?: string };
  sealIntegrity: SealVerificationV2;
}

/** Options for verifying archived V2 file revisions. */
export interface VerifyFileRevisionsV2Options extends VerifyFileV2Options {
  /** Resolve a V2 key descriptor or a legacy Ed25519/ML-DSA key pair. */
  resolveExpectedSigner?: ResolveExpectedSignerV2;
  /** @deprecated Use resolveExpectedSigner. Retained for client migration compatibility. */
  resolvePublicKeys?: ResolveExpectedSignerV2;
}

/** Filesystem/browser result returned after signing and embedding a V2 envelope. */
export interface SignFileV2Result {
  blob: Blob;
  envelope: MajikSignatureEnvelopeV2;
  signature: MajikSignatureRecordV2;
  handler: string;
  mimeType: string;
}

/** Result returned when signing a file but keeping the V2 envelope detached. */
export interface SignFileDetachedV2Result {
  /** Clean/unsigned file bytes; the envelope is kept detached. */
  blob: Blob;
  envelope: MajikSignatureEnvelopeV2;
  signature: MajikSignatureRecordV2;
  mjksig: Blob;
  handler: string;
  mimeType: string;
}

/** Accepted in-memory, JSON-model, and binary inputs for a V2 envelope. */
export type EnvelopeInputV2 =
  | MajikSignatureEnvelopeV2
  | MultiSigEnvelopeV2JSON
  | Blob
  | Uint8Array
  | ArrayBuffer;


const MAX_REVISION_FILES_V2 = 10_000;

function findSignatureRevisionIndex(
  versions: readonly MajikSignatureEnvelopeV2["fileVersions"][number][],
  signature: MajikSignatureRecordV2,
): number {
  const candidates = versions
    .map((version, index) => ({ version, index }))
    .filter(({ version }) => version.contentHash.equals(signature.contentHash));
  if (candidates.length === 0) return -1;

  if (!signature.versionChainHash) {
    if (signature.payloadVersion !== 1) return -1;
    const exactTimestamp = candidates.find(
      ({ version }) =>
        version.timestamp === signature.timestamp &&
        (version.createdBy === undefined || version.createdBy === signature.signerId),
    );
    return exactTimestamp?.index ?? candidates[0].index;
  }

  return candidates.find(({ index }) => {
    const expected = MajikSignatureEnvelopeV2.hashFileVersionChain(
      versions.slice(0, index + 1).map((version) => ({
        hashVersion: version.hashVersion,
        version: version.version,
        timestamp: version.timestamp,
        contentHash: version.contentHash.toJSON(),
        ...(version.previousVersionHash
          ? { previousVersionHash: version.previousVersionHash.toJSON() }
          : {}),
        ...(version.createdBy !== undefined
          ? { createdBy: version.createdBy }
          : {}),
        ...(version.message !== undefined ? { message: version.message } : {}),
      })),
      signature.versionChainHash!.alg,
    );
    return expected.equals(signature.versionChainHash!);
  })?.index ?? -1;
}

function expectedSignerFromSignature(
  signature: MajikSignatureRecordV2,
): ExpectedSignerV2 {
  return {
    signerId: signature.signerId,
    keys: signature.keys.map((entry) => ({ ...entry })),
  };
}

function expectedSignerFromLegacyKeys(
  signature: MajikSignatureRecordV2,
  publicKeys: MajikSignerPublicKeys,
): ExpectedSignerV2 | null {
  if (publicKeys.signerId !== signature.signerId) return null;
  const keys = signature.keys.map((entry) => {
    if (entry.id === "classic:ed25519") {
      return { id: entry.id, publicKey: bytesToBase64(publicKeys.edPublicKey) };
    }
    if (entry.id === "pq:ml-dsa-87") {
      return { id: entry.id, publicKey: bytesToBase64(publicKeys.mlDsaPublicKey) };
    }
    return null;
  });
  if (keys.some((entry) => entry === null)) return null;
  return {
    signerId: publicKeys.signerId,
    keys: keys as ExpectedSignerV2["keys"][number][],
  };
}

async function* normalizeRevisionByteCandidates(
  input: FileLike,
  options: { mimeType?: string; forceFallback?: boolean },
  isFinal: boolean,
  detached: boolean,
): AsyncGenerator<Uint8Array> {
  try {
    const prepared = await prepare(input, options);
    const raw = await prepared.handler.extract(prepared.bytes);
    // V1 parity: validate and strip an accidentally embedded envelope before
    // hashing revision bytes; the envelope is never part of content.
    if (raw) parseEmbeddedEnvelopeV2(raw);

    if (detached) {
      for await (const bytes of detachedByteCandidates(prepared.handler, prepared.bytes)) {
        yield bytes;
      }
    } else {
      yield await prepared.handler.strip(prepared.bytes);
    }
  } catch (error) {
    if (isFinal) throw error;
  }
}

function revisionDigestKey(algorithm: string, hash: string): string {
  return `${algorithm}:${hash}`;
}

async function verifyRevisionSetV2(
  envelope: MajikSignatureEnvelopeV2,
  finalFile: FileLike,
  revisions: readonly FileLike[],
  options: VerifyFileRevisionsV2Options,
  detached = false,
): Promise<RevisionSetVerificationV2> {
  if (!Array.isArray(revisions)) {
    throw new TypeError("revisions must be an array of historical file inputs");
  }
  const chain = envelope.fileVersions;
  if (chain.length === 0) {
    throw new MajikSignatureValidationError(
      "The V2 envelope has no fileVersions history to verify",
      "fileVersions",
    );
  }
  if (
    chain.length > MAX_REVISION_FILES_V2 ||
    revisions.length > MAX_REVISION_FILES_V2 - 1 ||
    revisions.length > chain.length - 1
  ) {
    throw new MajikSignatureValidationError(
      `Revision input exceeds the ${MAX_REVISION_FILES_V2}-file safety limit or contains more files than the recorded chain`,
      "revisions",
    );
  }

  const versionChainIntegrity = envelope.verifyVersionChainIntegrity();
  const policyIntegrity = envelope.verifyPolicyIntegrity();
  const sealIntegrity: SealVerificationV2 = envelope.isSealed
    ? envelope.verifySeal()
    : { valid: true, authenticated: false };
  const chainJSON = envelope.toJSON().fileVersions ?? [];

  // Index expected revision hashes once. Each supplied file is then normalized,
  // hashed, verified, and released before moving to the next file so a large
  // archive does not retain every historical byte buffer simultaneously.
  const targetIndices = new Map<string, number[]>();
  const algorithms = new Set<HashAlgorithmId>();
  for (let index = 0; index < chain.length; index++) {
    const hash = chain[index].contentHash.toJSON();
    const key = revisionDigestKey(hash.alg, hash.hash);
    const matches = targetIndices.get(key) ?? [];
    matches.push(index);
    targetIndices.set(key, matches);
    algorithms.add(hash.alg);
  }

  const resultsByVersion: Array<RevisionCheckResultV2 | undefined> =
    new Array(chain.length);
  const expectedById = new Map(
    (options.expectedSigners ?? []).map((signer) => [signer.signerId, signer]),
  );
  const resolver = options.resolveExpectedSigner ?? options.resolvePublicKeys;
  const verifyOptions: VerifyOptionsV2 = {
    ...(options.now ? { now: options.now } : {}),
    ...(options.requiredAlgorithms
      ? { requiredAlgorithms: options.requiredAlgorithms }
      : {}),
  };

  const inputs = [...revisions, finalFile];
  for (let fileIndex = 0; fileIndex < inputs.length; fileIndex++) {
    for await (const bytes of normalizeRevisionByteCandidates(
      inputs[fileIndex],
      options,
      fileIndex === inputs.length - 1,
      detached,
    )) {
      const matchingVersions = new Set<number>();
      for (const algorithm of algorithms) {
        const digest = MajikHash.digest(bytes, algorithm).toJSON();
        const matches = targetIndices.get(revisionDigestKey(digest.alg, digest.hash));
        if (matches) for (const versionIndex of matches) matchingVersions.add(versionIndex);
      }
      if (matchingVersions.size === 0) continue;

      for (const index of matchingVersions) {
        if (resultsByVersion[index]) continue;
        const entry = chain[index];
        const contentHash = entry.contentHash.toJSON();
        if (!versionChainIntegrity.valid) {
          resultsByVersion[index] = {
            version: entry.version,
            status: "chain_broken",
            reason: versionChainIntegrity.reason ?? "V2 revision chain integrity failed",
            contentHash,
          };
          continue;
        }

        const signature = envelope.signatures.find(
          (candidate) =>
            candidate.timestamp === entry.timestamp &&
            (!entry.createdBy || candidate.signerId === entry.createdBy) &&
            candidate.contentHash.equals(entry.contentHash),
        );
        if (!signature) {
          resultsByVersion[index] = {
            version: entry.version,
            status: "unmatched",
            reason: `No signature matches fileVersions[${index}].`,
            contentHash,
          };
          continue;
        }

        if (signature.payloadVersion === 2 && !signature.versionChainHash) {
          resultsByVersion[index] = {
            version: entry.version,
            status: "chain_broken",
            signerId: signature.signerId,
            reason: "V2 revision signature is missing its signed versionChainHash",
            contentHash,
          };
          continue;
        }
        if (signature.versionChainHash) {
          const expectedChainHash = MajikSignatureEnvelopeV2.hashFileVersionChain(
            chainJSON.slice(0, index + 1),
            signature.versionChainHash.alg,
          );
          if (!expectedChainHash.equals(signature.versionChainHash)) {
            resultsByVersion[index] = {
              version: entry.version,
              status: "chain_broken",
              signerId: signature.signerId,
              reason: "versionChainHash does not match this revision's chain state",
              contentHash,
            };
            continue;
          }
        }

        let expectedSigner = expectedById.get(signature.signerId);
        if (!expectedSigner && resolver) {
          try {
            const resolved = await resolver(signature.signerId);
            if ("keys" in resolved) {
              expectedSigner = resolved as ExpectedSignerV2;
            } else {
              const legacySigner = expectedSignerFromLegacyKeys(signature, resolved);
              if (!legacySigner) {
                resultsByVersion[index] = {
                  version: entry.version,
                  status: "signature_invalid",
                  signerId: signature.signerId,
                  reason:
                    resolved.signerId !== signature.signerId
                      ? "Resolved public keys identify a different signer"
                      : "Legacy key resolver cannot represent one or more V2 signature algorithms; return ExpectedSignerV2 instead",
                  contentHash,
                };
                continue;
              }
              expectedSigner = legacySigner;
            }
          } catch (error) {
            resultsByVersion[index] = {
              version: entry.version,
              status: "signature_invalid",
              signerId: signature.signerId,
              reason: error instanceof Error ? error.message : "Trusted key resolution failed",
              contentHash,
            };
            continue;
          }
        }

        const keySource: "caller" | "embedded" = expectedSigner ? "caller" : "embedded";
        if (
          !expectedSigner &&
          options.expectedSigners !== undefined &&
          !options.allowEmbeddedSigners
        ) {
          resultsByVersion[index] = {
            version: entry.version,
            status: "signature_invalid",
            signerId: signature.signerId,
            reason: `No trusted public-key set was supplied for signer ${signature.signerId}`,
            contentHash,
          };
          continue;
        }

        const signer = expectedSigner ?? expectedSignerFromSignature(signature);
        if (signer.signerId !== signature.signerId) {
          resultsByVersion[index] = {
            version: entry.version,
            status: "signature_invalid",
            signerId: signature.signerId,
            reason: "Resolved public keys identify a different signer",
            contentHash,
          };
          continue;
        }

        const verification = await MajikSignatureRecordV2.verify(
          bytes,
          signature,
          signer,
          verifyOptions,
        );
        resultsByVersion[index] = {
          version: entry.version,
          status: verification.valid ? "verified" : "signature_invalid",
          signerId: signature.signerId,
          ...(verification.reason ? { reason: verification.reason } : {}),
          contentHash,
          keySource,
        };
      }
      // A representation that matches at least one recorded revision is the
      // relevant candidate; do not normalize the same document again.
      break;
    }
  }

  const results = chain.map(
    (entry, index) =>
      resultsByVersion[index] ?? {
        version: entry.version,
        status: "unmatched" as const,
        reason: `No supplied file matches fileVersions[${index}].`,
        contentHash: entry.contentHash.toJSON(),
      },
  );

  const verifiedSignerIds = results
    .filter((result) => result.status === "verified" && result.signerId)
    .map((result) => result.signerId!);
  const trustedSignerIds = results
    .filter((result) => result.status === "verified" && result.keySource === "caller" && result.signerId)
    .map((result) => result.signerId!);
  const policyEvaluation = envelope.evaluatePolicyRequirements(
    verifiedSignerIds,
    trustedSignerIds,
    {
      ...(options.requiredSigners !== undefined ? { requiredSigners: options.requiredSigners } : {}),
      ...(options.quorum !== undefined ? { quorum: options.quorum } : {}),
    },
  );

  return {
    version: 2,
    allValid:
      results.length === chain.length &&
      results.every((result) => result.status === "verified") &&
      versionChainIntegrity.valid &&
      policyIntegrity.valid &&
      policyEvaluation.satisfied &&
      sealIntegrity.valid,
    isCompleteSet: results.every((result) => result.status !== "unmatched"),
    results,
    policyIntegrity,
    policyEvaluation,
    versionChainIntegrity,
    sealIntegrity,
  };
}

/** Return the requested signature profile or the package's default V2 algorithm set. */
function selectedIds(algorithms?: readonly string[]): readonly string[] {
  return algorithms ?? DEFAULT_SIGNATURE_ALGORITHMS;
}

/** Lightweight discriminator for V2 envelope JSON; full validation is performed by fromJSON(). */
function isV2EnvelopeJSON(value: unknown): value is MultiSigEnvelopeV2JSON {
  return (
    typeof value === "object" &&
    value !== null &&
    !Array.isArray(value) &&
    (value as Record<string, unknown>).version === 2 &&
    Array.isArray((value as Record<string, unknown>).signatures)
  );
}

/** Resolve an envelope model, JSON object, or MJKSIG container to a validated V2 runtime instance. */
async function resolveEnvelope(
  input: EnvelopeInputV2,
): Promise<MajikSignatureEnvelopeV2> {
  if (input instanceof MajikSignatureEnvelopeV2) return input;
  if (input instanceof Blob || input instanceof Uint8Array || input instanceof ArrayBuffer) {
    return MajikSignatureEnvelopeV2.fromMJKSIG(input);
  }
  if (isV2EnvelopeJSON(input)) return MajikSignatureEnvelopeV2.fromJSON(input);
  throw new MajikSignatureValidationError(
    "Expected a v2 envelope instance, v2 envelope JSON, or MJKSIG container",
    "envelope",
  );
}

/** Normalize file input, determine its MIME type, and select the configured format handler. */
async function prepare(
  file: FileLike,
  options: { mimeType?: string; forceFallback?: boolean } = {},
): Promise<{ bytes: Uint8Array; mimeType: string; handler: FormatHandler }> {
  const bytes = await normalizeToBytes(file);
  const declaredType = file instanceof Blob ? file.type : undefined;
  const mimeType = options.mimeType ?? detectMimeType(bytes, declaredType);
  const handler = options.forceFallback
    ? new FallbackHandler()
    : REGISTRY.resolve(bytes, mimeType);
  return { bytes, mimeType, handler };
}

/** Extract an embedded envelope; return an empty V2 envelope when no payload is present. */
async function readEnvelope(
  handler: FormatHandler,
  bytes: Uint8Array,
): Promise<MajikSignatureEnvelopeV2> {
  const payload = await handler.extract(bytes);
  return payload
    ? parseEmbeddedEnvelopeV2(payload)
    : MajikSignatureEnvelopeV2.empty();
}

/** Validate or derive the next V2 file revision against the prior chain and actual content digest. */
function buildVersionEntry(
  contentHash: MajikHash,
  timestamp: string,
  key: MajikKey,
  previous: MajikSignatureEnvelopeV2["fileVersions"][number] | undefined,
  message: string | undefined,
  supplied?: FileVersionV2Input,
): FileVersionV2Input {
  const expectedVersion = (previous?.version ?? 0) + 1;
  const expectedPreviousHash = previous
    ? MajikSignatureEnvelopeV2.hashFileVersionEntry({
        hashVersion: previous.hashVersion,
        version: previous.version,
        timestamp: previous.timestamp,
        contentHash: previous.contentHash.toJSON(),
        ...(previous.previousVersionHash
          ? { previousVersionHash: previous.previousVersionHash.toJSON() }
          : {}),
        ...(previous.createdBy !== undefined
          ? { createdBy: previous.createdBy }
          : {}),
        ...(previous.message !== undefined ? { message: previous.message } : {}),
      }, contentHash.alg)
    : undefined;

  if (supplied) {
    const suppliedContentHash = MajikHash.fromJSON(supplied.contentHash);
    const suppliedPreviousHash = supplied.previousVersionHash
      ? MajikHash.fromJSON(supplied.previousVersionHash)
      : undefined;
    if (
      supplied.version !== expectedVersion ||
      supplied.createdBy !== key.fingerprint ||
      supplied.timestamp !== timestamp ||
      !suppliedContentHash.equals(contentHash) ||
      (expectedPreviousHash
        ? !suppliedPreviousHash?.equals(expectedPreviousHash)
        : suppliedPreviousHash !== undefined)
    ) {
      throw new MajikSignatureValidationError(
        "The supplied FileVersion must be the next revision, created by the signing key, and match the actual content and previous revision hash",
        "fileVersion",
      );
    }
    return {
      ...supplied,
      contentHash: contentHash.toJSON(),
      ...(expectedPreviousHash
        ? { previousVersionHash: expectedPreviousHash.toJSON() }
        : {}),
    };
  }

  return {
    version: expectedVersion,
    timestamp,
    contentHash: contentHash.toJSON(),
    ...(expectedPreviousHash
      ? { previousVersionHash: expectedPreviousHash.toJSON() }
      : {}),
    createdBy: key.fingerprint,
    ...(message !== undefined ? { message } : {}),
  };
}

/** Index caller-provided expected signers by fingerprint and reject duplicate identities. */
function expectedSignerMap(
  signers: readonly ExpectedSignerV2[] | undefined,
): ReadonlyMap<string, ExpectedSignerV2> | undefined {
  if (signers === undefined) return undefined;
  const map = new Map<string, ExpectedSignerV2>();
  for (const signer of signers) {
    if (map.has(signer.signerId)) {
      throw new MajikSignatureValidationError(
        `Duplicate expected signer ${signer.signerId}`,
        "expectedSigners",
      );
    }
    map.set(signer.signerId, signer);
  }
  return map;
}

/**
 * V2-native file signing and verification.
 *
 * This orchestrator reuses existing binary format handlers but never converts
 * new signature records back to the fixed-field v1 schema.
 */
function chainVerificationFromFileResult(
  verification: FileVerificationV2,
): FileChainVerificationV2 {
  const latestVersion = verification.envelope?.fileVersions.at(-1)?.version;
  const latestResult = verification.results.find(
    (result) =>
      !result.commitmentOnly &&
      (latestVersion === undefined || result.revisionVersion === latestVersion),
  ) ?? verification.results.find((result) => !result.commitmentOnly);

  const latest: VerificationResultV2 = latestResult
    ? {
        valid: latestResult.valid,
        ...(latestResult.signerId ? { signerId: latestResult.signerId } : {}),
        ...(latestResult.contentHash ? { contentHash: latestResult.contentHash } : {}),
        ...(latestResult.algorithms ? { algorithms: latestResult.algorithms } : {}),
        timestamp: latestResult.timestamp,
        ...(latestResult.contentType ? { contentType: latestResult.contentType } : {}),
        ...(latestResult.expired !== undefined ? { expired: latestResult.expired } : {}),
        ...(latestResult.reason ? { reason: latestResult.reason } : {}),
      }
    : {
        valid: false,
        timestamp: new Date().toISOString(),
        reason: "No signature matches the latest recorded file revision",
      };

  const history: RevisionCommitmentResultV2[] = verification.results
    .filter((result) => result.commitmentOnly === true)
    .map((result) => ({
      valid: result.valid,
      ...(result.signerId ? { signerId: result.signerId } : {}),
      ...(result.contentHash ? { contentHash: result.contentHash } : {}),
      ...(result.algorithms ? { algorithms: result.algorithms } : {}),
      timestamp: result.timestamp,
      ...(result.contentType ? { contentType: result.contentType } : {}),
      ...(result.expired !== undefined ? { expired: result.expired } : {}),
      ...(result.reason ? { reason: result.reason } : {}),
      commitmentOnly: true,
      ...(result.revisionVersion !== undefined
        ? { revisionVersion: result.revisionVersion }
        : {}),
    }));

  return {
    latest,
    history,
    chainValid:
      verification.valid &&
      verification.policyIntegrity.valid &&
      verification.versionChainIntegrity.valid &&
      verification.sealIntegrity.valid &&
      verification.fileContentValid,
    policyIntegrity: verification.policyIntegrity,
    policyEvaluation: verification.policyEvaluation,
    versionChainIntegrity: verification.versionChainIntegrity,
    sealIntegrity: {
      valid: verification.sealIntegrity.valid,
      authenticated: false,
      ...(verification.sealIntegrity.reason
        ? { reason: verification.sealIntegrity.reason }
        : {}),
    },
  };
}

/** V2 file-format facade for embedded signatures, detached envelopes, and legacy file workflows. */
export class MajikSignatureEmbedV2 {
  /** Static-only utility class; use its operations or the explicit v1/v2 handlers. */
  private constructor() {}

  /** Build a V2 allowlist identity from registered signature IDs on a MajikKey. */
  static expectedSignerFromKey(
    key: MajikKey,
    algorithms: readonly string[] = DEFAULT_SIGNATURE_ALGORITHMS,
  ): ExpectedSignerV2 {
    const handlers = resolveSignatureAlgorithms(algorithms);
    return {
      signerId: key.fingerprint,
      keys: handlers.map((handler) => ({
        id: handler.keyId,
        publicKey: bytesToBase64(key.getPublicKey(handler.keyId)),
      })),
    };
  }

  /** Embed an existing V2 signature record into a file envelope. */
  static async embed(
    file: FileLike,
    input: MajikSignatureRecordV2 | MajikSignatureV2JSON,
    options: { mimeType?: string; forceFallback?: boolean } = {},
  ): Promise<{
    blob: Blob;
    envelope: MajikSignatureEnvelopeV2;
    handler: string;
    mimeType: string;
  }> {
    const prepared = await prepare(file, options);
    const record = input instanceof MajikSignatureRecordV2
      ? input
      : MajikSignatureRecordV2.fromJSON(input);
    const envelope = await readEnvelope(prepared.handler, prepared.bytes);
    const nextEnvelope = envelope.withSignature(record);
    const originalBytes = await prepared.handler.strip(prepared.bytes);
    const embedded = await prepared.handler.embed(
      originalBytes,
      serializeEmbeddedEnvelopeV2(nextEnvelope),
    );
    return {
      blob: bytesToBlob(embedded, prepared.mimeType),
      envelope: nextEnvelope,
      handler: prepared.handler.name,
      mimeType: prepared.mimeType,
    };
  }

  /** V1-named alias for V2 signFile(). */
  static async signAndEmbed(
    file: FileLike,
    key: MajikKey,
    options: SignFileV2Options = {},
  ): Promise<SignFileV2Result> {
    return MajikSignatureEmbedV2.signFile(file, key, options);
  }

  /** Sign a file, embedding a v2 envelope into the detected file format. */
  static async signFile(
    file: FileLike,
    key: MajikKey,
    options: SignFileV2Options = {},
  ): Promise<SignFileV2Result> {
    const prepared = await prepare(file, options);
    const { bytes, mimeType, handler } = prepared;
    const envelope = options.existingEnvelope
      ? await resolveEnvelope(options.existingEnvelope)
      : await readEnvelope(handler, bytes);
    if (envelope.isSealed) {
      throw new MajikSignatureValidationError(
        "Cannot sign a sealed v2 envelope",
        "envelope",
      );
    }

    const originalBytes = await handler.strip(bytes);
    const algorithms = selectedIds(options.algorithms);
    const handlers = resolveSignatureAlgorithms(algorithms);
    const algorithmIds = handlers.map((entry) => entry.keyId);
    const hashAlgorithm = options.hashAlgorithm ?? HASH_ALGORITHM_ID.SHA_256;

    if (options.policy && options.expectedSigners?.length) {
      throw new TypeError("Use policy.signers instead of combining policy and expectedSigners");
    }
    let nextEnvelope = envelope;
    if (envelope.signatures.length === 0 && !envelope.policy) {
      const policyOptions: EnvelopePolicyOptionsV2 = options.policy ?? {
        signers: options.expectedSigners?.length
          ? { mode: "allowlist", allowedSigners: options.expectedSigners }
          : { mode: "open" },
        algorithms: { mode: "issuer" },
      };
      nextEnvelope = envelope.withPolicy(policyOptions, key.fingerprint);
    } else if (options.policy || options.expectedSigners?.length) {
      throw new TypeError("Only the first signer may establish an envelope policy");
    }

    const signerKeys = MajikSignatureEmbedV2.expectedSignerFromKey(key, algorithmIds).keys;
    nextEnvelope.assertPolicyAllows(key.fingerprint, signerKeys, algorithmIds);
    const policyHash =
      (nextEnvelope.policy?.version === 1 || nextEnvelope.policy?.version === 2) && nextEnvelope.signatures.length === 0
        ? nextEnvelope.createPolicyHash(algorithmIds, hashAlgorithm)
        : undefined;

    const contentHash = MajikHash.digest(originalBytes, hashAlgorithm);
    const timestamp = options.fileVersion?.timestamp ?? options.timestamp ?? new Date().toISOString();

    let allowlistHash: MajikHash | undefined;
    const legacyPolicy = nextEnvelope.policy;
    if (legacyPolicy?.version === 0 &&
        legacyPolicy.issuerSignerId === key.fingerprint &&
        legacyPolicy.signers.mode === "allowlist") {
      allowlistHash = envelope.signatures.length === 0
        ? MajikSignatureEnvelopeV2.hashAllowlist(legacyPolicy.signers.allowedSigners, hashAlgorithm)
        : nextEnvelope.computedAllowlistHash;
    }

    const previous = nextEnvelope.fileVersions[nextEnvelope.fileVersions.length - 1];
    const versionEntry = buildVersionEntry(
      contentHash,
      timestamp,
      key,
      previous,
      options.message,
      options.fileVersion,
    );

    const chain = [
      ...nextEnvelope.fileVersions.map((entry) => ({
        hashVersion: entry.hashVersion,
        version: entry.version,
        timestamp: entry.timestamp,
        contentHash: entry.contentHash.toJSON(),
        ...(entry.previousVersionHash
          ? { previousVersionHash: entry.previousVersionHash.toJSON() }
          : {}),
        ...(entry.createdBy !== undefined ? { createdBy: entry.createdBy } : {}),
        ...(entry.message !== undefined ? { message: entry.message } : {}),
      })),
      { hashVersion: 2 as const, ...versionEntry },
    ];
    const versionChainHash = MajikSignatureEnvelopeV2.hashFileVersionChain(chain, hashAlgorithm);

    const signature = await MajikSignatureRecordV2.sign(originalBytes, key, {
      algorithms: algorithmIds,
      hashAlgorithm,
      ...(policyHash ? { policyHash } : {}),
      contentType: options.contentType ?? mimeType,
      timestamp,
      ...(options.validUntil !== undefined ? { validUntil: options.validUntil } : {}),
      ...(allowlistHash ? { allowlistHash } : {}),
      versionChainHash,
      ...(options.sessionContextHash
        ? { sessionContextHash: options.sessionContextHash }
        : {}),
    });

    nextEnvelope = nextEnvelope
      .withFileVersion(versionEntry)
      .withSignature(signature);

    const embedded = serializeEmbeddedEnvelopeV2(nextEnvelope);
    const signedBytes = await handler.embed(originalBytes, embedded);

    return {
      blob: bytesToBlob(signedBytes, mimeType),
      envelope: nextEnvelope,
      signature,
      handler: handler.name,
      mimeType,
    };
  }

  /** Sign a file without embedding; returns a detached .mjksig sidecar. */
  static async signFileDetached(
    file: FileLike,
    key: MajikKey,
    options: SignFileV2Options = {},
  ): Promise<SignFileDetachedV2Result> {
    const prepared = await prepare(file, options);
    const { bytes, mimeType, handler } = prepared;
    const envelope = options.existingEnvelope
      ? await resolveEnvelope(options.existingEnvelope)
      : await readEnvelope(handler, bytes);
    if (envelope.isSealed) {
      throw new MajikSignatureValidationError(
        "Cannot sign a sealed v2 envelope",
        "envelope",
      );
    }

    const originalBytes = await stripDetachedBytes(handler, bytes);
    const algorithms = selectedIds(options.algorithms);
    const handlers = resolveSignatureAlgorithms(algorithms);
    const algorithmIds = handlers.map((entry) => entry.keyId);
    const hashAlgorithm = options.hashAlgorithm ?? HASH_ALGORITHM_ID.SHA_256;

    if (options.policy && options.expectedSigners?.length) {
      throw new TypeError("Use policy.signers instead of combining policy and expectedSigners");
    }
    let nextEnvelope = envelope;
    if (envelope.signatures.length === 0 && !envelope.policy) {
      const policyOptions: EnvelopePolicyOptionsV2 = options.policy ?? {
        signers: options.expectedSigners?.length
          ? { mode: "allowlist", allowedSigners: options.expectedSigners }
          : { mode: "open" },
        algorithms: { mode: "issuer" },
      };
      nextEnvelope = envelope.withPolicy(policyOptions, key.fingerprint);
    } else if (options.policy || options.expectedSigners?.length) {
      throw new TypeError("Only the first signer may establish an envelope policy");
    }

    const signerKeys = MajikSignatureEmbedV2.expectedSignerFromKey(key, algorithmIds).keys;
    nextEnvelope.assertPolicyAllows(key.fingerprint, signerKeys, algorithmIds);
    const policyHash =
      (nextEnvelope.policy?.version === 1 || nextEnvelope.policy?.version === 2) && nextEnvelope.signatures.length === 0
        ? nextEnvelope.createPolicyHash(algorithmIds, hashAlgorithm)
        : undefined;

    const contentHash = MajikHash.digest(originalBytes, hashAlgorithm);
    const timestamp = options.fileVersion?.timestamp ?? options.timestamp ?? new Date().toISOString();

    let allowlistHash: MajikHash | undefined;
    const legacyPolicy = nextEnvelope.policy;
    if (legacyPolicy?.version === 0 &&
        legacyPolicy.issuerSignerId === key.fingerprint &&
        legacyPolicy.signers.mode === "allowlist") {
      allowlistHash = envelope.signatures.length === 0
        ? MajikSignatureEnvelopeV2.hashAllowlist(legacyPolicy.signers.allowedSigners, hashAlgorithm)
        : nextEnvelope.computedAllowlistHash;
    }

    const previous = nextEnvelope.fileVersions[nextEnvelope.fileVersions.length - 1];
    const versionEntry = buildVersionEntry(
      contentHash,
      timestamp,
      key,
      previous,
      options.message,
      options.fileVersion,
    );

    const chain = [
      ...nextEnvelope.fileVersions.map((entry) => ({
        hashVersion: entry.hashVersion,
        version: entry.version,
        timestamp: entry.timestamp,
        contentHash: entry.contentHash.toJSON(),
        ...(entry.previousVersionHash
          ? { previousVersionHash: entry.previousVersionHash.toJSON() }
          : {}),
        ...(entry.createdBy !== undefined ? { createdBy: entry.createdBy } : {}),
        ...(entry.message !== undefined ? { message: entry.message } : {}),
      })),
      { hashVersion: 2 as const, ...versionEntry },
    ];
    const versionChainHash = MajikSignatureEnvelopeV2.hashFileVersionChain(chain, hashAlgorithm);

    const signature = await MajikSignatureRecordV2.sign(originalBytes, key, {
      algorithms: algorithmIds,
      hashAlgorithm,
      ...(policyHash ? { policyHash } : {}),
      contentType: options.contentType ?? mimeType,
      timestamp,
      ...(options.validUntil !== undefined ? { validUntil: options.validUntil } : {}),
      ...(allowlistHash ? { allowlistHash } : {}),
      versionChainHash,
      ...(options.sessionContextHash
        ? { sessionContextHash: options.sessionContextHash }
        : {}),
    });

    nextEnvelope = nextEnvelope
      .withFileVersion(versionEntry)
      .withSignature(signature);

    return {
      blob: bytesToBlob(originalBytes, mimeType),
      envelope: nextEnvelope,
      signature,
      mjksig: nextEnvelope.toMJKSIG(),
      handler: handler.name,
      mimeType,
    };
  }

  /**
   * Verify V2 signing order for an embedded file.
   * Historical signers are verified against their signed revision commitments;
   * the latest revision is checked against the actual supplied file bytes.
   */
  static async verifyFileOrder(
    file: FileLike,
    expectedOrder: readonly ExpectedSignerV2[],
    options: VerifyFileOrderV2Options = {},
  ): Promise<SignatureOrderResultV2> {
    const prepared = await prepare(file, options);
    const envelope = await readEnvelope(prepared.handler, prepared.bytes);
    const originalBytes = await prepared.handler.strip(prepared.bytes);
    return verifySignatureOrderV2(
      envelope,
      originalBytes,
      expectedOrder,
      options as VerifySignatureOrderV2Options,
    );
  }

  /** Verify V2 signing order against a clean file and a detached envelope. */
  static async verifyDetachedOrder(
    file: FileLike,
    input: EnvelopeInputV2,
    expectedOrder: readonly ExpectedSignerV2[],
    options: VerifyFileOrderV2Options = {},
  ): Promise<SignatureOrderResultV2> {
    const prepared = await prepare(file, options);
    const raw = await prepared.handler.extract(prepared.bytes);
    if (raw) parseEmbeddedEnvelopeV2(raw);
    const envelope = await resolveEnvelope(input);
    let primaryResult: SignatureOrderResultV2 | undefined;

    for await (const originalBytes of detachedByteCandidates(prepared.handler, prepared.bytes, envelope)) {
      const verification = await verifySignatureOrderV2(
        envelope,
        originalBytes,
        expectedOrder,
        options as VerifySignatureOrderV2Options,
      );
      if (matchesDetachedContentHash(originalBytes, envelope)) return verification;
      primaryResult ??= verification;
    }

    return primaryResult!;
  }

  /** Verify every embedded V2 revision against retained historical file bytes. */
  static async verifyFileRevisions(
    finalFile: FileLike,
    revisions: readonly FileLike[],
    options: VerifyFileRevisionsV2Options = {},
  ): Promise<RevisionSetVerificationV2> {
    const prepared = await prepare(finalFile, options);
    const raw = await prepared.handler.extract(prepared.bytes);
    if (!raw) {
      throw new MajikSignatureValidationError(
        "Cannot verify V2 revisions without an embedded signature envelope",
        "file",
      );
    }
    const envelope = parseEmbeddedEnvelopeV2(raw);
    return verifyRevisionSetV2(envelope, finalFile, revisions, options);
  }

  /** Verify retained V2 revision bytes against a detached envelope and sidecar. */
  static async verifyDetachedRevisions(
    finalFile: FileLike,
    revisions: readonly FileLike[],
    input: EnvelopeInputV2,
    options: VerifyFileRevisionsV2Options = {},
  ): Promise<RevisionSetVerificationV2> {
    const envelope = await resolveEnvelope(input);
    return verifyRevisionSetV2(envelope, finalFile, revisions, options, true);
  }

  /** V1-named alias for embedded V2 verification. */
  static async verify(
    file: FileLike,
    options: VerifyFileV2Options = {},
  ): Promise<FileVerificationV2> {
    return MajikSignatureEmbedV2.verifyFile(file, options);
  }

  /** Verify a file using one caller-trusted MajikKey and embedded-key fallback for other signers. */
  static async verifyWithKey(
    file: FileLike,
    key: MajikKey,
    options: Omit<VerifyFileV2Options, "expectedSigners" | "allowEmbeddedSigners"> = {},
  ): Promise<FileVerificationV2> {
    const signer = MajikSignatureEmbedV2.expectedSignerFromKey(key);
    return MajikSignatureEmbedV2.verifyFile(file, {
      ...options,
      expectedSigners: [signer],
      allowEmbeddedSigners: true,
    });
  }

  /** V1-named alias for detached V2 verification. */
  static async verifyDetached(
    file: FileLike,
    input: EnvelopeInputV2,
    options: VerifyFileV2Options = {},
  ): Promise<FileVerificationV2> {
    return MajikSignatureEmbedV2.verifyFileDetached(file, input, options);
  }

  /** Verify detached V2 content using one caller-trusted MajikKey. */
  static async verifyDetachedWithKey(
    file: FileLike,
    input: EnvelopeInputV2,
    key: MajikKey,
    options: Omit<VerifyFileV2Options, "expectedSigners" | "allowEmbeddedSigners"> = {},
  ): Promise<FileVerificationV2> {
    const signer = MajikSignatureEmbedV2.expectedSignerFromKey(key);
    return MajikSignatureEmbedV2.verifyFileDetached(file, input, {
      ...options,
      expectedSigners: [signer],
      allowEmbeddedSigners: true,
    });
  }

  /** Verify every signer in an embedded file; caller keys are preferred when provided. */
  static async verifyFile(
    file: FileLike,
    options: VerifyFileV2Options = {},
  ): Promise<FileVerificationV2> {
    const prepared = await prepare(file, options);
    const envelope = await readEnvelope(prepared.handler, prepared.bytes);
    const originalBytes = await prepared.handler.strip(prepared.bytes);
    return MajikSignatureEmbedV2.verifyDetachedBytes(
      originalBytes,
      envelope,
      prepared.handler.name,
      prepared.mimeType,
      options,
    );
  }

  /** Verify a detached file against a v2 envelope instance, JSON, or MJKSIG sidecar. */
  static async verifyFileDetached(
    file: FileLike,
    input: EnvelopeInputV2,
    options: VerifyFileV2Options = {},
  ): Promise<FileVerificationV2> {
    const prepared = await prepare(file, options);
    const raw = await prepared.handler.extract(prepared.bytes);
    // V1 parity: validate and strip an accidentally embedded envelope before
    // hashing detached file bytes. The detached envelope remains the evidence.
    if (raw) parseEmbeddedEnvelopeV2(raw);
    const envelope = await resolveEnvelope(input);
    let primaryResult: FileVerificationV2 | undefined;

    for await (const candidate of detachedByteCandidates(prepared.handler, prepared.bytes, envelope)) {
      const verification = await MajikSignatureEmbedV2.verifyDetachedBytes(
        candidate,
        envelope,
        prepared.handler.name,
        prepared.mimeType,
        options,
      );

      if (matchesDetachedContentHash(candidate, envelope)) return verification;
      primaryResult ??= verification;
    }

    return primaryResult!;
  }

  /** Verify detached file bytes against every envelope signature and applicable policy/integrity checks. */
  private static async verifyDetachedBytes(
    originalBytes: Uint8Array,
    envelope: MajikSignatureEnvelopeV2,
    handler: string,
    mimeType: string,
    options: VerifyFileV2Options,
  ): Promise<FileVerificationV2> {
    const expected = expectedSignerMap(options.expectedSigners);
    const results: FileSignatureVerificationV2[] = [];
    const versions = envelope.fileVersions;
    const latestVersion = versions.at(-1);
    const revisionAware = versions.length > 0;
    let fileContentValid = true;
    let latestRevisionSignatureFound = false;

    if (revisionAware && latestVersion) {
      const currentHash = MajikHash.digest(
        originalBytes,
        latestVersion.contentHash.alg,
      );
      fileContentValid = currentHash.equals(latestVersion.contentHash);
    }

    if (envelope.signatures.length === 0) {
      results.push({
        valid: false,
        timestamp: new Date().toISOString(),
        reason: "Envelope contains no signatures",
        keySource: "embedded",
        trusted: false,
        cryptographicallyValid: false,
        handler,
      });
    } else {
      for (const signature of envelope.signatures) {
        const trusted = expected?.get(signature.signerId);
        const signer: ExpectedSignerV2 = trusted ?? {
          signerId: signature.signerId,
          keys: signature.keys.map((key) => ({ ...key })),
        };

        let verification: VerificationResultV2;
        let commitmentOnly = false;
        let revisionVersion: number | undefined;

        if (revisionAware) {
          const versionIndex = findSignatureRevisionIndex(versions, signature);
          if (versionIndex < 0) {
            verification = {
              valid: false,
              signerId: signature.signerId,
              contentHash: signature.contentHash.toJSON(),
              timestamp: signature.timestamp,
              reason: "No fileVersions entry matches this signer's signed content",
            };
          } else {
            const version = versions[versionIndex];
            revisionVersion = version.version;
            if (versionIndex === versions.length - 1) {
              latestRevisionSignatureFound = true;
              verification = await MajikSignatureRecordV2.verify(
                originalBytes,
                signature,
                signer,
                options,
              );
              if (!verification.valid) fileContentValid = false;
            } else {
              commitmentOnly = true;
              const committed = await MajikSignatureRecordV2.verifyCommitment(
                signature,
                signer,
                options,
              );
              verification = committed.valid
                ? committed
                : {
                    ...committed,
                    valid: false,
                    reason: committed.reason ?? "Historical signature commitment verification failed",
                  };
            }
          }
        } else {
          verification = await MajikSignatureRecordV2.verify(
            originalBytes,
            signature,
            signer,
            options,
          );
          if (!verification.valid) fileContentValid = false;
        }

        const trustedPolicyFailure =
          !trusted &&
          (options.requireTrustedSigners === true ||
            (options.expectedSigners !== undefined && !options.allowEmbeddedSigners));
        const trustReason = trustedPolicyFailure
          ? `No trusted public-key set was supplied for signer ${signature.signerId}`
          : undefined;
        results.push({
          ...verification,
          cryptographicallyValid: verification.valid,
          trusted: Boolean(trusted),
          ...(trustedPolicyFailure
            ? { valid: false, reason: trustReason, trustReason }
            : {}),
          keySource: trusted ? "caller" : "embedded",
          handler,
          ...(commitmentOnly ? { commitmentOnly: true as const } : {}),
          ...(revisionVersion !== undefined ? { revisionVersion } : {}),
        });
      }
    }

    if (revisionAware && (!latestVersion || !latestRevisionSignatureFound)) {
      fileContentValid = false;
    }

    const policyIntegrity = envelope.verifyPolicyIntegrity();
    const verifiedSignerIds = results
      .filter((result) => result.cryptographicallyValid && result.signerId)
      .map((result) => result.signerId!);
    const trustedSignerIds = results
      .filter((result) => result.cryptographicallyValid && result.trusted && result.signerId)
      .map((result) => result.signerId!);
    const policyEvaluation = envelope.evaluatePolicyRequirements(
      verifiedSignerIds,
      trustedSignerIds,
      {
        ...(options.requiredSigners !== undefined
          ? { requiredSigners: options.requiredSigners }
          : {}),
        ...(options.quorum !== undefined ? { quorum: options.quorum } : {}),
      },
    );
    const baseVersionChainIntegrity = envelope.verifyVersionChainIntegrity();
    const signatureRevisionIntegrity = envelope.verifySignatureRevisionIntegrity();
    const versionChainIntegrity = {
      valid: baseVersionChainIntegrity.valid && signatureRevisionIntegrity.valid,
      ...(!baseVersionChainIntegrity.valid
        ? { reason: baseVersionChainIntegrity.reason }
        : !signatureRevisionIntegrity.valid
          ? { reason: signatureRevisionIntegrity.reason }
          : {}),
    };
    const sealIntegrity: SealVerificationV2 = envelope.isSealed
      ? envelope.verifySeal()
      : { valid: true, authenticated: false };
    const signaturesValid = results.every((result) => result.valid);
    const trusted =
      results.length > 0 &&
      results.every((result) => result.trusted);
    const cryptographicallyValid =
      results.every((result) => result.cryptographicallyValid) &&
      policyIntegrity.valid &&
      versionChainIntegrity.valid &&
      sealIntegrity.valid &&
      fileContentValid;
    const valid =
      signaturesValid &&
      policyIntegrity.valid &&
      policyEvaluation.satisfied &&
      versionChainIntegrity.valid &&
      sealIntegrity.valid &&
      fileContentValid;

    const fileContentReason = revisionAware
      ? !latestRevisionSignatureFound
        ? "No signature matches the latest recorded file revision"
        : !fileContentValid
          ? "The supplied bytes do not match the latest recorded file revision"
          : undefined
      : undefined;

    return {
      valid,
      cryptographicallyValid,
      trusted,
      results,
      envelope,
      handler,
      mimeType,
      policyIntegrity,
      policyEvaluation,
      versionChainIntegrity,
      sealIntegrity,
      revisionAware,
      fileContentValid,
      ...(!valid
        ? {
            reason:
              results.find((result) => !result.valid)?.reason ??
              fileContentReason ??
              policyIntegrity.reason ??
              policyEvaluation.reason ??
              versionChainIntegrity.reason ??
              sealIntegrity.reason ??
              "V2 file verification failed",
          }
        : {}),
    };
  }

  /**
   * Yield detached verification byte candidates in preference order. The
   * legacy ZIP representation is generated only after the primary candidate
   * has failed content verification; new signing never uses the legacy form.
   */
  static async *getUnsignedFileByteCandidates(
    file: FileLike,
    options: { mimeType?: string; forceFallback?: boolean } = {},
  ): AsyncGenerator<{ bytes: Uint8Array; mimeType: string; handler: string }> {
    const prepared = await prepare(file, options);
    for await (const bytes of detachedByteCandidates(prepared.handler, prepared.bytes)) {
      yield {
        bytes,
        mimeType: prepared.mimeType,
        handler: prepared.handler.name,
      };
    }
  }

  /** Return only the primary detached byte representation used for new signing. */
  static async getUnsignedFileBytes(
    file: FileLike,
    options: { mimeType?: string; forceFallback?: boolean } = {},
  ): Promise<{ bytes: Uint8Array; mimeType: string; handler: string }> {
    const prepared = await prepare(file, options);
    const bytes = await stripDetachedBytes(prepared.handler, prepared.bytes);
    return {
      bytes,
      mimeType: prepared.mimeType,
      handler: prepared.handler.name,
    };
  }

  /** V1-named extraction alias; returns null when no embedded envelope exists. */
  static async extract(
    file: FileLike,
    options: { mimeType?: string; forceFallback?: boolean } = {},
  ): Promise<{
    envelope: MajikSignatureEnvelopeV2;
    handler: string;
    mimeType: string;
  } | null> {
    const extracted = await MajikSignatureEmbedV2.extractEnvelope(file, options);
    return extracted.envelope
      ? {
          envelope: extracted.envelope,
          handler: extracted.handler,
          mimeType: extracted.mimeType,
        }
      : null;
  }

  /** Extract the v2 runtime envelope from a signed file. */
  static async extractEnvelope(
    file: FileLike,
    options: { mimeType?: string; forceFallback?: boolean } = {},
  ): Promise<{
    envelope: MajikSignatureEnvelopeV2 | null;
    handler: string;
    mimeType: string;
  }> {
    const prepared = await prepare(file, options);
    const raw = await prepared.handler.extract(prepared.bytes);
    return {
      envelope: raw ? parseEmbeddedEnvelopeV2(raw) : null,
      handler: prepared.handler.name,
      mimeType: prepared.mimeType,
    };
  }

  /** Replace a file's embedded v2 envelope with a sealed envelope. */
  static async sealFile(
    file: FileLike,
    sealedBy: string,
    options: { timestamp?: string; mimeType?: string; forceFallback?: boolean; hashAlgorithm?: HashAlgorithmId } = {},
  ): Promise<{
    blob: Blob;
    envelope: MajikSignatureEnvelopeV2;
    handler: string;
    mimeType: string;
  }> {
    const prepared = await prepare(file, options);
    const raw = await prepared.handler.extract(prepared.bytes);
    if (!raw) {
      throw new MajikSignatureValidationError(
        "Cannot seal a file without an embedded signature envelope",
        "file",
      );
    }
    const envelope = parseEmbeddedEnvelopeV2(raw);
    const sealed = envelope.withSeal(sealedBy, options.timestamp, options.hashAlgorithm);
    const original = await prepared.handler.strip(prepared.bytes);
    const embedded = await prepared.handler.embed(
      original,
      serializeEmbeddedEnvelopeV2(sealed),
    );
    return {
      blob: bytesToBlob(embedded, prepared.mimeType),
      envelope: sealed,
      handler: prepared.handler.name,
      mimeType: prepared.mimeType,
    };
  }

  /** V1-compatible Tier-1 verification of an embedded V2 revision chain. */
  static async verifyFileChain(
    file: FileLike,
    options: VerifyFileV2Options = {},
  ): Promise<FileChainVerificationV2> {
    const prepared = await prepare(file, options);
    const raw = await prepared.handler.extract(prepared.bytes);
    if (!raw) {
      throw new MajikSignatureValidationError(
        "Cannot verify a V2 file chain without an embedded envelope",
        "file",
      );
    }
    const envelope = parseEmbeddedEnvelopeV2(raw);
    if (envelope.fileVersions.length === 0) {
      throw new MajikSignatureValidationError(
        "The V2 envelope has no fileVersions chain to verify",
        "fileVersions",
      );
    }
    const originalBytes = await prepared.handler.strip(prepared.bytes);
    const verification = await MajikSignatureEmbedV2.verifyDetachedBytes(
      originalBytes,
      envelope,
      prepared.handler.name,
      prepared.mimeType,
      options,
    );
    return chainVerificationFromFileResult(verification);
  }

  /** V1-compatible Tier-1 verification of a detached V2 revision chain. */
  static async verifyDetachedChain(
    file: FileLike,
    input: EnvelopeInputV2,
    options: VerifyFileV2Options = {},
  ): Promise<FileChainVerificationV2> {
    const prepared = await prepare(file, options);
    const raw = await prepared.handler.extract(prepared.bytes);
    if (raw) parseEmbeddedEnvelopeV2(raw);
    const envelope = await resolveEnvelope(input);
    if (envelope.fileVersions.length === 0) {
      throw new MajikSignatureValidationError(
        "The detached V2 envelope has no fileVersions chain to verify",
        "fileVersions",
      );
    }
    const originalBytes = await stripDetachedBytes(prepared.handler, prepared.bytes);
    const verification = await MajikSignatureEmbedV2.verifyDetachedBytes(
      originalBytes,
      envelope,
      prepared.handler.name,
      prepared.mimeType,
      options,
    );
    return chainVerificationFromFileResult(verification);
  }

  /** V1-named alias for detached Tier-1 revision-chain verification. */
  static async verifyFileDetachedChain(
    file: FileLike,
    input: EnvelopeInputV2,
    options: VerifyFileV2Options = {},
  ): Promise<FileChainVerificationV2> {
    return MajikSignatureEmbedV2.verifyDetachedChain(file, input, options);
  }

  /** Normalize a mixed sequence of MajikKey instances and trusted V2 signer descriptors. */
  static normalizeExpectedOrder(
    expectedOrder: readonly (MajikKey | ExpectedSignerV2)[],
  ): ExpectedSignerV2[] {
    if (!Array.isArray(expectedOrder)) {
      throw new TypeError("expectedOrder must be an array");
    }
    return expectedOrder.map((entry, index) => {
      if (!entry || typeof entry !== "object") {
        throw new TypeError(`expectedOrder[${index}] is invalid`);
      }
      return "keys" in entry
        ? entry as ExpectedSignerV2
        : MajikSignatureEmbedV2.expectedSignerFromKey(entry as MajikKey);
    });
  }

  /** Extract all V2 signature records from a file; returns [] when unsigned. */
  static async extractFrom(
    file: FileLike,
    options: { mimeType?: string; forceFallback?: boolean } = {},
  ): Promise<MajikSignatureRecordV2[]> {
    const { envelope } = await MajikSignatureEmbedV2.extractEnvelope(file, options);
    return envelope ? [...envelope.signatures] : [];
  }

  /** V1-named alias for removing the embedded V2 envelope. */
  static async strip(
    file: FileLike,
    options: { mimeType?: string; forceFallback?: boolean } = {},
  ): Promise<Blob> {
    return MajikSignatureEmbedV2.stripFrom(file, options);
  }

  /** Remove any embedded V2 envelope and return the original unsigned bytes. */
  static async stripFrom(
    file: FileLike,
    options: { mimeType?: string; forceFallback?: boolean } = {},
  ): Promise<Blob> {
    const prepared = await prepare(file, options);
    const stripped = await prepared.handler.strip(prepared.bytes);
    return bytesToBlob(stripped, prepared.mimeType);
  }

  /** Structural presence check only; does not verify signatures. */
  static async hasSignature(
    file: FileLike,
    options: { mimeType?: string; forceFallback?: boolean } = {},
  ): Promise<boolean> {
    const { envelope } = await MajikSignatureEmbedV2.extractEnvelope(file, options);
    return envelope !== null;
  }

  /** Alias of hasSignature(), matching the V1 file-inspection vocabulary. */
  static async isSigned(
    file: FileLike,
    options: { mimeType?: string; forceFallback?: boolean } = {},
  ): Promise<boolean> {
    return MajikSignatureEmbedV2.hasSignature(file, options);
  }

  /** Read the policy allowlist without verifying signer trust. */
  static async getAllowlist(
    file: FileLike,
    options: { mimeType?: string; forceFallback?: boolean } = {},
  ): Promise<ExpectedSignerV2[] | null> {
    const { envelope } = await MajikSignatureEmbedV2.extractEnvelope(file, options);
    return envelope?.allowlist
      ? envelope.allowlist.map((signer) => ({
          signerId: signer.signerId,
          keys: signer.keys.map((key) => ({ ...key })),
        }))
      : null;
  }

  /** Read all/signed/pending V2 signatory status from an embedded envelope. */
  static async getSignatories(
    file: FileLike,
    options: { mimeType?: string; forceFallback?: boolean } = {},
    filter?: SignatoriesFilterV2,
  ): Promise<SignatoriesResultV2 | null> {
    const { envelope } = await MajikSignatureEmbedV2.extractEnvelope(file, options);
    return envelope?.getSignatories(filter) ?? null;
  }

  /** Returns the expected signers who have already signed the embedded V2 envelope. */
  static async getSignedSignatories(
    file: FileLike,
    options: { mimeType?: string; forceFallback?: boolean } = {},
  ): Promise<SignatoriesResultV2 | null> {
    return MajikSignatureEmbedV2.getSignatories(file, options, "signed");
  }

  /** Returns the expected signers who have not yet signed the embedded V2 envelope. */
  static async getPendingSignatories(
    file: FileLike,
    options: { mimeType?: string; forceFallback?: boolean } = {},
  ): Promise<SignatoriesResultV2 | null> {
    return MajikSignatureEmbedV2.getSignatories(file, options, "pending");
  }

  /** Returns all expected signers represented by the embedded V2 envelope. */
  static async getAllSignatories(
    file: FileLike,
    options: { mimeType?: string; forceFallback?: boolean } = {},
  ): Promise<SignatoriesResultV2 | null> {
    return MajikSignatureEmbedV2.getSignatories(file, options, "all");
  }

  /** Resolve the issuer or first signer without verifying cryptographic trust. */
  static async getIssuer(
    file: FileLike,
    options: { mimeType?: string; forceFallback?: boolean } = {},
  ): Promise<SignatoryInfoV2 | null> {
    const { envelope } = await MajikSignatureEmbedV2.extractEnvelope(file, options);
    return envelope?.resolveIssuer() ?? null;
  }

  /** Return a complete envelope-state snapshot from one parse. */
  static async getEnvelopeInfo(
    file: FileLike,
    options: { mimeType?: string; forceFallback?: boolean } = {},
  ): Promise<EnvelopeInfoV2 | null> {
    const { envelope } = await MajikSignatureEmbedV2.extractEnvelope(file, options);
    return envelope?.getEnvelopeInfo() ?? null;
  }

  /** Reports whether the embedded V2 envelope represents a multi-signature workflow. */
  static async isMultiSig(
    file: FileLike,
    options: { mimeType?: string; forceFallback?: boolean } = {},
  ): Promise<boolean> {
    const { envelope } = await MajikSignatureEmbedV2.extractEnvelope(file, options);
    return envelope?.isMultiSig() ?? false;
  }

  /** Preflight signer admission, including policy and seal rules, without signing. */
  static async canSign(
    file: FileLike,
    signer: MajikKey | ExpectedSignerV2,
    options: { mimeType?: string; forceFallback?: boolean } = {},
  ): Promise<{ permitted: boolean; reason?: string }> {
    const { envelope } = await MajikSignatureEmbedV2.extractEnvelope(file, options);
    if (!envelope) return { permitted: true };
    const expected = typeof signer === "object" && signer !== null && "keys" in signer
      ? signer as ExpectedSignerV2
      : MajikSignatureEmbedV2.expectedSignerFromKey(signer as MajikKey);
    return envelope.canSign(expected);
  }

  /** Alias accepting a MajikKey and returning V1-compatible seal result metadata. */
  static async seal(
    file: FileLike,
    key: MajikKey,
    options: { timestamp?: string; mimeType?: string; forceFallback?: boolean; hashAlgorithm?: HashAlgorithmId } = {},
  ): Promise<{
    blob: Blob;
    sealInfo: SealInfoV2;
    envelope: MajikSignatureEnvelopeV2;
    handler: string;
    mimeType: string;
  }> {
    const result = await MajikSignatureEmbedV2.sealFile(file, key.fingerprint, options);
    const seal = result.envelope.toJSON().seal;
    if (!seal) throw new Error("Sealing did not produce seal metadata");
    return {
      ...result,
      sealInfo: {
        hash: seal.hash,
        timestamp: seal.timestamp,
        sealedBy: seal.sealedBy,
        authenticated: false,
      },
    };
  }

  /** Verifies the integrity of the V2 seal embedded in the file. */
  static async verifySeal(
    file: FileLike,
    options: { mimeType?: string; forceFallback?: boolean } = {},
  ): Promise<SealVerificationV2> {
    const { envelope } = await MajikSignatureEmbedV2.extractEnvelope(file, options);
    if (!envelope) return { valid: false, authenticated: false, reason: "No embedded V2 envelope found" };
    return envelope.verifySeal();
  }

  /** Read the algorithm-tagged seal metadata without recomputing its integrity hash. */
  static async getSealInfo(
    file: FileLike,
    options: { mimeType?: string; forceFallback?: boolean } = {},
  ): Promise<SealInfoV2 | null> {
    const { envelope } = await MajikSignatureEmbedV2.extractEnvelope(file, options);
    const seal = envelope?.toJSON().seal;
    return seal
      ? { hash: seal.hash, timestamp: seal.timestamp, sealedBy: seal.sealedBy, authenticated: false }
      : null;
  }

  /** Reports whether the embedded V2 envelope contains a seal. */
  static async isSealed(
    file: FileLike,
    options: { mimeType?: string; forceFallback?: boolean } = {},
  ): Promise<boolean> {
    const { envelope } = await MajikSignatureEmbedV2.extractEnvelope(file, options);
    return envelope?.isSealed ?? false;
  }

  /**
   * Build the existing Majik Notary v1 memo for SHA3-512 seal hashes.
   * Other V2 digest algorithms require a matching V2 Notary memo protocol.
   */
  static buildChainAnchorMemo(
    sealHash: string | MajikHash | MajikHashJSON,
  ): string {
    let hex: string;
    if (typeof sealHash === "string") {
      hex = sealHash;
      if (!/^[0-9a-f]{128}$/i.test(hex)) {
        throw new TypeError("Legacy Notary memo requires a 128-character SHA3-512 hex seal hash");
      }
    } else {
      const digest = sealHash instanceof MajikHash
        ? sealHash
        : MajikHash.fromJSON(sealHash);
      if (digest.alg !== HASH_ALGORITHM_ID.SHA3_512) {
        throw new TypeError(
          "The existing Majik Notary memo format only supports SHA3-512 seal hashes",
        );
      }
      hex = digest.toJSON().hash;
    }
    return MAJIK_NOTARY_MEMO_DOMAIN + hex.toLowerCase();
  }

  /** Checks whether the embedded V2 envelope has a seal that can be anchored. */
  static async canAnchor(
    file: FileLike,
    options: { mimeType?: string; forceFallback?: boolean } = {},
  ): Promise<{ permitted: boolean; reason?: string }> {
    const { envelope } = await MajikSignatureEmbedV2.extractEnvelope(file, options);
    if (!envelope) {
      return { permitted: false, reason: "Cannot anchor an unsigned file — no V2 envelope found." };
    }
    return envelope.canAnchor();
  }

  /** Embed an already-confirmed anchor record; this does not submit or verify a chain transaction. */
  static async registerChainAnchor(
    file: FileLike,
    anchor: ChainAnchorV2,
    options: { mimeType?: string; forceFallback?: boolean } = {},
  ): Promise<{ blob: Blob; handler: string; mimeType: string }> {
    const prepared = await prepare(file, options);
    const raw = await prepared.handler.extract(prepared.bytes);
    if (!raw) {
      throw new MajikSignatureValidationError(
        "Cannot register a chain anchor on an unsigned file — no V2 envelope found",
        "file",
      );
    }
    const envelope = parseEmbeddedEnvelopeV2(raw);
    const nextEnvelope = envelope.withChainAnchor(anchor);
    const original = await prepared.handler.strip(prepared.bytes);
    const embedded = await prepared.handler.embed(
      original,
      serializeEmbeddedEnvelopeV2(nextEnvelope),
    );
    return {
      blob: bytesToBlob(embedded, prepared.mimeType),
      handler: prepared.handler.name,
      mimeType: prepared.mimeType,
    };
  }

  /** Read all anchor records currently embedded in the V2 envelope. */
  static async getChainAnchors(
    file: FileLike,
    options: { mimeType?: string; forceFallback?: boolean } = {},
  ): Promise<ChainAnchorV2[]> {
    const { envelope } = await MajikSignatureEmbedV2.extractEnvelope(file, options);
    return envelope?.toJSON().chainAnchors ?? [];
  }

  /** Returns the identifiers of registered V2 file-format handlers. */
  static listHandlers(): string[] {
    return REGISTRY.listHandlers();
  }

}

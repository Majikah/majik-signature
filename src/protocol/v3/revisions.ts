/**
 * V3 revision-chain commitments.
 *
 * Each revision hash is committed inside its own V3 signature preimage via
 * versionChainHash. This module verifies the ordered hash chain and, when
 * trusted signer descriptors are provided, each corresponding V3 signature.
 * It never mutates or reinterprets V1/V2 revision artifacts.
 */
import {
  HASH_ALGORITHM_ID,
  MajikHash,
  type HashAlgorithmId,
  type MajikHashJSON,
} from "../../core/hash/index.js";
import { encodeDeterministicCBOR } from "../../core/cbor/deterministic.js";
import { MajikSignatureRecordV3 } from "./signature.js";
import type {
  ExpectedSignerV3,
  MajikSignatureV3JSON,
} from "./types.js";

/** Protocol constant used by the V3 implementation. */
export const MAJIK_REVISION_CHAIN_V3_DOMAIN = "majikah-revision-chain-v3:" as const;

/** Identity and metadata used to build a deterministic V3 revision-chain commitment. */
export interface RevisionChainDescriptorV3 {
  version: 3;
  fileId: string;
  revision: number;
  contentHash: MajikHashJSON;
  signerId: string;
  signedAt: string;
  previousRevisionHash?: MajikHashJSON;
}

/** One signed revision entry in a V3 revision chain, identifying the revision and its predecessor commitment. */
export interface RevisionChainEntryV3 {
  descriptor: RevisionChainDescriptorV3;
  revisionHash: MajikHashJSON;
  signature: MajikSignatureV3JSON;
}

/** Options used to create or extend a V3 revision chain. */
export interface RevisionChainBuildV3Options {
  fileId: string;
  revision: number;
  contentHash: MajikHashJSON;
  signerId: string;
  signedAt: string;
  previousRevisionHash?: MajikHashJSON;
  hashAlgorithm?: HashAlgorithmId;
}

/** Result of checking a V3 revision chain's signatures, ordering, and predecessor links. */
export interface RevisionChainVerificationV3 {
  valid: boolean;
  chainIntegrity: boolean;
  signaturesValid: boolean;
  fileId?: string;
  revisionCount: number;
  verifiedCount: number;
  failedRevisions: number[];
  headHash?: MajikHashJSON;
  reason?: string;
}

function validateIdentifier(value: unknown, field: string): asserts value is string {
  if (typeof value !== "string" || value.trim().length === 0 ||
      value.length > 256 || value.trim() !== value) {
    throw new TypeError(field + " must be a non-empty bounded identifier");
  }
}

function validateTimestamp(value: unknown, field: string): asserts value is string {
  if (typeof value !== "string" || !Number.isFinite(Date.parse(value)) ||
      new Date(Date.parse(value)).toISOString() !== value) {
    throw new TypeError(field + " must be a canonical ISO 8601 UTC timestamp");
  }
}

function canonicalDescriptor(input: RevisionChainBuildV3Options): RevisionChainDescriptorV3 {
  /** Performs the validate identifier operation for this V3 implementation. */
  validateIdentifier(input.fileId, "fileId");
  validateIdentifier(input.signerId, "signerId");
  /** Performs the validate timestamp operation for this V3 implementation. */
  validateTimestamp(input.signedAt, "signedAt");
  if (!Number.isSafeInteger(input.revision) || input.revision < 1 || input.revision > 1_000_000) {
    throw new RangeError("revision must be an integer between 1 and 1000000");
  }
  const contentHash = MajikHash.fromJSON(input.contentHash).toJSON();
  const previousRevisionHash = input.previousRevisionHash
    ? MajikHash.fromJSON(input.previousRevisionHash).toJSON()
    : undefined;
  return {
    version: 3,
    fileId: input.fileId,
    revision: input.revision,
    contentHash,
    signerId: input.signerId,
    signedAt: input.signedAt,
    ...(previousRevisionHash ? { previousRevisionHash } : {}),
  };
}

/** Builds or evaluates build revision chain payload v3 using the V3 protocol rules. */
export function buildRevisionChainPayloadV3(input: RevisionChainDescriptorV3): Uint8Array {
  const descriptor = canonicalDescriptor(input);
  const model = {
    version: 3,
    fileId: descriptor.fileId,
    revision: descriptor.revision,
    contentHash: MajikHash.fromJSON(descriptor.contentHash).toCBOR(),
    signerId: descriptor.signerId,
    signedAt: descriptor.signedAt,
    ...(descriptor.previousRevisionHash
      ? { previousRevisionHash: MajikHash.fromJSON(descriptor.previousRevisionHash).toCBOR() }
      : {}),
  };
  const body = encodeDeterministicCBOR(model);
  const prefix = new TextEncoder().encode(MAJIK_REVISION_CHAIN_V3_DOMAIN);
  const output = new Uint8Array(prefix.byteLength + body.byteLength);
  output.set(prefix);
  output.set(body, prefix.byteLength);
  return output;
}

/** Build the hash that must be passed as versionChainHash when signing a V3 revision. */
export function buildRevisionChainHashV3(
  input: RevisionChainBuildV3Options,
): MajikHash {
  const descriptor = canonicalDescriptor(input);
  return MajikHash.digest(
    buildRevisionChainPayloadV3(descriptor),
    input.hashAlgorithm ?? HASH_ALGORITHM_ID.SHA3_512,
  );
}

/**
 * Verify revision sequence, predecessor links, signed versionChainHash values,
 * and V3 signatures. The caller must supply trusted ExpectedSignerV3
 * descriptors for every revision signer; embedded keys alone are insufficient.
 */
export async function verifyRevisionChainV3(
  entries: readonly RevisionChainEntryV3[],
  expectedSigners: readonly ExpectedSignerV3[],
  options: { now?: Date } = {},
): Promise<RevisionChainVerificationV3> {
  if (!Array.isArray(entries) || entries.length === 0 || entries.length > 100_000) {
    return {
      valid: false,
      chainIntegrity: false,
      signaturesValid: false,
      revisionCount: Array.isArray(entries) ? entries.length : 0,
      verifiedCount: 0,
      failedRevisions: [],
      reason: "V3 revision chain must contain between 1 and 100000 entries",
    };
  }
  const signerMap = new Map(expectedSigners.map((entry) => [entry.signerId, entry]));
  if (signerMap.size !== expectedSigners.length) {
    throw new TypeError("expectedSigners must not contain duplicate signer identities");
  }

  let fileId: string | undefined;
  let previousHash: MajikHash | undefined;
  let chainIntegrity = true;
  let signaturesValid = true;
  let verifiedCount = 0;
  const failedRevisions: number[] = [];
  let headHash: MajikHashJSON | undefined;

  for (let index = 0; index < entries.length; index++) {
    const entry = entries[index]!;
    const descriptor = canonicalDescriptor({
      fileId: entry.descriptor.fileId,
      revision: entry.descriptor.revision,
      contentHash: entry.descriptor.contentHash,
      signerId: entry.descriptor.signerId,
      signedAt: entry.descriptor.signedAt,
      ...(entry.descriptor.previousRevisionHash
        ? { previousRevisionHash: entry.descriptor.previousRevisionHash }
        : {}),
    });
    if (fileId === undefined) fileId = descriptor.fileId;
    const expectedPrevious = previousHash?.toJSON();
    const linked = descriptor.fileId === fileId &&
      descriptor.revision === index + 1 &&
      (expectedPrevious === undefined
        ? descriptor.previousRevisionHash === undefined
        : descriptor.previousRevisionHash !== undefined &&
          MajikHash.fromJSON(descriptor.previousRevisionHash).equals(previousHash!));
    const computedHash = buildRevisionChainHashV3({
      ...descriptor,
      hashAlgorithm: MajikHash.fromJSON(entry.revisionHash).alg,
    });
    const signature = MajikSignatureRecordV3.fromJSON(entry.signature);
    const signatureBound = signature.signerId === descriptor.signerId &&
      signature.timestamp === descriptor.signedAt &&
      signature.contentHash.equals(MajikHash.fromJSON(descriptor.contentHash)) &&
      signature.versionChainHash !== undefined &&
      signature.versionChainHash.equals(computedHash) &&
      computedHash.equals(MajikHash.fromJSON(entry.revisionHash));
    if (!linked || !signatureBound) {
      chainIntegrity = false;
      failedRevisions.push(index + 1);
    }

    const expectedSigner = signerMap.get(signature.signerId);
    if (!expectedSigner) {
      signaturesValid = false;
      if (!failedRevisions.includes(index + 1)) failedRevisions.push(index + 1);
    } else {
      const result = await MajikSignatureRecordV3.verifyHash(
        signature.contentHash,
        signature,
        expectedSigner,
        { ...(options.now ? { now: options.now } : {}) },
      );
      if (result.valid && signatureBound && linked) verifiedCount++;
      else {
        signaturesValid = false;
        if (!failedRevisions.includes(index + 1)) failedRevisions.push(index + 1);
      }
    }
    previousHash = computedHash;
    headHash = computedHash.toJSON();
  }

  const valid = chainIntegrity && signaturesValid && verifiedCount === entries.length;
  return {
    valid,
    chainIntegrity,
    signaturesValid,
    ...(fileId ? { fileId } : {}),
    revisionCount: entries.length,
    verifiedCount,
    failedRevisions,
    ...(headHash ? { headHash } : {}),
    ...(!valid ? { reason: "One or more V3 revision links, commitments, or signatures are invalid or untrusted" } : {}),
  };
}

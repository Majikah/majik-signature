/**
 * majik-signature-envelope-v2.ts
 *
 * Immutable, algorithm-agile multi-signature envelope. All digest-bearing
 * fields are represented internally as MajikHash instances.
 */

import type { KeyId, MajikKeyFingerprint } from "@majikah/majik-key";
import { sha3_512 } from "@noble/hashes/sha3.js";
import {
  HASH_ALGORITHM_ID,
  MajikHash,
  type MajikHashJSON,
  type HashAlgorithmId,
  bytesToBase64,
  base64ToBytes,
} from "../../core/hash/index.js";
import { MajikSignatureRecordV2 } from "./signature.js";
import { encodeCBOR, decodeCBOR } from "../../core/cbor/index.js";
import { envelopeFromCBOR } from "../../core/cbor/cbor-wire.js";

import {
  MAJIK_SEAL_DOMAIN,
  MJKSIG_MAGIC,
  MJKSIG_MAGIC_LEN,
  MJKSIG_HEADER_LEN,
  MJKSIG_JSON_VERSION,
  MJKSIG_SUPPORTED_VERSIONS,
  MJKSIG_VERSION,
  MJKSIG_MEDIA_TYPE,
  MAX_ENVELOPE_BYTES,
  MAX_SIGNATURES_PER_ENVELOPE,
  MAX_ALLOWLIST_ENTRIES,
  MAX_SIGNATURE_ALGORITHMS_PER_RECORD,
  MAX_ALGORITHM_ID_CHARS,
  MAX_CHAIN_ANCHORS,
  MAX_FILE_VERSIONS,
  MAX_FILE_VERSION_MESSAGE_CHARS,
  MAX_CHAIN_ANCHOR_FIELD_CHARS,
  MAX_SIGNER_ID_CHARS,
  MAX_TIMESTAMP_CHARS,
} from "../../core/constants.js";
import { isDenseDataArray, isPlainDataRecord } from "../../core/security/untrusted-input.js";
import type {
  EnvelopeSealV2,
  ExpectedSignerV2,
  SignatoryInfoV2,
  SignatoriesResultV2,
  SignatoriesFilterV2,
  EnvelopeInfoV2,
  ChainAnchorV2,
  FileVersionV2,
  FileVersionV2Input,
  MajikSignatureV2JSON,
  MultiSigEnvelopeV2JSON,
  EnvelopePolicyV2,
  EnvelopePolicyOptionsV2,
  EnvelopePolicyDataV2,
  PolicyIntegrityV2,
  EnvelopeQuorumV2,
  PolicyEvaluationV2,
  PolicyRequirementsInfoV2,
} from "./types.js";
import type { MultiSigEnvelope } from "../v1/types.js";
import { resolveSignatureAlgorithms, SIGNATURE_HANDLER_REGISTRY, SignatureValidator } from "../../core/signature/index.js";
import type { EnvelopeHandler } from "../envelope-handler.js";

const MAJIK_SEAL_V2_DOMAIN = "majik-seal-v2:" as const;

function sameAlgorithms(
  left: readonly string[],
  right: readonly string[],
): boolean {
  const a = [...left].sort(compareText);
  const b = [...right].sort(compareText);
  return a.length === b.length && a.every((value, index) => value === b[index]);
}

function algorithmsAreSubset(
  candidate: readonly string[],
  allowed: readonly string[],
): boolean {
  const permitted = new Set(allowed);
  return candidate.every((algorithm) => permitted.has(algorithm));
}

function canonicalEnvelopePolicy(input: unknown): EnvelopePolicyDataV2 {
  if (
    !isRecord(input) ||
    (input.version !== 0 && input.version !== 1 && input.version !== 2) ||
    typeof input.issuerSignerId !== "string"
  ) {
    throw new TypeError(
      "Envelope policy must include a supported version and issuerSignerId",
    );
  }
  assertExactKeys(
    input,
    input.version === 2
      ? ["version", "issuerSignerId", "signers", "algorithms", "requiredSigners", "quorum"]
      : ["version", "issuerSignerId", "signers", "algorithms"],
    "policy",
  );
  if (
    canonicalBase64(input.issuerSignerId, "policy.issuerSignerId", 32)
      .byteLength !== 32
  ) {
    throw new TypeError(
      "policy.issuerSignerId must encode a 32-byte fingerprint",
    );
  }
  if (
    !isRecord(input.signers) ||
    typeof input.signers.mode !== "string" ||
    !isRecord(input.algorithms) ||
    typeof input.algorithms.mode !== "string"
  ) {
    throw new TypeError(
      "Envelope policy requires signers and algorithms rules",
    );
  }

  let signers: EnvelopePolicyDataV2["signers"];
  if (input.signers.mode === "open") {
    assertExactKeys(input.signers, ["mode"], "policy.signers");
    signers = Object.freeze({ mode: "open" });
  } else if (input.signers.mode === "allowlist") {
    assertExactKeys(
      input.signers,
      ["mode", "allowedSigners"],
      "policy.signers",
    );
    if (
      !isDenseDataArray(input.signers.allowedSigners, MAX_ALLOWLIST_ENTRIES) ||
      input.signers.allowedSigners.length === 0
    ) {
      throw new TypeError(
        "Signer allowlist mode requires a non-empty allowedSigners array",
      );
    }
    const allowedSigners = input.signers.allowedSigners
      .map((entry) => canonicalSigner(entry as ExpectedSignerV2))
      .sort((a, b) => compareText(a.signerId, b.signerId));
    if (
      new Set(allowedSigners.map((entry) => entry.signerId)).size !==
      allowedSigners.length
    ) {
      throw new TypeError(
        "Policy allowedSigners must not contain duplicate signer IDs",
      );
    }
    if (
      !allowedSigners.some((entry) => entry.signerId === input.issuerSignerId)
    ) {
      throw new TypeError("Policy signer allowlist must include its issuer");
    }
    signers = Object.freeze({
      mode: "allowlist",
      allowedSigners: Object.freeze(
        allowedSigners.map((entry) => Object.freeze(copySigner(entry))),
      ),
    });
  } else {
    throw new TypeError("Unsupported policy.signers mode");
  }

  let algorithms: EnvelopePolicyDataV2["algorithms"];
  if (input.algorithms.mode === "issuer" || input.algorithms.mode === "open") {
    assertExactKeys(input.algorithms, ["mode"], "policy.algorithms");
    algorithms = Object.freeze({ mode: input.algorithms.mode });
  } else if (input.algorithms.mode === "allowlist") {
    assertExactKeys(
      input.algorithms,
      ["mode", "allowedAlgorithms"],
      "policy.algorithms",
    );
    if (
      !isDenseDataArray(
        input.algorithms.allowedAlgorithms,
        MAX_SIGNATURE_ALGORITHMS_PER_RECORD,
      ) ||
      input.algorithms.allowedAlgorithms.length === 0 ||
      input.algorithms.allowedAlgorithms.some((id) => typeof id !== "string")
    ) {
      throw new TypeError(
        "Algorithm allowlist mode requires a non-empty allowedAlgorithms array",
      );
    }
    const ids = input.algorithms.allowedAlgorithms as string[];
    if (new Set(ids).size !== ids.length) {
      throw new TypeError("Policy allowedAlgorithms must be unique");
    }
    const handlers = resolveSignatureAlgorithms(ids as KeyId[]);
    algorithms = Object.freeze({
      mode: "allowlist",
      allowedAlgorithms: Object.freeze(
        handlers.map((handler) => handler.keyId).sort(compareText),
      ),
    });
  } else {
    throw new TypeError("Unsupported policy.algorithms mode");
  }

  if (input.version === 0) {
    if (signers.mode !== "allowlist" || algorithms.mode !== "open") {
      throw new TypeError(
        "Legacy policy version 0 only represents the pre-policy signer allowlist",
      );
    }
    return Object.freeze({
      version: 0,
      issuerSignerId: input.issuerSignerId,
      signers,
      algorithms,
    });
  }

  if (input.version === 1) {
    return Object.freeze({
      version: 1,
      issuerSignerId: input.issuerSignerId,
      signers,
      algorithms,
    });
  }

  let requiredSigners: string[] | undefined;
  const requiredSignerInput: unknown = input.requiredSigners;
  if (requiredSignerInput !== undefined) {
    if (
      !isDenseDataArray(requiredSignerInput, MAX_ALLOWLIST_ENTRIES) ||
      !Array.isArray(requiredSignerInput) ||
      requiredSignerInput.length === 0 ||
      requiredSignerInput.some((entry: unknown) => typeof entry !== "string")
    ) {
      throw new TypeError("Policy requiredSigners must be a non-empty array of signer fingerprints");
    }
    requiredSigners = (requiredSignerInput as string[]).map((entry: string, index: number) => {
      const fingerprint = canonicalBase64(entry, `policy.requiredSigners[${index}]`, 32);
      if (fingerprint.byteLength !== 32) {
        throw new TypeError(`policy.requiredSigners[${index}] must encode a 32-byte fingerprint`);
      }
      return entry;
    }).sort(compareText);
    if (new Set(requiredSigners).size !== requiredSigners.length) {
      throw new TypeError("Policy requiredSigners must not contain duplicate signer IDs");
    }
    if (signers.mode !== "allowlist") {
      throw new TypeError("Policy requiredSigners requires a signer allowlist that binds each required identity to its public keys");
    }
    const allowedIds = new Set(signers.allowedSigners.map((entry) => entry.signerId));
    if (requiredSigners.some((signerId) => !allowedIds.has(signerId))) {
      throw new TypeError("Every policy requiredSigner must appear in policy.signers.allowedSigners");
    }
  }

  let quorum: EnvelopeQuorumV2 | undefined;
  if (input.quorum !== undefined) {
    if (
      !isRecord(input.quorum) ||
      Object.keys(input.quorum).length !== 1 ||
      !Number.isSafeInteger(input.quorum.minimumSigners) ||
      (input.quorum.minimumSigners as number) < 1 ||
      (input.quorum.minimumSigners as number) > MAX_ALLOWLIST_ENTRIES
    ) {
      throw new TypeError(`Policy quorum.minimumSigners must be an integer from 1 to ${MAX_ALLOWLIST_ENTRIES}`);
    }
    quorum = Object.freeze({ minimumSigners: input.quorum.minimumSigners as number });
    if (signers.mode === "allowlist" && quorum.minimumSigners > signers.allowedSigners.length) {
      throw new TypeError("Policy quorum.minimumSigners cannot exceed the signer allowlist size");
    }
  }

  if (!requiredSigners && !quorum) {
    throw new TypeError("Policy version 2 requires requiredSigners, quorum, or both");
  }

  return Object.freeze({
    version: 2,
    issuerSignerId: input.issuerSignerId,
    signers,
    algorithms,
    ...(requiredSigners ? { requiredSigners: Object.freeze(requiredSigners) } : {}),
    ...(quorum ? { quorum } : {}),
  });
}

function policyToCBOR(policy: EnvelopePolicyDataV2): Record<string, unknown> {
  const normalized = canonicalEnvelopePolicy(policy);
  return {
    version: normalized.version,
    issuerSignerId: canonicalBase64(
      normalized.issuerSignerId,
      "policy.issuerSignerId",
      32,
    ),
    signers:
      normalized.signers.mode === "open"
        ? { mode: "open" }
        : {
            mode: "allowlist",
            allowedSigners: normalized.signers.allowedSigners.map((signer) => ({
              signerId: canonicalBase64(
                signer.signerId,
                "policy.allowedSigners.signerId",
                32,
              ),
              keys: signer.keys.map((entry) => ({
                id: entry.id,
                publicKey: canonicalBase64(
                  entry.publicKey,
                  "policy.allowedSigners.publicKey",
                ),
              })),
            })),
          },
    algorithms: normalized.algorithms,
    ...(normalized.version === 2 && normalized.requiredSigners
      ? {
          requiredSigners: normalized.requiredSigners.map((signerId) =>
            canonicalBase64(signerId, "policy.requiredSigners", 32),
          ),
        }
      : {}),
    ...(normalized.version === 2 && normalized.quorum
      ? { quorum: { minimumSigners: normalized.quorum.minimumSigners } }
      : {}),
  };
}

function policyFromCBOR(input: unknown): EnvelopePolicyDataV2 {
  if (
    !isRecord(input) ||
    !(input.issuerSignerId instanceof Uint8Array) ||
    !isRecord(input.signers) ||
    !isRecord(input.algorithms)
  ) {
    throw new TypeError("V2 CBOR envelope policy is malformed");
  }

  if (input.version !== 0 && input.version !== 1 && input.version !== 2) {
    throw new TypeError("Unsupported CBOR V2 policy version");
  }
  assertExactKeys(
    input,
    input.version === 2
      ? ["version", "issuerSignerId", "signers", "algorithms", "requiredSigners", "quorum"]
      : ["version", "issuerSignerId", "signers", "algorithms"],
    "CBOR V2 envelope policy",
  );
  if (input.version === 2 && input.requiredSigners !== undefined &&
      !isDenseDataArray(input.requiredSigners, MAX_ALLOWLIST_ENTRIES)) {
    throw new TypeError("CBOR policy requiredSigners is sparse or oversized");
  }

  let signers: Record<string, unknown>;
  if (input.signers.mode === "open") {
    signers = { mode: "open" };
  } else if (
    input.signers.mode === "allowlist" &&
    Array.isArray(input.signers.allowedSigners)
  ) {
    signers = {
      mode: "allowlist",
      allowedSigners: input.signers.allowedSigners.map((signer, index) => {
        if (
          !isRecord(signer) ||
          !(signer.signerId instanceof Uint8Array) ||
          !Array.isArray(signer.keys)
        ) {
          throw new TypeError(
            "CBOR policy allowedSigners entry " + index + " is malformed",
          );
        }
        return {
          signerId: bytesToBase64(signer.signerId),
          keys: signer.keys.map((entry) => {
            if (
              !isRecord(entry) ||
              typeof entry.id !== "string" ||
              !(entry.publicKey instanceof Uint8Array)
            ) {
              throw new TypeError("CBOR policy signer key is malformed");
            }
            return { id: entry.id, publicKey: bytesToBase64(entry.publicKey) };
          }),
        };
      }),
    };
  } else {
    throw new TypeError("CBOR policy signers rule is unsupported");
  }

  let algorithms: Record<string, unknown>;
  if (input.algorithms.mode === "issuer" || input.algorithms.mode === "open") {
    algorithms = { mode: input.algorithms.mode };
  } else if (
    input.algorithms.mode === "allowlist" &&
    Array.isArray(input.algorithms.allowedAlgorithms)
  ) {
    algorithms = {
      mode: "allowlist",
      allowedAlgorithms: input.algorithms.allowedAlgorithms,
    };
  } else {
    throw new TypeError("CBOR policy algorithms rule is unsupported");
  }

  const requiredSignerBytes: unknown = input.requiredSigners;
  if (
    requiredSignerBytes !== undefined &&
    (!Array.isArray(requiredSignerBytes) ||
      !isDenseDataArray(requiredSignerBytes, MAX_ALLOWLIST_ENTRIES) ||
      requiredSignerBytes.some((entry: unknown) => !(entry instanceof Uint8Array)))
  ) {
    throw new TypeError("CBOR policy requiredSigners is malformed");
  }

  return canonicalEnvelopePolicy({
    version: input.version,
    issuerSignerId: bytesToBase64(input.issuerSignerId),
    signers,
    algorithms,
    ...(requiredSignerBytes !== undefined
      ? {
          requiredSigners: (requiredSignerBytes as Uint8Array[]).map((entry: Uint8Array) =>
            bytesToBase64(entry),
          ),
        }
      : {}),
    ...(input.quorum !== undefined ? { quorum: input.quorum } : {}),
  });
}

type InternalSeal = {
  hash: MajikHash;
  timestamp: string;
  sealedBy: MajikKeyFingerprint;
  payloadVersion: 1 | 2;
};

type InternalFileVersion = Omit<
  FileVersionV2,
  "contentHash" | "previousVersionHash"
> & {
  contentHash: MajikHash;
  previousVersionHash?: MajikHash;
};

type InternalChainAnchor = {
  version: 2;
  id: string;
  chain: string;
  network: string;
  digest: MajikHash;
  memo: string;
  txSignature: string;
  slot: number | null;
  blockTime: number | null;
  confirmedAt: string | null;
  status: "pending" | "confirmed" | "finalized" | "failed";
};

/** Result of recomputing a V2 envelope seal; does not verify the individual signer signatures. */
export interface SealVerificationV2 {
  /** Whether the historical V2 seal digest matches the envelope state. */
  valid: boolean;
  /**
   * V2 seals are hash commitments, not signer-authenticated signatures.
   * This is always false, including when the seal digest matches.
   */
  authenticated: false;
  sealedBy?: MajikKeyFingerprint;
  timestamp?: string;
  hash?: MajikHash;
  reason?: string;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return isPlainDataRecord(value);
}

/** Reject undeclared fields so a policy schema version has one canonical meaning. */
function assertExactKeys(
  value: Record<string, unknown>,
  allowed: readonly string[],
  field: string,
): void {
  const allowedSet = new Set(allowed);
  const unexpected = Object.keys(value).filter((key) => !allowedSet.has(key));
  if (unexpected.length > 0) {
    throw new TypeError(
      `${field} contains unsupported field(s): ${unexpected.join(", ")}`,
    );
  }
}

function compareText(a: string, b: string): number {
  return a < b ? -1 : a > b ? 1 : 0;
}

function validTimestamp(
  value: unknown,
  field: string,
): asserts value is string {
  if (
    typeof value !== "string" ||
    value.length > MAX_TIMESTAMP_CHARS ||
    !Number.isFinite(Date.parse(value)) ||
    new Date(Date.parse(value)).toISOString() !== value
  ) {
    throw new TypeError(`${field} must be a canonical ISO 8601 timestamp`);
  }
}

function canonicalBase64(
  value: string,
  field: string,
  expectedBytes?: number,
): Uint8Array {
  if (
    typeof value !== "string" ||
    value.length === 0 ||
    (expectedBytes !== undefined &&
      value.length !== Math.ceil(expectedBytes / 3) * 4)
  ) {
    throw new TypeError(
      expectedBytes === undefined
        ? `${field} must be a non-empty Base64 string`
        : `${field} must encode exactly ${expectedBytes} bytes`,
    );
  }
  const bytes = base64ToBytes(value);
  if (
    (expectedBytes !== undefined && bytes.byteLength !== expectedBytes) ||
    bytesToBase64(bytes) !== value
  ) {
    throw new TypeError(`${field} must use canonical Base64 encoding`);
  }
  return bytes;
}

function copySigner(signer: ExpectedSignerV2): ExpectedSignerV2 {
  return {
    signerId: signer.signerId,
    keys: signer.keys.map((key) => ({ ...key })),
  };
}

function canonicalSigner(signer: ExpectedSignerV2): ExpectedSignerV2 {
  if (
    !isRecord(signer) ||
    typeof signer.signerId !== "string" ||
    signer.signerId.length === 0 ||
    !isDenseDataArray(signer.keys, MAX_SIGNATURE_ALGORITHMS_PER_RECORD) ||
    signer.keys.length === 0
  ) {
    throw new TypeError(
      "ExpectedSignerV2 must include signerId and at least one key",
    );
  }
  assertExactKeys(
    signer,
    ["signerId", "keys"],
    "policy.signers.allowedSigners[]",
  );

  const fingerprint = canonicalBase64(signer.signerId, "allowlist.signerId", 32);
  if (fingerprint.byteLength !== 32) {
    throw new TypeError("Allowlist signerId must encode a 32-byte fingerprint");
  }

  const keys = signer.keys
    .map((entry) => {
      if (
        !isRecord(entry) ||
        typeof entry.id !== "string" ||
        typeof entry.publicKey !== "string"
      ) {
        throw new TypeError("Allowlist key entries require id and publicKey");
      }
      assertExactKeys(
        entry,
        ["id", "publicKey"],
        "policy.signers.allowedSigners[].keys[]",
      );
      SignatureValidator.validatePublicKey(
        entry.id,
        entry.publicKey,
        `allowlist.keys[${entry.id}].publicKey`,
      );
      return { id: entry.id as KeyId, publicKey: entry.publicKey };
    })
    .sort((a, b) => compareText(a.id, b.id));

  if (new Set(keys.map((entry) => entry.id)).size !== keys.length) {
    throw new TypeError(
      "Allowlist keys must not contain duplicate algorithm IDs",
    );
  }
  // Signer key entries must refer only to registered signing algorithms, never KEM IDs.
  resolveSignatureAlgorithms(keys.map((entry) => entry.id));
  return { signerId: signer.signerId, keys };
}

function fileVersionJSON(entry: InternalFileVersion): FileVersionV2 {
  return {
    hashVersion: entry.hashVersion,
    version: entry.version,
    timestamp: entry.timestamp,
    contentHash: entry.contentHash.toJSON(),
    ...(entry.previousVersionHash
      ? { previousVersionHash: entry.previousVersionHash.toJSON() }
      : {}),
    ...(entry.createdBy !== undefined ? { createdBy: entry.createdBy } : {}),
    ...(entry.message !== undefined ? { message: entry.message } : {}),
  };
}

function parseFileVersion(input: unknown, index: number): InternalFileVersion {
  if (
    !isRecord(input) ||
    (input.hashVersion !== 1 && input.hashVersion !== 2) ||
    !Number.isSafeInteger(input.version) ||
    (input.version as number) < 1 ||
    typeof input.timestamp !== "string"
  ) {
    throw new TypeError(`fileVersions[${index}] is malformed`);
  }
  assertExactKeys(
    input,
    ["hashVersion", "version", "timestamp", "contentHash", "previousVersionHash", "createdBy", "message"],
    `fileVersions[${index}]`,
  );
  validTimestamp(input.timestamp, `fileVersions[${index}].timestamp`);
  if (
    input.createdBy !== undefined &&
    (typeof input.createdBy !== "string" ||
      input.createdBy.length === 0 ||
      input.createdBy.length > MAX_SIGNER_ID_CHARS)
  ) {
    throw new TypeError(`fileVersions[${index}].createdBy must be a string`);
  }
  if (input.createdBy !== undefined) {
    canonicalBase64(input.createdBy, `fileVersions[${index}].createdBy`, 32);
  }
  if (
    input.message !== undefined &&
    (typeof input.message !== "string" ||
      input.message.length > MAX_FILE_VERSION_MESSAGE_CHARS)
  ) {
    throw new TypeError(`fileVersions[${index}].message must be a string`);
  }

  return {
    hashVersion: input.hashVersion,
    version: input.version as number,
    timestamp: input.timestamp,
    contentHash: MajikHash.fromJSON(input.contentHash),
    ...(input.previousVersionHash !== undefined
      ? { previousVersionHash: MajikHash.fromJSON(input.previousVersionHash) }
      : {}),
    ...(input.createdBy !== undefined
      ? { createdBy: input.createdBy as string }
      : {}),
    ...(input.message !== undefined
      ? { message: input.message as string }
      : {}),
  };
}

function parseAnchor(input: unknown, index: number): InternalChainAnchor {
  if (
    !isRecord(input) ||
    input.version !== 2 ||
    typeof input.id !== "string" ||
    input.id.length === 0 ||
    input.id.length > MAX_CHAIN_ANCHOR_FIELD_CHARS ||
    typeof input.chain !== "string" ||
    input.chain.length === 0 ||
    input.chain.length > MAX_CHAIN_ANCHOR_FIELD_CHARS ||
    typeof input.network !== "string" ||
    input.network.length === 0 ||
    input.network.length > MAX_CHAIN_ANCHOR_FIELD_CHARS ||
    typeof input.memo !== "string" ||
    input.memo.length > MAX_CHAIN_ANCHOR_FIELD_CHARS ||
    typeof input.txSignature !== "string" ||
    input.txSignature.length > MAX_CHAIN_ANCHOR_FIELD_CHARS ||
    !["pending", "confirmed", "finalized", "failed"].includes(
      String(input.status),
    )
  ) {
    throw new TypeError(`chainAnchors[${index}] is malformed`);
  }  assertExactKeys(
    input,
    ["version", "id", "chain", "network", "digest", "memo", "txSignature", "slot", "blockTime", "confirmedAt", "status"],
    `chainAnchors[${index}]`,
  );

  const isNullableNumber = (value: unknown) =>
    value === null ||
    (typeof value === "number" && Number.isSafeInteger(value));
  const isNullableString = (value: unknown) =>
    value === null || typeof value === "string";
  if (
    !isNullableNumber(input.slot) ||
    (typeof input.slot === "number" && input.slot < 0) ||
    !isNullableNumber(input.blockTime) ||
    (typeof input.blockTime === "number" && input.blockTime < 0) ||
    !isNullableString(input.confirmedAt) ||
    (typeof input.confirmedAt === "string" &&
      input.confirmedAt.length > MAX_TIMESTAMP_CHARS)
  ) {
    throw new TypeError(`chainAnchors[${index}] has invalid chain metadata`);
  }

  if (typeof input.confirmedAt === "string") {
    validTimestamp(input.confirmedAt, `chainAnchors[${index}].confirmedAt`);
  }

  return {
    version: 2,
    id: input.id,
    chain: input.chain,
    network: input.network,
    digest: MajikHash.fromJSON(input.digest),
    memo: input.memo,
    txSignature: input.txSignature,
    slot: input.slot as number | null,
    blockTime: input.blockTime as number | null,
    confirmedAt: input.confirmedAt as string | null,
    status: input.status as InternalChainAnchor["status"],
  };
}

function sealJSON(seal: InternalSeal): EnvelopeSealV2 {
  return {
    hash: seal.hash.toJSON(),
    timestamp: seal.timestamp,
    sealedBy: seal.sealedBy,
    payloadVersion: seal.payloadVersion,
  };
}

function anchorJSON(
  anchor: InternalChainAnchor,
): NonNullable<MultiSigEnvelopeV2JSON["chainAnchors"]>[number] {
  return {
    version: 2,
    id: anchor.id,
    chain: anchor.chain,
    network: anchor.network,
    digest: anchor.digest.toJSON(),
    memo: anchor.memo,
    txSignature: anchor.txSignature,
    slot: anchor.slot,
    blockTime: anchor.blockTime,
    confirmedAt: anchor.confirmedAt,
    status: anchor.status,
  };
}

function fileVersionToCBOR(entry: FileVersionV2): Record<string, unknown> {
  return {
    hashVersion: entry.hashVersion,
    version: entry.version,
    timestamp: entry.timestamp,
    contentHash: MajikHash.fromJSON(entry.contentHash).toCBOR(),
    ...(entry.previousVersionHash
      ? {
          previousVersionHash: MajikHash.fromJSON(
            entry.previousVersionHash,
          ).toCBOR(),
        }
      : {}),
    ...(entry.createdBy !== undefined
      ? { createdBy: canonicalBase64(entry.createdBy, "fileVersion.createdBy", 32) }
      : {}),
    ...(entry.message !== undefined ? { message: entry.message } : {}),
  };
}

function fileVersionFromCBOR(value: unknown, index: number): FileVersionV2 {
  if (!isRecord(value)) {
    throw new TypeError(`CBOR fileVersions[${index}] is malformed`);
  }
  assertExactKeys(
    value,
    [
      "hashVersion",
      "version",
      "timestamp",
      "contentHash",
      "previousVersionHash",
      "createdBy",
      "message",
    ],
    `CBOR fileVersions[${index}]`,
  );
  return {
    hashVersion: value.hashVersion as 1 | 2,
    version: value.version as number,
    timestamp: String(value.timestamp),
    contentHash: MajikHash.fromCBOR(value.contentHash).toJSON(),
    ...(value.previousVersionHash !== undefined
      ? {
          previousVersionHash: MajikHash.fromCBOR(
            value.previousVersionHash,
          ).toJSON(),
        }
      : {}),
    ...(value.createdBy instanceof Uint8Array
      ? { createdBy: bytesToBase64(value.createdBy) }
      : {}),
    ...(typeof value.message === "string" ? { message: value.message } : {}),
  };
}

/** Private construction capability; envelope instances are created through empty() or validated parsers. */
const V2_ENVELOPE_CONSTRUCTION_TOKEN = Symbol("V2 envelope construction");

/**
 * Immutable V2 multi-signature envelope. The aggregate algorithm list is derived,
 * digest values use MajikHash, and the optional seal commits to signer records
 * and revision history. Parsing does not establish signer trust.
 */
export class MajikSignatureEnvelopeV2 implements EnvelopeHandler<2, MajikSignatureRecordV2> {
  readonly #version = 2 as const;
  readonly #signatures: readonly MajikSignatureRecordV2[];
  readonly #policy?: EnvelopePolicyDataV2;
  readonly #seal?: InternalSeal;
  readonly #chainAnchors: readonly InternalChainAnchor[];
  readonly #fileVersions: readonly InternalFileVersion[];

  /** Construct only from normalized V2 envelope state; use empty() or a validated parser. */
  private constructor(
    data: {
      signatures: readonly MajikSignatureRecordV2[];
      policy?: EnvelopePolicyDataV2;
      seal?: InternalSeal;
      chainAnchors?: readonly InternalChainAnchor[];
      fileVersions?: readonly InternalFileVersion[];
    },
    token: typeof V2_ENVELOPE_CONSTRUCTION_TOKEN,
  ) {
    if (token !== V2_ENVELOPE_CONSTRUCTION_TOKEN) {
      throw new TypeError("Use MajikSignatureEnvelopeV2.empty() or fromJSON() to create envelopes");
    }
    this.#signatures = Object.freeze([...data.signatures]);
    this.#policy = data.policy
      ? canonicalEnvelopePolicy(data.policy)
      : undefined;
    this.#seal = data.seal ? Object.freeze({ ...data.seal }) : undefined;
    this.#chainAnchors = Object.freeze(
      (data.chainAnchors ?? []).map((anchor) =>
        Object.freeze({ ...anchor }),
      ),
    );
    this.#fileVersions = Object.freeze(
      (data.fileVersions ?? []).map((entry) =>
        Object.freeze({ ...entry }),
      ),
    );
    Object.freeze(this);
  }

  /** Logical envelope schema version. */
  get version(): 2 {
    return this.#version;
  }
  /** Immutable signer records in envelope order. */
  get signatures(): readonly MajikSignatureRecordV2[] {
    return this.#signatures;
  }

  /**
   * Effective algorithm choices under the envelope's policy.
   *
   * Before the issuer's first signature, the getter returns the policy's
   * selectable set (or all registered handlers for open/issuer modes).
   * Afterwards it returns the intersection of that set and the exact profile
   * committed by the issuer's signature.
   */
  get allowedSigningAlgorithms(): readonly KeyId[] {
    const allRegistered = SIGNATURE_HANDLER_REGISTRY.list().map(
      (handler) => handler.keyId,
    );
    const policy = this.#policy;
    if (!policy || policy.version === 0) {
      return Object.freeze(allRegistered);
    }

    const policyAllowed =
      policy.algorithms.mode === "allowlist"
        ? [...policy.algorithms.allowedAlgorithms]
        : allRegistered;
    const issuer = this.#signatures.find(
      (entry) => entry.signerId === policy.issuerSignerId,
    );
    if (!issuer) {
      return Object.freeze(policyAllowed.sort(compareText));
    }

    const issuerAlgorithms = new Set(issuer.algorithms);
    return Object.freeze(
      policyAllowed
        .filter((algorithm) => issuerAlgorithms.has(algorithm))
        .sort(compareText),
    );
  }

  /** Normalized issuer policy, or undefined when no policy is configured. */
  get policy(): EnvelopePolicyDataV2 | undefined {
    return this.#policy ? canonicalEnvelopePolicy(this.#policy) : undefined;
  }

  /** @deprecated Read signer admission from policy.signers. */
  get allowlist(): readonly ExpectedSignerV2[] | undefined {
    return this.#policy?.signers.mode === "allowlist"
      ? this.#policy.signers.allowedSigners
      : undefined;
  }

  /** @deprecated Read the issuer from policy. */
  get allowlistSignerId(): MajikKeyFingerprint | undefined {
    return this.#policy?.signers.mode === "allowlist"
      ? this.#policy.issuerSignerId
      : undefined;
  }

  /** Sorted union of all algorithms represented by the contained signatures. */
  get alg(): readonly KeyId[] {
    return Object.freeze(
      [
        ...new Set(
          this.#signatures.flatMap((signature) => signature.algorithms),
        ),
      ].sort(compareText),
    );
  }

  /** Immutable seal metadata, if a seal has been applied. */
  get seal():
    | Readonly<{
        hash: MajikHash;
        timestamp: string;
        sealedBy: MajikKeyFingerprint;
        payloadVersion: 1 | 2;
      }>
    | undefined {
    return this.#seal;
  }

  /** External chain-anchor evidence associated with this envelope. */
  get chainAnchors(): readonly Readonly<InternalChainAnchor>[] {
    return this.#chainAnchors;
  }

  /** Immutable file revision entries associated with this envelope. */
  get fileVersions(): readonly Readonly<InternalFileVersion>[] {
    return this.#fileVersions;
  }

  /** Whether this envelope restricts signer admission to an explicit allowlist. */
  hasAllowlist(): boolean {
    return (
      this.#policy?.signers.mode === "allowlist" &&
      this.#policy.signers.allowedSigners.length > 0
    );
  }

  /** True only for a restricted multi-signer policy, matching V1 semantics. */
  isMultiSig(): boolean {
    return this.#policy?.signers.mode === "allowlist" &&
      this.#policy.signers.allowedSigners.length > 1;
  }

  /** Whether multiple expected or observed signatories are represented. */
  hasMultipleSignatories(): boolean {
    return this.#signatures.length > 1;
  }

  /** Find the first signature record belonging to a signer. */
  findSignature(signerId: MajikKeyFingerprint): MajikSignatureRecordV2 | undefined {
    return this.#signatures.find((signature) => signature.signerId === signerId);
  }

  /** Whether a fingerprint or MajikKey-like identity is the recorded policy issuer. */
  isIssuer(keyOrFingerprint: MajikKeyFingerprint | { fingerprint: MajikKeyFingerprint }): boolean {
    const signerId =
      typeof keyOrFingerprint === "string"
        ? keyOrFingerprint
        : keyOrFingerprint.fingerprint;
    return !!this.#policy?.issuerSignerId && this.#policy.issuerSignerId === signerId;
  }

  /** Whether the envelope has no signatures yet, matching the V1 first-signer predicate. */
  isFirstSigner(): boolean {
    return this.#signatures.length === 0;
  }

  /** Whether this fingerprint is the first signer already recorded in the envelope. */
  isFirstSignerId(signerId: MajikKeyFingerprint): boolean {
    return this.#signatures[0]?.signerId === signerId;
  }

  /**
   * Check allowlist membership only; no seal check or issuer bypass is applied.
   * This is intentionally distinct from the complete canSign() policy gate.
   */
  checkAllowlist(
    signer: ExpectedSignerV2,
  ): { permitted: boolean; entry: ExpectedSignerV2 | null } {
    if (!this.hasAllowlist()) return { permitted: true, entry: null };
    const rule = this.#policy!.signers;
    const found = rule.mode === "allowlist"
      ? rule.allowedSigners.find((candidate) =>
          candidate.signerId === signer.signerId &&
          candidate.keys.length === signer.keys.length &&
          candidate.keys.every((key) =>
            signer.keys.some((supplied) =>
              supplied.id === key.id && supplied.publicKey === key.publicKey,
            ),
          ),
        )
      : undefined;
    return found
      ? {
          permitted: true,
          entry: {
            signerId: found.signerId,
            keys: found.keys.map((key) => ({ ...key })),
          },
        }
      : { permitted: false, entry: null };
  }

  /** Throwing counterpart to canSign(); sealed envelopes always reject signers. */
  assertCanSign(signer: ExpectedSignerV2): void {
    if (this.isSealed) {
      throw new Error("Cannot sign a sealed envelope");
    }
    this.assertPolicyAllows(
      signer.signerId,
      signer.keys,
      signer.keys.map((key) => key.id),
    );
  }

  /** Check whether a V2 signer descriptor is permitted to append a signature. */
  canSign(signer: ExpectedSignerV2): { permitted: boolean; reason?: string } {
    try {
      this.assertCanSign(signer);
      return { permitted: true };
    } catch (error) {
      return {
        permitted: false,
        reason: error instanceof Error ? error.message : "Signer is not permitted to sign this envelope",
      };
    }
  }

  /** Resolve all expected and observed signatories without verifying their signatures. */
  getSignatories(_filter?: SignatoriesFilterV2): SignatoriesResultV2 | null {
    const signedById = new Map(
      this.#signatures.map((signature) => [signature.signerId, signature]),
    );
    let all: SignatoryInfoV2[];

    if (this.#policy?.signers.mode === "allowlist") {
      const byId = new Map<string, SignatoryInfoV2>();
      for (const expected of this.#policy.signers.allowedSigners) {
        const signature = signedById.get(expected.signerId);
        byId.set(expected.signerId, {
          signerId: expected.signerId,
          keys: expected.keys.map((entry) => ({ ...entry })),
          hasSigned: signature !== undefined,
          ...(signature ? { signedAt: signature.timestamp } : {}),
        });
      }
      for (const signature of this.#signatures) {
        if (!byId.has(signature.signerId)) {
          byId.set(signature.signerId, {
            signerId: signature.signerId,
            keys: signature.keys.map((entry) => ({ ...entry })),
            hasSigned: true,
            signedAt: signature.timestamp,
          });
        }
      }
      all = [...byId.values()];
    } else {
      if (this.#signatures.length === 0) return null;
      all = this.#signatures.map((signature) => ({
        signerId: signature.signerId,
        keys: signature.keys.map((entry) => ({ ...entry })),
        hasSigned: true,
        signedAt: signature.timestamp,
      }));
    }

    const signed = all.filter((entry) => entry.hasSigned);
    const pending = all.filter((entry) => !entry.hasSigned);
    return { all, signed, pending };
  }

  /** Resolve the policy issuer, or the first observed signer for open-signing files. */
  resolveIssuer(): SignatoryInfoV2 | null {
    const issuerId = this.#policy?.issuerSignerId ?? this.#signatures[0]?.signerId;
    if (!issuerId) return null;
    const found = this.getSignatories()?.all.find((entry) => entry.signerId === issuerId);
    return found
      ? { ...found, keys: found.keys.map((entry) => ({ ...entry })) }
      : null;
  }

  /** Build a one-call V2 signing-state and integrity summary. */
  getEnvelopeInfo(): EnvelopeInfoV2 {
    const policyIntegrity = this.verifyPolicyIntegrity();
    const versionChainIntegrity = this.verifyVersionChainIntegrity();
    const sealIntegrity: SealVerificationV2 = this.isSealed
      ? this.verifySeal()
      : { valid: true, authenticated: false };
    const sealInfo = this.#seal
      ? {
          hash: this.#seal.hash.toJSON(),
          timestamp: this.#seal.timestamp,
          sealedBy: this.#seal.sealedBy,
          authenticated: false as const,
        }
      : null;
    const allowlist = this.#policy?.signers.mode === "allowlist"
      ? this.#policy.signers.allowedSigners.map((entry) => ({
          signerId: entry.signerId,
          keys: entry.keys.map((key) => ({ ...key })),
        }))
      : null;
    const requiredSigners = this.#policy?.version === 2
      ? [...(this.#policy.requiredSigners ?? [])]
      : [];
    const observedSignerIds = new Set(this.#signatures.map((entry) => entry.signerId));
    const missingRequiredSigners = requiredSigners.filter((signerId) => !observedSignerIds.has(signerId));
    const quorum = this.#policy?.version === 2 && this.#policy.quorum
      ? { ...this.#policy.quorum }
      : null;
    const policyRequirements: PolicyRequirementsInfoV2 = {
      requiredSigners: Object.freeze(requiredSigners),
      quorum,
      presentRequiredSigners: Object.freeze(requiredSigners.filter((signerId) => observedSignerIds.has(signerId))),
      missingRequiredSigners: Object.freeze(missingRequiredSigners),
      observedSignerCount: observedSignerIds.size,
      quorumCurrentlyMet: quorum === null || observedSignerIds.size >= quorum.minimumSigners,
    };
    return {
      isMultiSig: this.hasAllowlist() || this.hasMultipleSignatories(),
      hasMultipleSignatories: this.hasMultipleSignatories(),
      isSealed: this.isSealed,
      sealInfo,
      issuer: this.resolveIssuer(),
      signatories: this.getSignatories(),
      allowlist,
      signatureCount: this.#signatures.length,
      policyIntegrity,
      policyRequirements,
      versionChainIntegrity,
      sealIntegrity: {
        valid: sealIntegrity.valid,
        authenticated: false,
        ...(sealIntegrity.reason ? { reason: sealIntegrity.reason } : {}),
      },
    };
  }

  /** Check whether the envelope is eligible for external chain anchoring. */
  canAnchor(): { permitted: boolean; reason?: string } {
    if (!this.isSealed) {
      return {
        permitted: false,
        reason: "Envelope is not sealed. Anchoring requires a sealed envelope.",
      };
    }
    return { permitted: true };
  }

  /** Revalidate this detached V2 envelope snapshot with the strict parser. */
  validate(): void {
    MajikSignatureEnvelopeV2.fromJSON(this.toJSON());
  }

  /** Return whether the envelope passes structural validation without throwing. */
  isValid(): boolean {
    try {
      this.validate();
      return true;
    } catch {
      return false;
    }
  }

  /** Whether a seal is present; this does not indicate whether it verifies. */
  get isSealed(): boolean {
    return this.#seal !== undefined;
  }

  /** @deprecated Legacy V2 allowlist commitment; new envelopes use policyHash. */
  get computedAllowlistHash(): MajikHash | undefined {
    const allowedSigners = this.allowlist;
    if (!allowedSigners) return undefined;
    const existingAlgorithm = this.#signatures
      .map((signature) => signature.toJSON().allowlistHash?.alg)
      .find(
        (algorithm): algorithm is HashAlgorithmId => algorithm !== undefined,
      );
    return MajikSignatureEnvelopeV2.hashAllowlist(
      allowedSigners,
      existingAlgorithm ?? HASH_ALGORITHM_ID.SHA_256,
    );
  }

  /** Create an empty envelope without signatures, policy, anchors, or revision history. */
  static empty(): MajikSignatureEnvelopeV2 {
    return new MajikSignatureEnvelopeV2(
      { signatures: [] },
      V2_ENVELOPE_CONSTRUCTION_TOKEN,
    );
  }

  /** Establish the complete, immutable policy before the issuer signs. */
  withPolicy(
    options: EnvelopePolicyOptionsV2,
    issuerSignerId: MajikKeyFingerprint,
  ): MajikSignatureEnvelopeV2 {
    if (this.#signatures.length !== 0 || this.#policy) {
      throw new Error(
        "An envelope policy can only be established before the first signature",
      );
    }
    if (
      canonicalBase64(issuerSignerId, "policy.issuerSignerId", 32).byteLength !== 32
    ) {
      throw new TypeError(
        "policy.issuerSignerId must encode a 32-byte fingerprint",
      );
    }
    const policyVersion = options.requiredSigners !== undefined || options.quorum !== undefined
      ? 2 as const
      : 1 as const;
    const policy = canonicalEnvelopePolicy({
      version: policyVersion,
      issuerSignerId,
      signers: options.signers,
      algorithms: options.algorithms,
      ...(options.requiredSigners !== undefined
        ? { requiredSigners: options.requiredSigners }
        : {}),
      ...(options.quorum !== undefined ? { quorum: options.quorum } : {}),
    });
    return MajikSignatureEnvelopeV2.fromJSON({ ...this.toJSON(), policy });
  }

  /** Create the single issuer commitment for the complete policy and issuer profile. */
  createPolicyHash(
    issuerAlgorithms: readonly KeyId[],
    hashAlgorithm: HashAlgorithmId = HASH_ALGORITHM_ID.SHA_256,
  ): MajikHash {
    if (!this.#policy || (this.#policy.version !== 1 && this.#policy.version !== 2)) {
      throw new Error(
        "A new issuer-authenticated envelope policy has not been configured",
      );
    }
    return MajikSignatureEnvelopeV2.hashPolicy(
      this.#policy,
      issuerAlgorithms,
      hashAlgorithm,
    );
  }

  /** Enforce signer authorization and algorithm rules before signing. */
  assertPolicyAllows(
    signerId: MajikKeyFingerprint,
    keys: readonly { id: KeyId; publicKey: string }[],
    algorithms: readonly KeyId[],
  ): void {
    if (!this.#policy) return;
    this.#assertSignerKeysAllowed(signerId, keys);
    if (this.#policy.version === 0) return;

    const issuer = this.#signatures.find(
      (entry) => entry.signerId === this.#policy!.issuerSignerId,
    );
    if (!issuer) {
      if (signerId !== this.#policy.issuerSignerId) {
        throw new TypeError(
          "Only the policy issuer may create the first envelope signature",
        );
      }
      if (
        this.#policy.algorithms.mode === "allowlist" &&
        !algorithmsAreSubset(
          algorithms,
          this.#policy.algorithms.allowedAlgorithms,
        )
      ) {
        throw new TypeError(
          "Issuer selected an algorithm outside policy.algorithms.allowedAlgorithms",
        );
      }
      return;
    }

    this.#assertAlgorithmsAgainstIssuer(algorithms, issuer.algorithms);
  }

  /** Canonical issuer-authenticated hash of all policy sections and issuer algorithms. */
  static hashPolicy(
    policy: EnvelopePolicyV2,
    issuerAlgorithms: readonly KeyId[],
    hashAlgorithm: HashAlgorithmId = HASH_ALGORITHM_ID.SHA_256,
  ): MajikHash {
    const normalized = canonicalEnvelopePolicy(policy);
    if (normalized.version !== 1 && normalized.version !== 2) {
      throw new TypeError(
        "Only policy schema versions 1 and 2 can be newly committed",
      );
    }
    const algorithms = [...issuerAlgorithms].sort(compareText);
    if (
      algorithms.length === 0 ||
      new Set(algorithms).size !== algorithms.length
    ) {
      throw new TypeError("Issuer algorithm set must be non-empty and unique");
    }
    resolveSignatureAlgorithms(algorithms);
    if (
      normalized.algorithms.mode === "allowlist" &&
      !algorithmsAreSubset(algorithms, normalized.algorithms.allowedAlgorithms)
    ) {
      throw new TypeError(
        "Issuer selected an algorithm outside policy.algorithms.allowedAlgorithms",
      );
    }
    return MajikHash.digest(
      JSON.stringify({
        policyDomain: normalized.version === 1
          ? "majik-envelope-policy-v1"
          : "majik-envelope-policy-v2",
        policy: normalized,
        issuerAlgorithms: algorithms,
      }),
      hashAlgorithm,
    );
  }

  /** @deprecated Use withPolicy({ signers, algorithms }, issuerSignerId). */
  withAllowlist(
    allowlist: readonly ExpectedSignerV2[],
    issuerSignerId: MajikKeyFingerprint,
  ): MajikSignatureEnvelopeV2 {
    if (this.#signatures.length !== 0 || this.#policy) {
      throw new Error(
        "A policy can only be established before the first signature",
      );
    }
    const allowedSigners = allowlist
      .map(canonicalSigner)
      .sort((a, b) => compareText(a.signerId, b.signerId));
    const policy: EnvelopePolicyDataV2 = canonicalEnvelopePolicy({
      version: 0,
      issuerSignerId,
      signers: { mode: "allowlist", allowedSigners },
      algorithms: { mode: "open" },
    });
    return MajikSignatureEnvelopeV2.fromJSON({ ...this.toJSON(), policy });
  }

  /** Canonical allowlist commitment; keys and signers are sorted deterministically. */
  static hashAllowlist(
    allowlist: readonly ExpectedSignerV2[],
    hashAlgorithm: HashAlgorithmId = HASH_ALGORITHM_ID.SHA_256,
  ): MajikHash {
    const normalized = allowlist
      .map(canonicalSigner)
      .sort((a, b) => compareText(a.signerId, b.signerId));
    return MajikHash.digest(JSON.stringify(normalized), hashAlgorithm);
  }

  /** Deterministic hash of a complete revision entry; v1 links remain SHA-256 pinned. */
  static hashFileVersionEntry(
    entry: FileVersionV2,
    hashAlgorithm?: HashAlgorithmId,
  ): MajikHash {
    if (entry.hashVersion === 1) {
      const legacy = {
        version: entry.version,
        timestamp: entry.timestamp,
        contentHash: MajikHash.fromJSON(entry.contentHash).toBase64(),
        ...(entry.previousVersionHash
          ? {
              previousVersionHash: MajikHash.fromJSON(
                entry.previousVersionHash,
              ).toBase64(),
            }
          : {}),
        ...(entry.createdBy !== undefined
          ? { createdBy: entry.createdBy }
          : {}),
        ...(entry.message !== undefined ? { message: entry.message } : {}),
      };
      return MajikHash.digest(
        JSON.stringify(legacy),
        HASH_ALGORITHM_ID.SHA_256,
      );
    }

    const canonical = {
      hashVersion: 2,
      version: entry.version,
      timestamp: entry.timestamp,
      contentHash: MajikHash.fromJSON(entry.contentHash).toJSON(),
      ...(entry.previousVersionHash
        ? {
            previousVersionHash: MajikHash.fromJSON(
              entry.previousVersionHash,
            ).toJSON(),
          }
        : {}),
      ...(entry.createdBy !== undefined ? { createdBy: entry.createdBy } : {}),
      ...(entry.message !== undefined ? { message: entry.message } : {}),
    };
    return MajikHash.digest(
      JSON.stringify(canonical),
      hashAlgorithm ?? MajikHash.fromJSON(entry.contentHash).alg,
    );
  }

  /** Deterministic commitment to an ordered chain with mixed legacy/v2 link versions. */
  static hashFileVersionChain(
    chain: readonly FileVersionV2[],
    hashAlgorithm?: HashAlgorithmId,
  ): MajikHash {
    const canonical = chain.map((entry) =>
      entry.hashVersion === 1
        ? {
            version: entry.version,
            timestamp: entry.timestamp,
            contentHash: MajikHash.fromJSON(entry.contentHash).toBase64(),
            ...(entry.previousVersionHash
              ? {
                  previousVersionHash: MajikHash.fromJSON(
                    entry.previousVersionHash,
                  ).toBase64(),
                }
              : {}),
            ...(entry.createdBy !== undefined
              ? { createdBy: entry.createdBy }
              : {}),
            ...(entry.message !== undefined ? { message: entry.message } : {}),
          }
        : {
            hashVersion: 2,
            version: entry.version,
            timestamp: entry.timestamp,
            contentHash: MajikHash.fromJSON(entry.contentHash).toJSON(),
            ...(entry.previousVersionHash
              ? {
                  previousVersionHash: MajikHash.fromJSON(
                    entry.previousVersionHash,
                  ).toJSON(),
                }
              : {}),
            ...(entry.createdBy !== undefined
              ? { createdBy: entry.createdBy }
              : {}),
            ...(entry.message !== undefined ? { message: entry.message } : {}),
          },
    );
    const defaultAlgorithm =
      chain.at(-1)?.contentHash.alg ?? HASH_ALGORITHM_ID.SHA_256;
    return MajikHash.digest(
      JSON.stringify(canonical),
      hashAlgorithm ?? defaultAlgorithm,
    );
  }

  /** Strictly parse v2 JSON, derive the algorithm list, and instantiate every hash. */
  static fromJSON(input: unknown): MajikSignatureEnvelopeV2 {
    if (
      !isRecord(input) ||
      input.version !== 2 ||
      !isDenseDataArray(input.alg, MAX_SIGNATURE_ALGORITHMS_PER_RECORD) ||
      !isDenseDataArray(input.signatures, MAX_SIGNATURES_PER_ENVELOPE)
    ) {
      throw new TypeError("Invalid MajikSignatureEnvelope v2 JSON");
    }

    const allowedFields = new Set([
      "version",
      "alg",
      "signatures",
      "policy",
      "seal",
      "chainAnchors",
      "fileVersions",
      "allowlist",
      "allowlistSignerId",
      "algorithmPolicy",
      "algorithmPolicyIssuerId",
    ]);
    const unexpectedFields = Object.keys(input).filter(
      (field) => !allowedFields.has(field),
    );
    if (unexpectedFields.length > 0) {
      throw new TypeError(
        `V2 envelope contains unsupported field(s): ${unexpectedFields.join(", ")}`,
      );
    }

    if (input.chainAnchors !== undefined &&
        !isDenseDataArray(input.chainAnchors, MAX_CHAIN_ANCHORS)) {
      throw new TypeError(`chainAnchors must be a dense array of at most ${MAX_CHAIN_ANCHORS} entries`);
    }
    if (input.fileVersions !== undefined &&
        !isDenseDataArray(input.fileVersions, MAX_FILE_VERSIONS)) {
      throw new TypeError(`fileVersions must be a dense array of at most ${MAX_FILE_VERSIONS} entries`);
    }

    const signatures = input.signatures.map((entry) =>
      MajikSignatureRecordV2.fromJSON(entry),
    );
    const signerIds = signatures.map((signature) => signature.signerId);
    if (new Set(signerIds).size !== signerIds.length) {
      throw new TypeError(
        "V2 envelope must not contain duplicate signerId entries",
      );
    }

    const derivedAlg = [
      ...new Set(signatures.flatMap((signature) => signature.algorithms)),
    ].sort(compareText);
    const suppliedAlg = input.alg;
    if (
      suppliedAlg.some(
        (value) =>
          typeof value !== "string" ||
          value.length === 0 ||
          value.length > MAX_ALGORITHM_ID_CHARS,
      ) ||
      suppliedAlg.length !== derivedAlg.length ||
      suppliedAlg.some((value, index) => value !== derivedAlg[index])
    ) {
      throw new TypeError(
        "Envelope alg must equal the derived sorted union of signature algorithms",
      );
    }

    let policy: EnvelopePolicyDataV2 | undefined;
    const hasLegacyPolicyFields =
      input.allowlist !== undefined ||
      input.allowlistSignerId !== undefined ||
      input.algorithmPolicy !== undefined ||
      input.algorithmPolicyIssuerId !== undefined;

    if (input.policy !== undefined && hasLegacyPolicyFields) {
      throw new TypeError(
        "Envelope policy must not be combined with legacy standalone policy fields",
      );
    }

    if (input.policy !== undefined) {
      policy = canonicalEnvelopePolicy(input.policy);
    } else if (hasLegacyPolicyFields) {
      let allowedSigners: ExpectedSignerV2[] | undefined;
      if (input.allowlist !== undefined) {
        if (!isDenseDataArray(input.allowlist, MAX_ALLOWLIST_ENTRIES) || input.allowlist.length === 0) {
          throw new TypeError("Legacy allowlist must be a non-empty array");
        }
        allowedSigners = input.allowlist
          .map((entry) => canonicalSigner(entry as ExpectedSignerV2))
          .sort((a, b) => compareText(a.signerId, b.signerId));
        if (
          new Set(allowedSigners.map((entry) => entry.signerId)).size !==
          allowedSigners.length
        ) {
          throw new TypeError(
            "Legacy allowlist must not contain duplicate signer IDs",
          );
        }
      }

      const legacySignerIssuer = input.allowlistSignerId;
      if (
        legacySignerIssuer !== undefined &&
        (typeof legacySignerIssuer !== "string" ||
          canonicalBase64(legacySignerIssuer, "allowlistSignerId", 32)
            .byteLength !== 32)
      ) {
        throw new TypeError("allowlistSignerId must be a 32-byte fingerprint");
      }
      if (
        (allowedSigners && !legacySignerIssuer) ||
        (!allowedSigners && legacySignerIssuer)
      ) {
        throw new TypeError(
          "Legacy allowlist and allowlistSignerId must be supplied together",
        );
      }

      let algorithms: Record<string, unknown> = { mode: "open" };
      let issuerSignerId = legacySignerIssuer as string | undefined;
      let policyVersion: 0 | 1 = 0;

      if (
        input.algorithmPolicy !== undefined ||
        input.algorithmPolicyIssuerId !== undefined
      ) {
        if (
          !isRecord(input.algorithmPolicy) ||
          typeof input.algorithmPolicy.mode !== "string" ||
          typeof input.algorithmPolicyIssuerId !== "string"
        ) {
          throw new TypeError(
            "Legacy algorithm policy requires algorithmPolicy and algorithmPolicyIssuerId",
          );
        }
        const algorithmIssuer = input.algorithmPolicyIssuerId;
        canonicalBase64(algorithmIssuer, "algorithmPolicyIssuerId", 32);
        if (issuerSignerId && issuerSignerId !== algorithmIssuer) {
          throw new TypeError(
            "Legacy allowlist and algorithm policy must have the same issuer",
          );
        }
        issuerSignerId = algorithmIssuer;
        policyVersion = 1;
        if (
          input.algorithmPolicy.mode === "issuer" ||
          input.algorithmPolicy.mode === "open"
        ) {
          algorithms = { mode: input.algorithmPolicy.mode };
        } else if (
          input.algorithmPolicy.mode === "allowlist" &&
          isDenseDataArray(input.algorithmPolicy.algorithms, MAX_SIGNATURE_ALGORITHMS_PER_RECORD)
        ) {
          algorithms = {
            mode: "allowlist",
            allowedAlgorithms: input.algorithmPolicy.algorithms,
          };
        } else {
          throw new TypeError("Legacy algorithm policy mode is unsupported");
        }
      }

      if (issuerSignerId) {
        policy = canonicalEnvelopePolicy({
          version: policyVersion,
          issuerSignerId,
          signers: allowedSigners
            ? { mode: "allowlist", allowedSigners }
            : { mode: "open" },
          algorithms,
        });
      }
    }

    let seal: InternalSeal | undefined;
    if (input.seal !== undefined) {
      if (
        !isRecord(input.seal) ||
        (input.seal.payloadVersion !== 1 && input.seal.payloadVersion !== 2) ||
        typeof input.seal.timestamp !== "string" ||
        typeof input.seal.sealedBy !== "string"
      ) {
        throw new TypeError("V2 envelope seal is malformed");
      }
      assertExactKeys(input.seal, ["hash", "timestamp", "sealedBy", "payloadVersion"], "seal");
      validTimestamp(input.seal.timestamp, "seal.timestamp");
      if (
        canonicalBase64(input.seal.sealedBy, "seal.sealedBy", 32).byteLength !== 32
      ) {
        throw new TypeError("seal.sealedBy must encode a 32-byte fingerprint");
      }
      seal = {
        hash: MajikHash.fromJSON(input.seal.hash),
        timestamp: input.seal.timestamp,
        sealedBy: input.seal.sealedBy,
        payloadVersion: input.seal.payloadVersion,
      };
      if (
        seal.payloadVersion === 1 &&
        signatures.some((signature) => signature.payloadVersion !== 1)
      ) {
        throw new TypeError(
          "A migrated v1 seal may only contain migrated v1 signature records",
        );
      }
    }

    if (seal) {
      if (
        !signatures.some((signature) => signature.signerId === seal!.sealedBy)
      ) {
        throw new TypeError(
          "The recorded sealer must be one of the envelope signers",
        );
      }
      if (
        policy &&
        (policy.signers.mode === "allowlist" ||
          policy.algorithms.mode !== "open") &&
        seal.sealedBy !== policy.issuerSignerId
      ) {
        throw new TypeError(
          "Only the envelope policy issuer may seal a restricted envelope",
        );
      }
    }

    const fileVersions =
      input.fileVersions === undefined
        ? []
        : Array.isArray(input.fileVersions)
          ? input.fileVersions.map((entry, index) =>
              parseFileVersion(entry, index),
            )
          : (() => {
              throw new TypeError("fileVersions must be an array");
            })();

    const chainAnchors =
      input.chainAnchors === undefined
        ? []
        : Array.isArray(input.chainAnchors)
          ? input.chainAnchors.map((entry, index) => parseAnchor(entry, index))
          : (() => {
              throw new TypeError("chainAnchors must be an array");
            })();

    if (chainAnchors.length > 0 && !seal) {
      throw new TypeError("Chain anchors require a sealed envelope");
    }
    if (
      new Set(chainAnchors.map((anchor) => anchor.id)).size !==
      chainAnchors.length
    ) {
      throw new TypeError("Chain anchor IDs must be unique");
    }
    if (
      seal &&
      chainAnchors.some((anchor) => !anchor.digest.equals(seal!.hash))
    ) {
      throw new TypeError(
        "Every chain anchor must reference the current envelope seal",
      );
    }

    const envelope = new MajikSignatureEnvelopeV2(
      {
        signatures,
        ...(policy ? { policy } : {}),
        ...(seal ? { seal } : {}),
        chainAnchors,
        fileVersions,
      },
      V2_ENVELOPE_CONSTRUCTION_TOKEN,
    );

    const chain = envelope.verifyVersionChainIntegrity();
    if (!chain.valid) {
      throw new TypeError(chain.reason ?? "V2 file-version chain is invalid");
    }
    const policyIntegrity = envelope.verifyPolicyIntegrity();
    if (signatures.length > 0 && !policyIntegrity.valid) {
      throw new TypeError(
        policyIntegrity.reason ?? "V2 envelope policy is invalid",
      );
    }
    return envelope;
  }

  /**
   * Normalize a v1 envelope, converting all legacy digest fields into
   * MajikHash objects. V1 signatures and seals retain their original payload
   * versions so they can be verified exactly as originally produced.
   */
  static fromLegacyJSON(input: MultiSigEnvelope): MajikSignatureEnvelopeV2 {
    // This is a public compatibility boundary: validate every collection and
    // nested object before reading any caller-controlled property.
    if (!isPlainDataRecord(input) || input.version !== 1) {
      throw new TypeError("Legacy envelope must be a plain V1 data object");
    }
    if (
      !isDenseDataArray(input.signatures, MAX_SIGNATURES_PER_ENVELOPE) ||
      (input.allowlist !== undefined &&
        !isDenseDataArray(input.allowlist, MAX_ALLOWLIST_ENTRIES)) ||
      (input.fileVersions !== undefined &&
        !isDenseDataArray(input.fileVersions, MAX_FILE_VERSIONS)) ||
      (input.chainAnchors !== undefined &&
        !isDenseDataArray(input.chainAnchors, MAX_CHAIN_ANCHORS))
    ) {
      throw new TypeError("Legacy envelope contains a sparse or oversized collection");
    }
    if (
      (input.allowlist === undefined) !==
      (input.allowlistSignerId === undefined)
    ) {
      throw new TypeError(
        "Legacy allowlist and allowlistSignerId must be supplied together",
      );
    }
    if (input.allowlistSignerId !== undefined) {
      canonicalBase64(input.allowlistSignerId, "allowlistSignerId", 32);
    }

    const allowlist = input.allowlist?.map((entry) => {
      if (!isPlainDataRecord(entry)) {
        throw new TypeError("Legacy allowlist entries must be plain data objects");
      }
      return canonicalSigner({
        signerId: entry.signerId,
        keys: [
          { id: "classic:ed25519", publicKey: entry.edPublicKey },
          { id: "pq:ml-dsa-87", publicKey: entry.mlDsaPublicKey },
        ],
      });
    });

    const signatures = input.signatures.map((entry) =>
      MajikSignatureRecordV2.fromLegacyJSON(entry),
    );

    const fileVersions: FileVersionV2[] | undefined = input.fileVersions?.map(
      (entry) => {
        if (!isPlainDataRecord(entry)) {
          throw new TypeError("Legacy file-version entries must be plain data objects");
        }
        return ({
        version: entry.version,
        timestamp: entry.timestamp,
        hashVersion: 1 as const,
        contentHash: MajikHash.fromLegacyBase64(
          entry.contentHash,
          HASH_ALGORITHM_ID.SHA_256,
        ).toJSON(),
        ...(entry.previousVersionHash
          ? {
              previousVersionHash: MajikHash.fromLegacyBase64(
                entry.previousVersionHash,
                HASH_ALGORITHM_ID.SHA_256,
              ).toJSON(),
            }
          : {}),
        ...(entry.createdBy !== undefined
          ? { createdBy: entry.createdBy }
          : {}),
        ...(entry.message !== undefined ? { message: entry.message } : {}),
        });
      },
    );

    let seal: EnvelopeSealV2 | undefined;
    if (
      input.sealHash !== undefined ||
      input.sealTimestamp !== undefined ||
      input.sealedBy !== undefined
    ) {
      if (!input.sealHash || !input.sealTimestamp || !input.sealedBy) {
        throw new TypeError(
          "Legacy envelope contains incomplete seal metadata",
        );
      }
      seal = {
        hash: MajikHash.fromLegacyHex(
          input.sealHash,
          HASH_ALGORITHM_ID.SHA3_512,
        ).toJSON(),
        timestamp: input.sealTimestamp,
        sealedBy: input.sealedBy,
        payloadVersion: 1,
      };
    }

    const chainAnchors = input.chainAnchors?.map((anchor) => {
      if (
        !isPlainDataRecord(anchor) ||
        !isPlainDataRecord(anchor.payload) ||
        !isPlainDataRecord(anchor.payload.digest)
      ) {
        throw new TypeError(
          "Legacy chain-anchor entries must contain plain payload and digest objects",
        );
      }
      const digest = anchor.payload.digest;
      if (digest.algorithm !== "SHA3-512") {
        throw new TypeError(
          "Legacy chain anchor must reference a SHA3-512 seal",
        );
      }
      return {
        version: 2 as const,
        id: anchor.id,
        chain: anchor.payload.chain,
        network: anchor.payload.network,
        digest: MajikHash.fromLegacyHex(
          digest.value,
          HASH_ALGORITHM_ID.SHA3_512,
        ).toJSON(),
        memo: anchor.memo,
        txSignature: anchor.txSignature,
        slot: anchor.slot,
        blockTime: anchor.blockTime,
        confirmedAt: anchor.confirmedAt,
        status: anchor.status,
      };
    });

    const derivedAlg = [
      ...new Set(signatures.flatMap((signature) => signature.algorithms)),
    ].sort(compareText);

    return MajikSignatureEnvelopeV2.fromJSON({
      version: 2,
      alg: derivedAlg,
      ...(allowlist
        ? {
            policy: {
              version: 0 as const,
              issuerSignerId: input.allowlistSignerId!,
              signers: {
                mode: "allowlist" as const,
                allowedSigners: allowlist,
              },
              algorithms: { mode: "open" as const },
            },
          }
        : {}),
      signatures: signatures.map((signature) => signature.toJSON()),
      ...(seal ? { seal } : {}),
      ...(chainAnchors ? { chainAnchors } : {}),
      ...(fileVersions ? { fileVersions } : {}),
    });
  }

  /** Return a detached JSON snapshot with normalized policy, canonical digest values, and the derived algorithm list. */
  toJSON(): MultiSigEnvelopeV2JSON {
    return {
      version: 2,
      alg: [...this.alg],
      ...(this.#policy
        ? { policy: canonicalEnvelopePolicy(this.#policy) }
        : {}),
      signatures: this.#signatures.map((signature) => signature.toJSON()),
      ...(this.#seal ? { seal: sealJSON(this.#seal) } : {}),
      ...(this.#chainAnchors.length > 0
        ? { chainAnchors: this.#chainAnchors.map(anchorJSON) }
        : {}),
      ...(this.#fileVersions.length > 0
        ? { fileVersions: this.#fileVersions.map(fileVersionJSON) }
        : {}),
    };
  }

  /** Serialize the complete V2 envelope to its standard CBOR wire representation. */
  toCBOR(): Uint8Array {
    const json = this.toJSON();
    const cbor = {
      version: 2,
      alg: [...json.alg],
      ...(json.policy ? { policy: policyToCBOR(json.policy) } : {}),
      signatures: json.signatures.map((signature) =>
        decodeCBOR(MajikSignatureRecordV2.fromJSON(signature).toCBOR()),
      ),
      ...(json.seal
        ? {
            seal: {
              hash: MajikHash.fromJSON(json.seal.hash).toCBOR(),
              timestamp: json.seal.timestamp,
              sealedBy: canonicalBase64(json.seal.sealedBy, "seal.sealedBy", 32),
              payloadVersion: json.seal.payloadVersion,
            },
          }
        : {}),
      ...(json.chainAnchors
        ? {
            chainAnchors: json.chainAnchors.map((anchor) => ({
              ...anchor,
              digest: MajikHash.fromJSON(anchor.digest).toCBOR(),
            })),
          }
        : {}),
      ...(json.fileVersions
        ? { fileVersions: json.fileVersions.map(fileVersionToCBOR) }
        : {}),
    };
    return encodeCBOR(cbor);
  }

  /** Decode and structurally validate a V2 envelope from CBOR bytes. */
  static fromCBOR(input: Uint8Array | ArrayBuffer): MajikSignatureEnvelopeV2 {
    const value = decodeCBOR(input);
    if (
      !isRecord(value) ||
      value.version !== 2 ||
      !isDenseDataArray(value.alg, MAX_SIGNATURE_ALGORITHMS_PER_RECORD) ||
      !isDenseDataArray(value.signatures, MAX_SIGNATURES_PER_ENVELOPE)
    ) {
      throw new TypeError("Invalid v2 envelope CBOR");
    }
    assertExactKeys(
      value,
      [
        "version",
        "alg",
        "policy",
        "signatures",
        "seal",
        "chainAnchors",
        "fileVersions",
        "allowlist",
        "allowlistSignerId",
        "algorithmPolicy",
        "algorithmPolicyIssuerId",
      ],
      "CBOR V2 envelope",
    );
    if (
      (value.allowlist !== undefined &&
        !isDenseDataArray(value.allowlist, MAX_ALLOWLIST_ENTRIES)) ||
      (value.chainAnchors !== undefined &&
        !isDenseDataArray(value.chainAnchors, MAX_CHAIN_ANCHORS)) ||
      (value.fileVersions !== undefined &&
        !isDenseDataArray(value.fileVersions, MAX_FILE_VERSIONS))
    ) {
      throw new TypeError("CBOR envelope contains a sparse or oversized collection");
    }

    const signatures = value.signatures.map((entry) =>
      MajikSignatureRecordV2.fromCBOR(encodeCBOR(entry)).toJSON(),
    );
    const allowlist = value.allowlist !== undefined
      ? value.allowlist.map((signer, signerIndex) => {
          if (
            !isRecord(signer) ||
            !(signer.signerId instanceof Uint8Array) ||
            !isDenseDataArray(signer.keys, MAX_SIGNATURE_ALGORITHMS_PER_RECORD)
          ) {
            throw new TypeError("Invalid CBOR allowlist entry");
          }
          assertExactKeys(signer, ["signerId", "keys"], `CBOR allowlist[${signerIndex}]`);
          return {
            signerId: bytesToBase64(signer.signerId),
            keys: signer.keys.map((entry, keyIndex) => {
              if (
                !isRecord(entry) ||
                typeof entry.id !== "string" ||
                !(entry.publicKey instanceof Uint8Array)
              ) {
                throw new TypeError("Invalid CBOR allowlist key");
              }
              assertExactKeys(entry, ["id", "publicKey"], `CBOR allowlist[${signerIndex}].keys[${keyIndex}]`);
              return {
                id: entry.id as KeyId,
                publicKey: bytesToBase64(entry.publicKey),
              };
            }),
          };
        })
      : undefined;

    let seal: EnvelopeSealV2 | undefined;
    if (value.seal !== undefined) {
      if (
        !isRecord(value.seal) ||
        !(value.seal.sealedBy instanceof Uint8Array)
      ) {
        throw new TypeError("Invalid CBOR envelope seal");
      }
      assertExactKeys(
        value.seal,
        ["hash", "timestamp", "sealedBy", "payloadVersion"],
        "CBOR envelope seal",
      );
      seal = {
        hash: MajikHash.fromCBOR(value.seal.hash).toJSON(),
        timestamp: String(value.seal.timestamp),
        sealedBy: bytesToBase64(value.seal.sealedBy),
        payloadVersion: value.seal.payloadVersion as 1 | 2,
      };
    }

    const chainAnchors = Array.isArray(value.chainAnchors)
      ? value.chainAnchors.map((anchor, index) => {
          if (!isRecord(anchor)) {
            throw new TypeError(`Invalid CBOR chain anchor ${index}`);
          }
          assertExactKeys(
            anchor,
            [
              "version", "id", "chain", "network", "digest", "memo",
              "txSignature", "slot", "blockTime", "confirmedAt", "status",
            ],
            `CBOR chain anchor[${index}]`,
          );
          return {
            ...anchor,
            digest: MajikHash.fromCBOR(anchor.digest).toJSON(),
          };
        })
      : undefined;

    const fileVersions = Array.isArray(value.fileVersions)
      ? value.fileVersions.map(fileVersionFromCBOR)
      : undefined;

    return MajikSignatureEnvelopeV2.fromJSON({
      version: 2,
      alg: value.alg as KeyId[],
      ...(allowlist ? { allowlist } : {}),
      ...(value.allowlistSignerId instanceof Uint8Array
        ? { allowlistSignerId: bytesToBase64(value.allowlistSignerId) }
        : {}),
      ...(value.algorithmPolicy
        ? { algorithmPolicy: value.algorithmPolicy }
        : {}),
      ...(value.algorithmPolicyIssuerId instanceof Uint8Array
        ? {
            algorithmPolicyIssuerId: bytesToBase64(
              value.algorithmPolicyIssuerId,
            ),
          }
        : {}),
      ...(value.policy ? { policy: policyFromCBOR(value.policy) } : {}),
      signatures,
      ...(seal ? { seal } : {}),
      ...(chainAnchors ? { chainAnchors } : {}),
      ...(fileVersions ? { fileVersions } : {}),
    });
  }

  /** Serialize as Base64 JSON for lightweight transport (no MJKSIG header). */
  serialize(): string {
    const bytes = new TextEncoder().encode(JSON.stringify(this.toJSON()));
    return bytesToBase64(bytes);
  }

  /** Decode the Base64 JSON representation emitted by serialize(). */
  static deserialize(base64: string): MajikSignatureEnvelopeV2 {
    const maximumEncodedLength = Math.ceil(MAX_ENVELOPE_BYTES / 3) * 4;
    if (
      typeof base64 !== "string" ||
      base64.length === 0 ||
      base64.length > maximumEncodedLength
    ) {
      throw new RangeError(
        `Serialized envelope exceeds the maximum supported size of ${MAX_ENVELOPE_BYTES} bytes`,
      );
    }
    const bytes = canonicalBase64(base64, "base64");
    if (bytes.byteLength > MAX_ENVELOPE_BYTES) {
      throw new RangeError(
        `Serialized envelope exceeds the maximum supported size of ${MAX_ENVELOPE_BYTES} bytes`,
      );
    }
    const json = new TextDecoder("utf-8", { fatal: true }).decode(bytes);
    return MajikSignatureEnvelopeV2.fromJSON(JSON.parse(json));
  }

  /** Encode a v2 envelope as a self-identifying MJKSIG v2 CBOR container. */
  toMJKSIGBytes(): Uint8Array {
    const payload = this.toCBOR();
    if (payload.byteLength === 0 || payload.byteLength > MAX_ENVELOPE_BYTES) {
      throw new RangeError(
        "MJKSIG v2 payload is empty or exceeds the configured envelope limit",
      );
    }
    const out = new Uint8Array(MJKSIG_HEADER_LEN + payload.byteLength);
    out.set(MJKSIG_MAGIC, 0);
    out[MJKSIG_MAGIC_LEN] = MJKSIG_VERSION;
    out[MJKSIG_MAGIC_LEN + 1] = 0;
    const view = new DataView(out.buffer, out.byteOffset, out.byteLength);
    view.setUint32(MJKSIG_MAGIC_LEN + 2, payload.byteLength, false);
    out.set(payload, MJKSIG_HEADER_LEN);
    return out;
  }

  /** Browser-friendly MJKSIG container. */
  toMJKSIG(): Blob {
    const bytes = this.toMJKSIGBytes();
    const ownedBuffer = Uint8Array.from(bytes).buffer as ArrayBuffer;
    return new Blob([ownedBuffer], { type: MJKSIG_MEDIA_TYPE });
  }

  /**
   * Read a legacy JSON container, legacy CBOR-v1-schema container, or new
   * CBOR-v2-schema container. All accepted inputs normalize to the v2 class.
   */
  static async fromMJKSIG(
    input: Blob | Uint8Array | ArrayBuffer,
  ): Promise<MajikSignatureEnvelopeV2> {
    let raw: Uint8Array;
    if (input instanceof Uint8Array) {
      raw = Uint8Array.from(input);
    } else if (input instanceof ArrayBuffer) {
      raw = new Uint8Array(input.slice(0));
    } else if (typeof Blob !== "undefined" && input instanceof Blob) {
      if (input.size > MAX_ENVELOPE_BYTES + MJKSIG_HEADER_LEN) {
        throw new RangeError(
          "MJKSIG input exceeds the configured envelope limit",
        );
      }
      raw = new Uint8Array(await input.arrayBuffer());
    } else {
      throw new TypeError(
        "fromMJKSIG requires a Blob, Uint8Array, or ArrayBuffer",
      );
    }

    if (raw.byteLength > MAX_ENVELOPE_BYTES + MJKSIG_HEADER_LEN) {
      throw new RangeError(
        "MJKSIG input exceeds the configured envelope limit",
      );
    }
    if (raw.byteLength < MJKSIG_HEADER_LEN + 1) {
      throw new TypeError(
        "MJKSIG input is too short to contain a valid header and payload",
      );
    }

    for (let index = 0; index < MJKSIG_MAGIC_LEN; index++) {
      if (raw[index] !== MJKSIG_MAGIC[index]) {
        throw new TypeError('Malformed MJKSIG: missing "MJKSIG" magic bytes');
      }
    }

    const version = raw[MJKSIG_MAGIC_LEN];
    if (!(MJKSIG_SUPPORTED_VERSIONS as readonly number[]).includes(version)) {
      throw new TypeError(`Unsupported MJKSIG container version: ${version}`);
    }
    if (raw[MJKSIG_MAGIC_LEN + 1] !== 0) {
      throw new TypeError(
        "Malformed MJKSIG: reserved header byte must be zero",
      );
    }

    const view = new DataView(raw.buffer, raw.byteOffset, raw.byteLength);
    const payloadLength = view.getUint32(MJKSIG_MAGIC_LEN + 2, false);
    if (payloadLength === 0 || payloadLength > MAX_ENVELOPE_BYTES) {
      throw new TypeError("Malformed MJKSIG: invalid payload length");
    }
    const end = MJKSIG_HEADER_LEN + payloadLength;
    if (end !== raw.byteLength) {
      throw new TypeError(
        end > raw.byteLength
          ? "Malformed MJKSIG: declared payload length exceeds the input"
          : "Malformed MJKSIG: unexpected trailing bytes",
      );
    }

    const payload = raw.subarray(MJKSIG_HEADER_LEN, end);
    if (version === MJKSIG_JSON_VERSION) {
      const decoded = JSON.parse(
        new TextDecoder("utf-8", { fatal: true }).decode(payload),
      ) as unknown;
      if (
        isRecord(decoded) &&
        decoded.version === 1 &&
        typeof decoded.signerId === "string" &&
        typeof decoded.edSignature === "string"
      ) {
        return MajikSignatureEnvelopeV2.fromLegacyJSON({
          version: 1,
          signatures: [
            decoded as unknown as MultiSigEnvelope["signatures"][number],
          ],
        });
      }
      return MajikSignatureEnvelopeV2.fromLegacyJSON(
        decoded as MultiSigEnvelope,
      );
    }

    const decoded = decodeCBOR(payload);
    if (isRecord(decoded) && decoded.version === 2) {
      return MajikSignatureEnvelopeV2.fromCBOR(payload);
    }
    if (isRecord(decoded) && decoded.version === 1) {
      return MajikSignatureEnvelopeV2.fromLegacyJSON(envelopeFromCBOR(decoded));
    }
    throw new TypeError("Unsupported MJKSIG CBOR envelope schema version");
  }

  /** Return a new envelope with one signer record appended or replaced. */
  withSignature(
    input: MajikSignatureRecordV2 | MajikSignatureV2JSON,
  ): MajikSignatureEnvelopeV2 {
    if (this.isSealed) {
      throw new Error("Cannot add signatures to a sealed v2 envelope");
    }
    const signature =
      input instanceof MajikSignatureRecordV2
        ? input
        : MajikSignatureRecordV2.fromJSON(input);
    this.#assertCanSign(signature);
    this.#assertPolicySignature(signature);

    const signatures = [
      ...this.#signatures.filter(
        (entry) => entry.signerId !== signature.signerId,
      ),
      signature,
    ];
    signatures.sort((a, b) => compareText(a.signerId, b.signerId));
    return MajikSignatureEnvelopeV2.fromJSON({
      ...this.toJSON(),
      alg: [...new Set(signatures.flatMap((entry) => entry.algorithms))].sort(
        compareText,
      ),
      signatures: signatures.map((entry) => entry.toJSON()),
    });
  }

  /** Append a hash-linked file revision; previousVersionHash is a SHA-256 HashEntry. */
  withFileVersion(entry: FileVersionV2Input): MajikSignatureEnvelopeV2 {
    if (this.isSealed) {
      throw new Error("Cannot add a file version to a sealed v2 envelope");
    }
    const previous = this.#fileVersions[this.#fileVersions.length - 1];
    const expectedVersion = (previous?.version ?? 0) + 1;
    if (entry.version !== expectedVersion) {
      throw new TypeError(`FileVersion.version must be ${expectedVersion}`);
    }
    const expectedPrevious = previous
      ? MajikSignatureEnvelopeV2.hashFileVersionEntry(
          fileVersionJSON(previous),
          entry.previousVersionHash?.alg ??
            MajikHash.fromJSON(entry.contentHash).alg,
        )
      : undefined;
    const suppliedPrevious = entry.previousVersionHash
      ? MajikHash.fromJSON(entry.previousVersionHash)
      : undefined;
    const versionedEntry: FileVersionV2 = { ...entry, hashVersion: 2 };
    if (
      (expectedPrevious &&
        (!suppliedPrevious || !expectedPrevious.equals(suppliedPrevious))) ||
      (!expectedPrevious && suppliedPrevious)
    ) {
      throw new TypeError(
        "FileVersion.previousVersionHash does not link to the current revision",
      );
    }

    return MajikSignatureEnvelopeV2.fromJSON({
      ...this.toJSON(),
      fileVersions: [
        ...this.#fileVersions.map(fileVersionJSON),
        versionedEntry,
      ],
    });
  }

  /** Apply an integrity seal. The new v2 seal commits to all signature records and revisions. */
  withSeal(
    sealedBy: MajikKeyFingerprint,
    timestamp: string = new Date().toISOString(),
    hashAlgorithm: HashAlgorithmId = HASH_ALGORITHM_ID.SHA3_512,
  ): MajikSignatureEnvelopeV2 {
    if (this.isSealed) throw new Error("Envelope is already sealed");
    if (this.#signatures.length === 0)
      throw new Error("Cannot seal an unsigned envelope");
    validTimestamp(timestamp, "seal.timestamp");
    canonicalBase64(sealedBy, "seal.sealedBy", 32);
    if (
      this.#policy &&
      (this.#policy.signers.mode === "allowlist" ||
        this.#policy.algorithms.mode !== "open") &&
      this.#policy.issuerSignerId !== sealedBy
    ) {
      throw new Error(
        "Only the envelope policy issuer may seal a restricted envelope",
      );
    }
    if (
      !this.#signatures.some((signature) => signature.signerId === sealedBy)
    ) {
      throw new Error("The sealer must be one of the envelope's signers");
    }

    const hash = this.#computeV2SealHash(timestamp, sealedBy, hashAlgorithm);
    return MajikSignatureEnvelopeV2.fromJSON({
      ...this.toJSON(),
      seal: {
        hash: hash.toJSON(),
        timestamp,
        sealedBy,
        payloadVersion: 2,
      },
    });
  }

  /** Add or replace an external anchor after confirming it targets this seal. */
  withChainAnchor(
    input: Omit<InternalChainAnchor, "digest"> & {
      digest: MajikHash | MajikHashJSON;
    },
  ): MajikSignatureEnvelopeV2 {
    if (!this.#seal)
      throw new Error("Envelope must be sealed before anchoring");
    const digest =
      input.digest instanceof MajikHash
        ? input.digest
        : MajikHash.fromJSON(input.digest);
    if (!digest.equals(this.#seal.hash)) {
      throw new Error("Chain anchor digest does not match the current seal");
    }
    const anchor: InternalChainAnchor = { ...input, digest, version: 2 };
    const next = [
      ...this.#chainAnchors.filter((entry) => entry.id !== anchor.id),
      anchor,
    ];
    return MajikSignatureEnvelopeV2.fromJSON({
      ...this.toJSON(),
      chainAnchors: next.map(anchorJSON),
    });
  }

  /** Verify the complete issuer policy, its commitment, and every signer. */
  verifyPolicyIntegrity(): PolicyIntegrityV2 {
    const policy = this.#policy;
    if (!policy) {
      return this.#signatures.some((entry) => entry.policyHash)
        ? {
            valid: false,
            reason:
              "A signature contains policyHash but the envelope has no policy",
          }
        : { valid: true };
    }

    if (this.#signatures.length === 0) {
      return {
        valid: true,
        policyVersion: policy.version,
        issuerSignerId: policy.issuerSignerId,
      };
    }

    const issuer = this.#signatures.find(
      (entry) => entry.signerId === policy.issuerSignerId,
    );
    if (!issuer) {
      return {
        valid: false,
        policyVersion: policy.version,
        issuerSignerId: policy.issuerSignerId,
        reason: "The envelope policy issuer signature is missing",
      };
    }

    if (policy.version === 0) {
      if (this.#signatures.some((entry) => entry.policyHash)) {
        return {
          valid: false,
          policyVersion: 0,
          issuerSignerId: policy.issuerSignerId,
          reason: "Legacy V2 allowlist records must not contain policyHash",
        };
      }
      const allowlistHash = issuer.allowlistHash;
      if (!allowlistHash) {
        return {
          valid: false,
          policyVersion: 0,
          issuerSignerId: policy.issuerSignerId,
          reason: "Legacy allowlist issuer signature is missing allowlistHash",
        };
      }
      const allowedSigners = policy.signers.allowedSigners;
      const expectedAllowlistHash =
        issuer.payloadVersion === 1
          ? MajikHash.digest(
              JSON.stringify(
                [...allowedSigners]
                  .sort((a, b) => a.signerId.localeCompare(b.signerId))
                  .map((entry) => ({
                    signerId: entry.signerId,
                    edPublicKey:
                      entry.keys.find((key) => key.id === "classic:ed25519")
                        ?.publicKey ?? "",
                    mlDsaPublicKey:
                      entry.keys.find((key) => key.id === "pq:ml-dsa-87")
                        ?.publicKey ?? "",
                  })),
              ),
              HASH_ALGORITHM_ID.SHA_256,
            )
          : MajikSignatureEnvelopeV2.hashAllowlist(
              allowedSigners,
              allowlistHash.alg,
            );
      if (!allowlistHash.equals(expectedAllowlistHash)) {
        return {
          valid: false,
          policyVersion: 0,
          issuerSignerId: policy.issuerSignerId,
          reason:
            "Legacy allowlist hash does not match the issuer signed commitment",
        };
      }
      try {
        for (const signature of this.#signatures)
          this.#assertCanSign(signature);
      } catch (error) {
        return {
          valid: false,
          policyVersion: 0,
          issuerSignerId: policy.issuerSignerId,
          reason:
            error instanceof Error
              ? error.message
              : "A signer violates the legacy allowlist",
        };
      }
      return {
        valid: true,
        policyVersion: 0,
        issuerSignerId: policy.issuerSignerId,
      };
    }

    if (!issuer.policyHash) {
      return {
        valid: false,
        policyVersion: policy.version,
        issuerSignerId: policy.issuerSignerId,
        issuerAlgorithms: issuer.algorithms,
        reason:
          "The issuer signature is missing the envelope policy commitment",
      };
    }
    let expectedPolicyHash: MajikHash;
    try {
      expectedPolicyHash = MajikSignatureEnvelopeV2.hashPolicy(
        policy,
        issuer.algorithms,
        issuer.policyHash.alg,
      );
    } catch (error) {
      return {
        valid: false,
        policyVersion: policy.version,
        issuerSignerId: policy.issuerSignerId,
        issuerAlgorithms: issuer.algorithms,
        reason:
          error instanceof Error
            ? error.message
            : "Unable to recompute the envelope policy commitment",
      };
    }
    if (!issuer.policyHash.equals(expectedPolicyHash)) {
      return {
        valid: false,
        policyVersion: policy.version,
        issuerSignerId: policy.issuerSignerId,
        issuerAlgorithms: issuer.algorithms,
        reason: "Envelope policy does not match the issuer signed commitment",
      };
    }
    for (const signature of this.#signatures) {
      if (signature.signerId !== issuer.signerId && signature.policyHash) {
        return {
          valid: false,
          policyVersion: policy.version,
          issuerSignerId: issuer.signerId,
          issuerAlgorithms: issuer.algorithms,
          reason: "Only the issuer signature may carry policyHash",
        };
      }
      try {
        this.#assertCanSign(signature);
        this.#assertAlgorithmsAgainstIssuer(
          signature.algorithms,
          issuer.algorithms,
        );
      } catch (error) {
        return {
          valid: false,
          policyVersion: policy.version,
          issuerSignerId: issuer.signerId,
          issuerAlgorithms: issuer.algorithms,
          reason:
            error instanceof Error
              ? error.message
              : "A signer violates the envelope policy",
        };
      }
    }
    return {
      valid: true,
      policyVersion: policy.version,
      issuerSignerId: issuer.signerId,
      issuerAlgorithms: Object.freeze([...issuer.algorithms]),
    };
  }

  /**
   * Evaluate committed and caller-supplied required-signer/quorum conditions.
   * Inputs are identities from successfully verified records; trusted identities
   * must be a subset of those records and come from independent caller key sets.
   */
  evaluatePolicyRequirements(
    verifiedSignerIds: readonly MajikKeyFingerprint[],
    trustedSignerIds: readonly MajikKeyFingerprint[] = [],
    options: {
      requiredSigners?: readonly MajikKeyFingerprint[];
      quorum?: EnvelopeQuorumV2;
    } = {},
  ): PolicyEvaluationV2 {
    if (!isRecord(options)) {
      throw new TypeError("Policy evaluation options must be a plain data object");
    }
    assertExactKeys(options, ["requiredSigners", "quorum"], "policy evaluation options");

    const validateIds = (
      values: readonly string[],
      field: string,
      rejectDuplicates: boolean,
    ): Set<string> => {
      if (!isDenseDataArray(values, MAX_ALLOWLIST_ENTRIES)) {
        throw new TypeError(`${field} must be a dense array of no more than ${MAX_ALLOWLIST_ENTRIES} signer IDs`);
      }
      const ids = new Set<string>();
      for (let index = 0; index < values.length; index++) {
        const value = values[index];
        if (typeof value !== "string" || canonicalBase64(value, `${field}[${index}]`, 32).byteLength !== 32) {
          throw new TypeError(`${field}[${index}] must be a 32-byte signer fingerprint`);
        }
        if (ids.has(value) && rejectDuplicates) {
          throw new TypeError(`${field} must not contain duplicate signer IDs`);
        }
        ids.add(value);
      }
      return ids;
    };

    // Count distinct identities, not signature records: a signer may sign
    // multiple revisions without increasing the quorum count.
    const verified = validateIds(verifiedSignerIds, "verifiedSignerIds", false);
    const trusted = validateIds(trustedSignerIds, "trustedSignerIds", false);
    for (const signerId of trusted) {
      if (!verified.has(signerId)) {
        throw new TypeError("trustedSignerIds must be a subset of verifiedSignerIds");
      }
    }

    const committedRequired = this.#policy?.version === 2
      ? [...(this.#policy.requiredSigners ?? [])]
      : [];
    const requestedRequired = options.requiredSigners === undefined
      ? []
      : [...validateIds(options.requiredSigners, "requiredSigners", true)];
    const required = new Set([...committedRequired, ...requestedRequired]);

    let minimumSigners = this.#policy?.version === 2
      ? this.#policy.quorum?.minimumSigners
      : undefined;
    if (options.quorum !== undefined) {
      if (!isRecord(options.quorum)) {
        throw new TypeError("quorum must be a plain data object");
      }
      assertExactKeys(options.quorum, ["minimumSigners"], "quorum");
      if (
        !Number.isSafeInteger(options.quorum.minimumSigners) ||
        (options.quorum.minimumSigners as number) < 1 ||
        (options.quorum.minimumSigners as number) > MAX_ALLOWLIST_ENTRIES
      ) {
        throw new TypeError(`quorum.minimumSigners must be an integer from 1 to ${MAX_ALLOWLIST_ENTRIES}`);
      }
      minimumSigners = Math.max(minimumSigners ?? 0, options.quorum.minimumSigners);
    }

    const requiredSigners = [...required].sort(compareText);
    const missingRequiredSigners = requiredSigners.filter((signerId) => !verified.has(signerId));
    const missingTrustedRequiredSigners = requiredSigners.filter((signerId) => !trusted.has(signerId));
    const quorumSatisfied = minimumSigners === undefined || verified.size >= minimumSigners;
    const trustedQuorumSatisfied = minimumSigners === undefined || trusted.size >= minimumSigners;
    const satisfied = missingRequiredSigners.length === 0 && quorumSatisfied;
    const trustedSatisfied = missingTrustedRequiredSigners.length === 0 && trustedQuorumSatisfied;
    const reasons: string[] = [];
    if (missingRequiredSigners.length > 0) {
      reasons.push(`Missing required signer(s): ${missingRequiredSigners.join(", ")}`);
    }
    if (!quorumSatisfied && minimumSigners !== undefined) {
      reasons.push(`Signer quorum not met: ${verified.size} verified; ${minimumSigners} required`);
    }
    const trustedReasons: string[] = [];
    if (missingTrustedRequiredSigners.length > 0) {
      trustedReasons.push(`Required signer(s) not independently trusted: ${missingTrustedRequiredSigners.join(", ")}`);
    }
    if (!trustedQuorumSatisfied && minimumSigners !== undefined) {
      trustedReasons.push(`Trusted signer quorum not met: ${trusted.size} trusted; ${minimumSigners} required`);
    }

    return {
      satisfied,
      trustedSatisfied,
      requiredSigners: Object.freeze(requiredSigners),
      missingRequiredSigners: Object.freeze(missingRequiredSigners),
      missingTrustedRequiredSigners: Object.freeze(missingTrustedRequiredSigners),
      ...(minimumSigners !== undefined ? { minimumSigners } : {}),
      verifiedSignerCount: verified.size,
      trustedSignerCount: trusted.size,
      quorumSatisfied,
      trustedQuorumSatisfied,
      ...(reasons.length > 0 ? { reason: reasons.join("; ") } : {}),
      ...(trustedReasons.length > 0 ? { trustedReason: trustedReasons.join("; ") } : {}),
    };
  }

  /** @deprecated Use verifyPolicyIntegrity(); this alias checks all policy rules. */
  verifyAllowlistIntegrity(): { valid: boolean; reason?: string } {
    const result = this.verifyPolicyIntegrity();
    return {
      valid: result.valid,
      ...(result.reason ? { reason: result.reason } : {}),
    };
  }

  /** @deprecated Use verifyPolicyIntegrity(). */
  verifyAlgorithmPolicyIntegrity(): PolicyIntegrityV2 {
    return this.verifyPolicyIntegrity();
  }

  /** Verify only the structural sequence and hash links between file revisions. */
  verifyVersionChainIntegrity(): { valid: boolean; reason?: string } {
    for (let index = 0; index < this.#fileVersions.length; index++) {
      const entry = this.#fileVersions[index];
      if (entry.version !== index + 1) {
        return {
          valid: false,
          reason: `fileVersions[${index}].version is not sequential`,
        };
      }
      if (index === 0) {
        if (entry.previousVersionHash) {
          return {
            valid: false,
            reason: "First file version must not have previousVersionHash",
          };
        }
        continue;
      }
      const expected = MajikSignatureEnvelopeV2.hashFileVersionEntry(
        fileVersionJSON(this.#fileVersions[index - 1]),
        entry.previousVersionHash?.alg,
      );
      if (!entry.previousVersionHash || !entry.previousVersionHash.equals(expected)) {
        return {
          valid: false,
          reason: `fileVersions[${index}].previousVersionHash mismatch`,
        };
      }
    }
    if (
      this.#fileVersions.length === 0 &&
      this.#signatures.some((signature) => signature.versionChainHash)
    ) {
      return {
        valid: false,
        reason: "A signature contains versionChainHash but the envelope has no fileVersions chain",
      };
    }
    return { valid: true };
  }

  /**
   * Verify that each signature commits to one revision prefix and every
   * recorded revision has a corresponding signature. This is deliberately
   * separate from structural validation because signing creates the version
   * entry before appending its signature.
   */
  verifySignatureRevisionIntegrity(): { valid: boolean; reason?: string } {
    if (this.#fileVersions.length === 0) {
      return this.#signatures.some((signature) => signature.versionChainHash)
        ? {
            valid: false,
            reason: "A signature contains versionChainHash but the envelope has no fileVersions chain",
          }
        : { valid: true };
    }

    const matchedVersions = new Set<number>();
    for (const signature of this.#signatures) {
      const candidates = this.#fileVersions
        .map((version, index) => ({ version, index }))
        .filter(({ version }) => version.contentHash.equals(signature.contentHash));

      if (candidates.length === 0) {
        return {
          valid: false,
          reason: `No fileVersions entry matches signer ${signature.signerId}'s contentHash`,
        };
      }

      let matchedIndex = -1;
      if (signature.versionChainHash) {
        matchedIndex = candidates.find(({ index }) => {
          const expected = MajikSignatureEnvelopeV2.hashFileVersionChain(
            this.#fileVersions
              .slice(0, index + 1)
              .map(fileVersionJSON),
            signature.versionChainHash!.alg,
          );
          return expected.equals(signature.versionChainHash!);
        })?.index ?? -1;
      } else if (signature.payloadVersion === 1) {
        const legacyMatch = candidates.find(
          ({ version }) =>
            version.timestamp === signature.timestamp &&
            (version.createdBy === undefined || version.createdBy === signature.signerId),
        );
        matchedIndex = legacyMatch?.index ?? candidates[0].index;
      } else {
        return {
          valid: false,
          reason: `V2 signature is missing versionChainHash for signer ${signature.signerId}`,
        };
      }

      if (matchedIndex < 0) {
        return {
          valid: false,
          reason: `versionChainHash mismatch for signer ${signature.signerId}`,
        };
      }
      matchedVersions.add(matchedIndex);
    }

    for (let index = 0; index < this.#fileVersions.length; index++) {
      if (!matchedVersions.has(index)) {
        return {
          valid: false,
          reason: `fileVersions[${index}] has no corresponding signer record`,
        };
      }
    }
    return { valid: true };
  }

  /** Verify the envelope seal using its retained payload version. */
  verifySeal(): SealVerificationV2 {
    if (!this.#seal) return { valid: false, authenticated: false, reason: "Envelope is not sealed" };
    const expected =
      this.#seal.payloadVersion === 1
        ? this.#computeV1SealHash(this.#seal.timestamp)
        : this.#computeV2SealHash(
            this.#seal.timestamp,
            this.#seal.sealedBy,
            this.#seal.hash.alg,
          );
    if (!expected.equals(this.#seal.hash)) {
      return {
        valid: false,
        sealedBy: this.#seal.sealedBy,
        timestamp: this.#seal.timestamp,
        hash: this.#seal.hash,
        authenticated: false,
        reason: "Seal hash does not match the canonical envelope state",
      };
    }
    return {
      valid: true,
      sealedBy: this.#seal.sealedBy,
      timestamp: this.#seal.timestamp,
      hash: this.#seal.hash,
      authenticated: false,
    };
  }

  /** Return seal metadata without recomputing the seal. */
  getSealInfo(): SealVerificationV2 | null {
    return this.#seal
      ? {
          valid: true,
          sealedBy: this.#seal.sealedBy,
          timestamp: this.#seal.timestamp,
          hash: this.#seal.hash,
          authenticated: false,
        }
      : null;
  }

  #assertSignerKeysAllowed(
    signerId: MajikKeyFingerprint,
    keys: readonly { id: KeyId; publicKey: string }[],
  ): void {
    const rule = this.#policy?.signers;
    if (!rule || rule.mode === "open") return;
    // Newly authored policies require the issuer in allowedSigners, so the
    // issuer's exact public-key set is checked like every other signer. Retain
    // the bypass only for legacy V2 policy records that predate this invariant.
    if (
      this.#policy?.version === 0 &&
      signerId === this.#policy.issuerSignerId
    ) return;

    const expected = rule.allowedSigners.find(
      (entry) => entry.signerId === signerId,
    );
    if (!expected)
      throw new Error(
        "Signer is not present in envelope.policy.signers.allowedSigners",
      );

    const expectedKeys = new Map(
      expected.keys.map((entry) => [entry.id, entry.publicKey]),
    );
    if (
      expectedKeys.size !== keys.length ||
      keys.some((entry) => expectedKeys.get(entry.id) !== entry.publicKey)
    ) {
      throw new Error(
        "Signer public keys do not match envelope.policy.signers.allowedSigners",
      );
    }
  }

  #assertCanSign(signature: MajikSignatureRecordV2): void {
    this.assertPolicyAllows(
      signature.signerId,
      signature.keys,
      signature.algorithms,
    );
  }

  #computeV1SealHash(timestamp: string): MajikHash {
    const signatories = [...this.#signatures]
      .sort((a, b) => a.signerId.localeCompare(b.signerId))
      .map((signature) => ({
        signerId: signature.signerId,
        edPublicKey:
          signature.keys.find((key) => key.id === "classic:ed25519")
            ?.publicKey ?? "",
        mlDsaPublicKey:
          signature.keys.find((key) => key.id === "pq:ml-dsa-87")?.publicKey ??
          "",
      }));
    const body = JSON.stringify({ ts: timestamp, signatories });
    const domainBytes = new TextEncoder().encode(MAJIK_SEAL_DOMAIN);
    const bodyBytes = new TextEncoder().encode(body);
    const bytes = new Uint8Array(domainBytes.length + bodyBytes.length);
    bytes.set(domainBytes, 0);
    bytes.set(bodyBytes, domainBytes.length);
    return MajikHash.fromBytes(sha3_512(bytes), HASH_ALGORITHM_ID.SHA3_512);
  }

  #assertPolicySignature(signature: MajikSignatureRecordV2): void {
    const policy = this.#policy;
    if (!policy) {
      if (signature.policyHash) {
        throw new TypeError(
          "A signature cannot include policyHash when the envelope has no policy",
        );
      }
      return;
    }

    if (policy.version === 0) {
      if (signature.policyHash) {
        throw new TypeError(
          "Legacy V2 allowlist signatures must not include policyHash",
        );
      }
      return;
    }

    const issuer = this.#signatures.find(
      (entry) => entry.signerId === policy.issuerSignerId,
    );
    if (!issuer) {
      if (signature.signerId !== policy.issuerSignerId) {
        throw new TypeError(
          "Only the recorded policy issuer may create the first envelope signature",
        );
      }
      if (!signature.policyHash) {
        throw new TypeError(
          "The issuer's first signature must commit to the complete envelope policy",
        );
      }
      const expected = MajikSignatureEnvelopeV2.hashPolicy(
        policy,
        signature.algorithms,
        signature.policyHash.alg,
      );
      if (!signature.policyHash.equals(expected)) {
        throw new TypeError(
          "Issuer signature policyHash does not match the envelope policy",
        );
      }
      this.#assertAlgorithmsAgainstIssuer(
        signature.algorithms,
        signature.algorithms,
      );
      return;
    }

    if (signature.signerId === policy.issuerSignerId) {
      if (!sameAlgorithms(signature.algorithms, issuer.algorithms)) {
        throw new TypeError(
          "The issuer cannot change its algorithm set after establishing the envelope policy",
        );
      }
      if (!signature.policyHash) {
        throw new TypeError(
          "A replacement issuer signature must retain the envelope policy commitment",
        );
      }
      const expected = MajikSignatureEnvelopeV2.hashPolicy(
        policy,
        signature.algorithms,
        signature.policyHash.alg,
      );
      if (!signature.policyHash.equals(expected)) {
        throw new TypeError(
          "Replacement issuer signature policyHash is invalid",
        );
      }
    } else if (signature.policyHash) {
      throw new TypeError("Only the issuer may carry policyHash");
    }

    this.#assertAlgorithmsAgainstIssuer(
      signature.algorithms,
      issuer.algorithms,
    );
  }

  #assertAlgorithmsAgainstIssuer(
    algorithms: readonly KeyId[],
    issuerAlgorithms: readonly KeyId[],
  ): void {
    const rule = this.#policy?.algorithms;
    if (!rule || rule.mode === "open") return;
    if (
      rule.mode === "issuer" &&
      !sameAlgorithms(algorithms, issuerAlgorithms)
    ) {
      throw new TypeError(
        "Every succeeding signer must use the exact algorithm set selected by the issuer",
      );
    }
    if (
      rule.mode === "allowlist" &&
      !algorithmsAreSubset(algorithms, rule.allowedAlgorithms)
    ) {
      throw new TypeError(
        "Signer selected an algorithm outside policy.algorithms.allowedAlgorithms",
      );
    }
  }

  #computeV2SealHash(
    timestamp: string,
    sealedBy: MajikKeyFingerprint,
    hashAlgorithm: HashAlgorithmId,
  ): MajikHash {
    const legacyPolicyFields =
      this.#policy?.version === 0
        ? {
            allowlist: this.#policy.signers.allowedSigners.map(copySigner),
            allowlistSignerId: this.#policy.issuerSignerId,
          }
        : {};
    const body = JSON.stringify({
      version: 2,
      timestamp,
      sealedBy,
      alg: [...this.alg],
      signatures: [...this.#signatures]
        .sort((a, b) => compareText(a.signerId, b.signerId))
        .map((signature) => signature.toJSON()),
      ...legacyPolicyFields,
      ...(this.#policy?.version === 1
        ? { policy: canonicalEnvelopePolicy(this.#policy) }
        : {}),
      fileVersions: this.#fileVersions.map(fileVersionJSON),
    });
    const domain = new TextEncoder().encode(MAJIK_SEAL_V2_DOMAIN);
    const payload = new TextEncoder().encode(body);
    const bytes = new Uint8Array(domain.length + payload.length);
    bytes.set(domain, 0);
    bytes.set(payload, domain.length);
    return MajikHash.digest(bytes, hashAlgorithm);
  }
}

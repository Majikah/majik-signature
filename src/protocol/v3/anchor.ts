/**
 * Chain-neutral V3 external anchor request and caller-verified evidence.
 *
 * This module does not submit transactions or perform implicit RPC lookups.
 * Applications use their selected chain integration to submit the request and
 * provide a verifier that checks transaction inclusion, payload equality,
 * confirmation depth, and finality against an independently trusted source.
 */
import type { MajikHashJSON } from "../../core/hash/index.js";
import { HASH_ALGORITHM_ID, MajikHash } from "../../core/hash/index.js";
import { encodeDeterministicCBOR } from "../../core/cbor/deterministic.js";
import { MajikSignatureEnvelopeV3 } from "./envelope.js";

export const MAJIK_CHAIN_ANCHOR_V3_DOMAIN = "majikah-chain-anchor-v3:" as const;

export type ChainAnchorStatusV3 = "submitted" | "confirmed" | "finalized" | "failed";

export interface ChainAnchorRequestV3 {
  version: 3;
  anchorId: string;
  chain: string;
  network: string;
  sealHash: MajikHashJSON;
  memo: string;
  requestHash: MajikHashJSON;
  createdAt: string;
}

export interface ChainAnchorEvidenceV3 {
  version: 3;
  anchorId: string;
  chain: string;
  network: string;
  sealHash: MajikHashJSON;
  requestHash: MajikHashJSON;
  transactionId: string;
  status: ChainAnchorStatusV3;
  blockHeight?: number;
  blockTime?: string;
  confirmations?: number;
  observedAt: string;
}

export interface ChainAnchorProviderResultV3 {
  valid: boolean;
  status: ChainAnchorStatusV3;
  confirmations: number;
  finalized: boolean;
  sourceId: string;
  reason?: string;
}

export interface ChainAnchorProviderV3 {
  verifyEvidence(
    request: ChainAnchorRequestV3,
    evidence: ChainAnchorEvidenceV3,
  ): ChainAnchorProviderResultV3 | Promise<ChainAnchorProviderResultV3>;
}

export interface ChainAnchorVerificationV3 {
  valid: boolean;
  sealMatched: boolean;
  requestMatched: boolean;
  externallyVerified: boolean;
  status: ChainAnchorStatusV3;
  confirmations: number;
  finalized: boolean;
  sourceId?: string;
  request?: ChainAnchorRequestV3;
  evidence?: ChainAnchorEvidenceV3;
  reason?: string;
}

function validateIdentifier(value: unknown, field: string): asserts value is string {
  if (typeof value !== "string" || value.length === 0 || value.length > 256 ||
      value.trim() !== value) {
    throw new TypeError(field + " must be a non-empty bounded identifier");
  }
}

function validateTimestamp(value: unknown, field: string): asserts value is string {
  if (typeof value !== "string" || !Number.isFinite(Date.parse(value)) ||
      new Date(Date.parse(value)).toISOString() !== value) {
    throw new TypeError(field + " must be a canonical ISO 8601 UTC timestamp");
  }
}

export function buildChainAnchorPayloadV3(input: {
  version: 3;
  anchorId: string;
  chain: string;
  network: string;
  sealHash: MajikHashJSON;
  createdAt: string;
}): Uint8Array {
  validateIdentifier(input.anchorId, "anchorId");
  validateIdentifier(input.chain, "chain");
  validateIdentifier(input.network, "network");
  validateTimestamp(input.createdAt, "createdAt");
  const body = encodeDeterministicCBOR({
    version: 3,
    anchorId: input.anchorId,
    chain: input.chain,
    network: input.network,
    sealHash: MajikHash.fromJSON(input.sealHash).toCBOR(),
    createdAt: input.createdAt,
  });
  const prefix = new TextEncoder().encode(MAJIK_CHAIN_ANCHOR_V3_DOMAIN);
  const output = new Uint8Array(prefix.byteLength + body.byteLength);
  output.set(prefix, 0);
  output.set(body, prefix.byteLength);
  return output;
}

/** Create an anchor request for the exact snapshot hash in a sealed V3 envelope. */
export function createChainAnchorRequestV3(
  envelope: MajikSignatureEnvelopeV3,
  chain: string,
  network: string,
  options: { anchorId?: string; createdAt?: string } = {},
): ChainAnchorRequestV3 {
  if (!envelope.isSealed || !envelope.seal) {
    throw new TypeError("V3 chain anchoring requires an authenticated sealed envelope");
  }
  const anchorId = options.anchorId ?? globalThis.crypto?.randomUUID?.();
  validateIdentifier(anchorId, "anchorId");
  const createdAt = options.createdAt ?? new Date().toISOString();
  const sealHash = MajikHash.fromJSON(envelope.seal.snapshotHash).toJSON();
  const payload = buildChainAnchorPayloadV3({
    version: 3,
    anchorId,
    chain,
    network,
    sealHash,
    createdAt,
  });
  const requestHash = MajikHash.digest(payload, HASH_ALGORITHM_ID.SHA3_512).toJSON();
  const memo = "majik-seal-v3:" + requestHash.alg + ":" + requestHash.hash;
  return {
    version: 3,
    anchorId,
    chain,
    network,
    sealHash,
    memo,
    requestHash,
    createdAt,
  };
}

/**
 * Verify chain evidence using an explicitly supplied provider. A transaction
 * ID or provider status string alone is not external proof of inclusion.
 */
export async function verifyChainAnchorV3(
  envelope: MajikSignatureEnvelopeV3,
  request: ChainAnchorRequestV3,
  evidence: ChainAnchorEvidenceV3,
  provider: ChainAnchorProviderV3,
  options: { minimumConfirmations?: number; requireFinalized?: boolean } = {},
): Promise<ChainAnchorVerificationV3> {
  if (!envelope.isSealed || !envelope.seal) {
    return {
      valid: false, sealMatched: false, requestMatched: false,
      externallyVerified: false, status: "failed", confirmations: 0,
      finalized: false, reason: "V3 envelope is not sealed",
    };
  }
  const minimumConfirmations = options.minimumConfirmations ?? 1;
  if (!Number.isSafeInteger(minimumConfirmations) || minimumConfirmations < 0) {
    throw new TypeError("minimumConfirmations must be a non-negative safe integer");
  }
  const requireFinalized = options.requireFinalized ?? false;
  const payload = buildChainAnchorPayloadV3({
    version: 3,
    anchorId: request.anchorId,
    chain: request.chain,
    network: request.network,
    sealHash: request.sealHash,
    createdAt: request.createdAt,
  });
  const computedRequestHash = MajikHash.digest(payload, MajikHash.fromJSON(request.requestHash).alg);
  const sealMatched = MajikHash.fromJSON(envelope.seal.snapshotHash)
    .equals(MajikHash.fromJSON(request.sealHash));
  const requestMatched = request.version === 3 &&
    evidence.version === 3 &&
    request.anchorId === evidence.anchorId &&
    request.chain === evidence.chain &&
    request.network === evidence.network &&
    requestHashEquals(request.sealHash, evidence.sealHash) &&
    requestHashEquals(request.requestHash, evidence.requestHash) &&
    typeof evidence.transactionId === "string" &&
    evidence.transactionId.length > 0 &&
    evidence.transactionId.length <= 512 &&
    Number.isSafeInteger(evidence.confirmations ?? 0) &&
    (evidence.confirmations ?? 0) >= 0 &&
    computedRequestHash.equals(MajikHash.fromJSON(request.requestHash)) &&
    request.memo === "majik-seal-v3:" + request.requestHash.alg + ":" + request.requestHash.hash;
  if (!sealMatched || !requestMatched || evidence.status === "failed") {
    return {
      valid: false, sealMatched, requestMatched, externallyVerified: false,
      status: evidence.status, confirmations: evidence.confirmations ?? 0,
      finalized: evidence.status === "finalized",
      request, evidence,
      reason: !sealMatched
        ? "V3 anchor request does not commit to this envelope seal"
        : !requestMatched
          ? "V3 chain-anchor evidence does not match the canonical request"
          : "External chain reports the anchor transaction failed",
    };
  }
  if (!provider || typeof provider !== "object" || typeof provider.verifyEvidence !== "function") {
    throw new TypeError("provider must implement verifyEvidence()");
  }
  const providerResult: unknown = await provider.verifyEvidence(request, evidence);
  if (
    !providerResult ||
    typeof providerResult !== "object" ||
    Array.isArray(providerResult) ||
    typeof (providerResult as ChainAnchorProviderResultV3).valid !== "boolean" ||
    !["submitted", "confirmed", "finalized", "failed"].includes(
      (providerResult as ChainAnchorProviderResultV3).status,
    ) ||
    !Number.isSafeInteger((providerResult as ChainAnchorProviderResultV3).confirmations) ||
    (providerResult as ChainAnchorProviderResultV3).confirmations < 0 ||
    typeof (providerResult as ChainAnchorProviderResultV3).finalized !== "boolean" ||
    typeof (providerResult as ChainAnchorProviderResultV3).sourceId !== "string" ||
    (providerResult as ChainAnchorProviderResultV3).sourceId.trim().length === 0 ||
    (providerResult as ChainAnchorProviderResultV3).sourceId.length > 256 ||
    ((providerResult as ChainAnchorProviderResultV3).reason !== undefined &&
      (typeof (providerResult as ChainAnchorProviderResultV3).reason !== "string" ||
        (providerResult as ChainAnchorProviderResultV3).reason.length > 4096)) ||
    ((providerResult as ChainAnchorProviderResultV3).valid &&
      (providerResult as ChainAnchorProviderResultV3).status === "failed") ||
    ((providerResult as ChainAnchorProviderResultV3).finalized &&
      (providerResult as ChainAnchorProviderResultV3).status !== "finalized") ||
    ((providerResult as ChainAnchorProviderResultV3).status === "finalized" &&
      !(providerResult as ChainAnchorProviderResultV3).finalized)
  ) {
    return {
      valid: false,
      sealMatched,
      requestMatched,
      externallyVerified: false,
      status: "failed",
      confirmations: 0,
      finalized: false,
      request,
      evidence,
      reason: "Chain anchor provider returned an invalid verification result",
    };
  }
  const verified = providerResult as ChainAnchorProviderResultV3;
  const enoughConfirmations = verified.confirmations >= minimumConfirmations;
  const finalitySatisfied = !requireFinalized || verified.finalized;
  const providerStatusMatches = verified.status === evidence.status &&
    verified.confirmations >= (evidence.confirmations ?? 0);
  const valid = verified.valid && providerStatusMatches &&
    enoughConfirmations && finalitySatisfied;
  return {
    valid,
    sealMatched,
    requestMatched,
    externallyVerified: verified.valid,
    status: verified.status,
    confirmations: verified.confirmations,
    finalized: verified.finalized,
    sourceId: verified.sourceId,
    request,
    evidence,
    ...(!valid ? {
      reason: verified.reason ??
        (!providerStatusMatches ? "Chain verifier result does not match supplied anchor evidence" :
          !enoughConfirmations ? "V3 anchor has insufficient confirmations" :
            "V3 anchor is not finalized under the requested policy"),
    } : {}),
  };
}

function requestHashEquals(left: MajikHashJSON, right: MajikHashJSON): boolean {
  return MajikHash.fromJSON(left).equals(MajikHash.fromJSON(right));
}

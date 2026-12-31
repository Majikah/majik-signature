import type { ProtocolVersion } from "./protocol-version.contract.js";

/**
 * Common immutable envelope surface shared by all implemented protocols.
 *
 * This contract deliberately excludes policy/seal semantics that do not have
 * identical meaning in V1, V2 and V3.
 */
export interface MajikSignatureEnvelopeContract<
  TVersion extends ProtocolVersion,
  TSignature,
  TJSON,
> {
  readonly version: TVersion;
  readonly signatures: readonly TSignature[];
  toJSON(): TJSON;
}

/** Optional envelope capability for versions exposing allowed algorithms. */
export interface EnvelopeSigningAlgorithmContract<TAlgorithm = string> {
  readonly allowedSigningAlgorithms: readonly TAlgorithm[];
}

/** Static parsing surface for a versioned envelope factory. */
export interface MajikSignatureEnvelopeFactoryContract<TInput, TEnvelope> {
  fromJSON(input: TInput): TEnvelope;
  fromCBOR?(input: Uint8Array | ArrayBuffer): TEnvelope;
}

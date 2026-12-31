import type { ProtocolVersion } from "./protocol-version.contract.js";

/**
 * Shared immutable instance contract for versioned signature records.
 *
 * Content-hash representation and wire JSON remain protocol-specific. The
 * generic parameters preserve those differences while requiring the same
 * lifecycle and serialization surface.
 */
export interface MajikSignatureRecordContract<
  TVersion extends ProtocolVersion,
  TSignerId extends string,
  TContentHash,
  TJSON,
> {
  readonly version: TVersion;
  readonly signerId: TSignerId;
  readonly contentHash: TContentHash;
  toJSON(): TJSON;
  serialize(): string;
  toCBOR(): Uint8Array;
}

/**
 * Static parsing contract for versioned signature-record factories.
 *
 * TInput is intentionally protocol-specific: V1 accepts its historical JSON
 * shape, while V2/V3 accept their stricter untrusted-input representations.
 */
export interface MajikSignatureRecordFactoryContract<TInput, TRecord> {
  fromJSON(input: TInput): TRecord;
  fromCBOR(input: Uint8Array | ArrayBuffer): TRecord;
}

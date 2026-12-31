import type { ProtocolVersion } from "./protocol-version.contract.js";

/**
 * Shared read-only manifest/map contract.
 *
 * Entry data, hashing rules, root authentication and container encoding remain
 * specific to the protocol version.
 */
export interface MajikSignatureMapContract<
  TVersion extends ProtocolVersion,
  TEntry,
  TJSON,
> {
  readonly version: TVersion;
  readonly createdAt: string;
  readonly entries: readonly TEntry[];
  readonly size: number;
  toJSON(): TJSON;
}

/** Static JSON parser contract for a versioned map implementation. */
export interface MajikSignatureMapFactoryContract<TInput, TMap> {
  fromJSON(input: TInput): TMap;
}

import type { ProtocolVersion } from "./protocol-version.contract.js";

/**
 * Typed protocol implementation descriptor.
 *
 * Core components are required. Additional workflow capabilities are
 * represented in TCapabilities so versions only declare modules they support.
 */
export interface MajikSignatureProtocolImplementationContract<
  TVersion extends ProtocolVersion,
  TSignatureImplementation,
  TEnvelopeImplementation,
  TMapImplementation,
  TEmbedImplementation,
  THandlerImplementation,
  TCapabilities extends object,
> {
  readonly version: TVersion;
  readonly Signature: TSignatureImplementation;
  readonly Envelope: TEnvelopeImplementation;
  readonly Map: TMapImplementation;
  readonly Embed: TEmbedImplementation;
  readonly Handler: THandlerImplementation;
  readonly capabilities: TCapabilities;
}

/** Type-level assertion that a value satisfies its selected protocol contract. */
export type AssertProtocolImplementation<T> =
  T extends MajikSignatureProtocolImplementationContract<
    ProtocolVersion,
    unknown,
    unknown,
    unknown,
    unknown,
    unknown,
    object
  > ? T : never;

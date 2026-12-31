import type { ProtocolVersion } from "./protocol-version.contract.js";

/** Typed factories for the core versioned artifact implementations. */
export interface MajikSignatureProtocolFactoriesContract<
  TSignatureFactory,
  TEnvelopeFactory,
  TMapFactory,
> {
  readonly Signature: TSignatureFactory;
  readonly Envelope: TEnvelopeFactory;
  readonly Map: TMapFactory;
}

/**
 * Typed protocol implementation descriptor.
 *
 * Core models, parser factories and handler are mandatory. Additional workflow
 * capabilities are declared in TCapabilities so a protocol is not forced to
 * pretend to support capabilities that do not exist in its wire version.
 */
export interface MajikSignatureProtocolImplementationContract<
  TVersion extends ProtocolVersion,
  TSignatureImplementation,
  TEnvelopeImplementation,
  TMapImplementation,
  TEmbedImplementation,
  THandlerImplementation,
  TFactories extends MajikSignatureProtocolFactoriesContract<unknown, unknown, unknown>,
  TCapabilities extends object,
> {
  readonly version: TVersion;
  readonly Signature: TSignatureImplementation;
  readonly Envelope: TEnvelopeImplementation;
  readonly Map: TMapImplementation;
  readonly Embed: TEmbedImplementation;
  readonly Handler: THandlerImplementation;
  readonly factories: TFactories;
  readonly capabilities: TCapabilities;
}

/** Type-level assertion that a descriptor satisfies a supported protocol contract. */
export type AssertProtocolImplementation<T> =
  T extends MajikSignatureProtocolImplementationContract<
    ProtocolVersion,
    unknown,
    unknown,
    unknown,
    unknown,
    unknown,
    MajikSignatureProtocolFactoriesContract<unknown, unknown, unknown>,
    object
  > ? T : never;

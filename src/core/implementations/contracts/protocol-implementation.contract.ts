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

/** Workflow class references are present only for versions that implement them. */
type MajikSignatureWorkflowImplementationMembers<
  TBatchImplementation,
  TSessionImplementation,
> =
  ([TBatchImplementation] extends [never]
    ? {}
    : { readonly Batch: TBatchImplementation }) &
  ([TSessionImplementation] extends [never]
    ? {}
    : { readonly Session: TSessionImplementation });

/**
 * Typed protocol implementation descriptor.
 *
 * Core models, parser factories and handler are mandatory. Native workflow
 * class references are kept distinct from normalized capability adapters:
 * Batch/Session preserve their public class APIs, while capabilities.Batch and
 * capabilities.Session provide named-input dispatch contracts.
 *
 * Workflow class references are required only when the protocol version
 * implements those modules. V1 intentionally omits both standalone modules.
 */
export type MajikSignatureProtocolImplementationContract<
  TVersion extends ProtocolVersion,
  TSignatureImplementation,
  TEnvelopeImplementation,
  TMapImplementation,
  TEmbedImplementation,
  THandlerImplementation,
  TFactories extends MajikSignatureProtocolFactoriesContract<unknown, unknown, unknown>,
  TCapabilities extends object,
  TBatchImplementation = never,
  TSessionImplementation = never,
> = {
  readonly version: TVersion;
  readonly Signature: TSignatureImplementation;
  readonly Envelope: TEnvelopeImplementation;
  readonly Map: TMapImplementation;
  readonly Embed: TEmbedImplementation;
  readonly Handler: THandlerImplementation;
  readonly factories: TFactories;
  readonly capabilities: TCapabilities;
} & MajikSignatureWorkflowImplementationMembers<
  TBatchImplementation,
  TSessionImplementation
>;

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

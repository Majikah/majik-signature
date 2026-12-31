import type { ProtocolVersion } from "./protocol-version.contract.js";

/**
 * Shared instance surface for versioned protocol handler/facade objects.
 * The handler's capability set is declared separately by its implementation
 * descriptor so protocols are not forced to expose unsupported workflows.
 */
export interface MajikSignatureProtocolFacadeContract<
  TVersion extends ProtocolVersion,
  TSignatureImplementation,
  TEnvelopeImplementation,
> {
  readonly version: TVersion;
  readonly Signature: TSignatureImplementation;
  readonly Envelope: TEnvelopeImplementation;
}

/**
 * Minimal version-neutral contract implemented by the immutable V1 and V2
 * envelope models. It intentionally describes shared envelope capabilities,
 * not a shared wire schema or a shared signature-record representation.
 */
export interface EnvelopeHandler<
  TVersion extends 1 | 2 | 3,
  TSignature,
> {
  /** Logical envelope protocol version. */
  readonly version: TVersion;
  /** Immutable signer records carried by this envelope. */
  readonly signatures: readonly TSignature[];
  /**
   * Signature algorithms currently permitted by the envelope policy.
   * The value is derived from protocol rules and is never serialized.
   */
  readonly allowedSigningAlgorithms: readonly string[];
}

/**
 * Normalized signing-order verification capability.
 *
 * V2 exposes a function while V3 exposes an immutable attestation class; the
 * registry adapters present one named-input verification operation.
 */
export interface MajikSignatureSigningOrderContract<TInput, TResult> {
  verify(input: TInput): TResult | Promise<TResult>;
}

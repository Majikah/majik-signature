/**
 * Normalized signing-order capability.
 *
 * A protocol may expose this as a class, a handler method, or an adapter object.
 */
export interface MajikSignatureSigningOrderContract<TInput, TResult> {
  verify(input: TInput): TResult | Promise<TResult>;
}

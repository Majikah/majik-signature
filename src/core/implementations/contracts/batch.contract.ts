/**
 * Normalized batch capability contract.
 *
 * Protocol-specific implementations may adapt their historical names and
 * result models to this shape in the implementation registry. This does not
 * require a V1 batch wire format where the protocol has no standalone batch.
 */
export interface MajikSignatureBatchImplementationContract<
  TSignInput,
  TKey,
  TSignOptions,
  TSignResult,
  TVerifyInput,
  TVerifyOptions,
  TVerifyResult,
  TSummary,
> {
  sign(input: TSignInput, key: TKey, options?: TSignOptions): Promise<TSignResult>;
  verify(input: TVerifyInput, options?: TVerifyOptions): Promise<TVerifyResult>;
  summarize(results: readonly unknown[]): TSummary;
}

/** Streaming batch capability, available only on implementations supporting it. */
export interface MajikSignatureStreamingBatchContract<
  TSignInput,
  TKey,
  TOptions,
  TResult,
  TVerifyInput,
  TVerifyOptions,
  TVerifyResult,
> {
  signStream(input: TSignInput, key: TKey, options?: TOptions): Promise<TResult>;
  verifyStream(input: TVerifyInput, options?: TVerifyOptions): Promise<TVerifyResult>;
}

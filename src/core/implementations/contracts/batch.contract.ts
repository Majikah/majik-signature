/**
 * Normalized batch capability contract.
 *
 * Each protocol supplies version-specific input and result types. Adapters
 * normalize existing method names without changing any manifest or signature
 * wire format.
 */
export interface MajikSignatureBatchImplementationContract<
  TSignInput,
  TSignResult,
  TVerifyInput,
  TVerifyResult,
  TVerifyWithKeyInput,
  TSummaryInput,
  TSummary,
> {
  sign(input: TSignInput): Promise<TSignResult>;
  verify(input: TVerifyInput): Promise<TVerifyResult>;
  verifyWithKey(input: TVerifyWithKeyInput): Promise<TVerifyResult>;
  summarize(results: TSummaryInput): TSummary;
}

/** Streaming batch capability, available only on implementations supporting it. */
export interface MajikSignatureStreamingBatchContract<
  TSignInput,
  TSignResult,
  TVerifyInput,
  TVerifyResult,
> {
  signStream(input: TSignInput): Promise<TSignResult>;
  verifyStream(input: TVerifyInput): Promise<TVerifyResult>;
}

/**
 * Normalized protocol session capability.
 *
 * Input objects retain protocol-specific file, envelope, context and options
 * types. V2/V3 context schemas remain strictly versioned.
 */
export interface MajikSignatureSessionImplementationContract<
  TSignInput,
  TSignResult,
  TVerifyInput,
  TVerifyResult,
> {
  signFile(input: TSignInput): Promise<TSignResult>;
  verifyFile(input: TVerifyInput): Promise<TVerifyResult>;
}

/** Optional embedded-file SignRoom capability (currently provided by V3). */
export interface MajikSignatureSessionEmbeddedFileContract<TInput, TResult> {
  signFileEmbedded(input: TInput): Promise<TResult>;
}

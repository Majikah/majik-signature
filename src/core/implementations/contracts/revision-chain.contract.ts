/**
 * Versioned revision-chain capability.
 *
 * Revision descriptor and entry formats are generic so a future protocol can
 * introduce a different chain schema without changing the shared contract.
 */
export interface MajikSignatureRevisionChainContract<
  TDescriptor,
  TEntry,
  TBuildOptions,
  TBuildResult,
  TVerifyOptions,
  TVerifyResult,
> {
  build(
    descriptor: TDescriptor,
    entries: readonly TEntry[],
    options?: TBuildOptions,
  ): TBuildResult | Promise<TBuildResult>;
  verify(
    entries: readonly TEntry[],
    options: TVerifyOptions,
  ): TVerifyResult | Promise<TVerifyResult>;
}

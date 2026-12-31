/**
 * Versioned revision-chain capability.
 *
 * Build and verification input models are explicit and protocol-specific.
 * This avoids assuming V1/V2 and V3 have the same revision wire records.
 */
export interface MajikSignatureRevisionChainContract<
  TBuildInput,
  TBuildResult,
  TVerifyInput,
  TVerifyResult,
> {
  build(input: TBuildInput): TBuildResult | Promise<TBuildResult>;
  verify(input: TVerifyInput): TVerifyResult | Promise<TVerifyResult>;
}

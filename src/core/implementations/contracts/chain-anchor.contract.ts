/**
 * Versioned external chain-anchor capability.
 *
 * Provider evidence, request schemas and confirmation/finality rules are
 * supplied by the protocol-specific implementation.
 */
export interface MajikSignatureChainAnchorContract<
  TCreateInput,
  TRequest,
  TVerifyInput,
  TVerification,
> {
  createRequest(input: TCreateInput): TRequest;
  verify(input: TVerifyInput): TVerification | Promise<TVerification>;
}

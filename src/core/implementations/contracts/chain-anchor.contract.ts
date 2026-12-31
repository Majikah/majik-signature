/**
 * Versioned external chain-anchor capability.
 *
 * Provider evidence, request schemas and confirmation/finality rules are
 * intentionally supplied by the protocol-specific implementation.
 */
export interface MajikSignatureChainAnchorContract<
  TRequest,
  TEvidence,
  TProvider,
  TVerification,
> {
  createRequest(input: TRequest): TRequest;
  verify(
    request: TRequest,
    evidence: TEvidence,
    provider: TProvider,
  ): TVerification | Promise<TVerification>;
}

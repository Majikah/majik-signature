/**
 * Normalized file-signing capability contract.
 *
 * Protocol-specific adapters translate their native static APIs into named
 * inputs. V1's legacy adapter contract is separate because its cryptographic
 * operations require an injected static signature adapter.
 */
export interface MajikSignatureEmbedImplementationContract<
  TSignInput,
  TDetachedSignInput,
  TVerifyInput,
  TVerifyDetachedInput,
  TSignResult,
  TDetachedSignResult,
  TVerifyResult,
> {
  signFile(input: TSignInput): Promise<TSignResult>;
  signFileDetached(input: TDetachedSignInput): Promise<TDetachedSignResult>;
  verifyFile(input: TVerifyInput): Promise<TVerifyResult>;
  verifyFileDetached(input: TVerifyDetachedInput): Promise<TVerifyResult>;
}

/**
 * V1 legacy Embed orchestration capability. It accepts a signature adapter
 * because the V1 module intentionally does not own the crypto implementation.
 */
export interface MajikSignatureLegacyEmbedImplementationContract<
  TEmbedInput,
  TSignAndEmbedInput,
  TVerifyInput,
  TVerifyDetachedInput,
  TEmbedResult,
  TSignAndEmbedResult,
  TVerification,
> {
  embed(input: TEmbedInput): Promise<TEmbedResult>;
  signAndEmbed(input: TSignAndEmbedInput): Promise<TSignAndEmbedResult>;
  verify(input: TVerifyInput): Promise<TVerification>;
  verifyDetached(input: TVerifyDetachedInput): Promise<TVerification>;
}

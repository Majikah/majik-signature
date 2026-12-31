/**
 * Static capability contract for embedded/detached file-signing modules.
 *
 * The option and result types are supplied by each protocol. This is a
 * constructor-side contract; TypeScript's implements clause only checks
 * instance members, so protocol descriptors use satisfies for this shape.
 */
export interface MajikSignatureEmbedImplementationContract<
  TFile,
  TKey,
  TSignOptions,
  TDetachedOptions,
  TVerifyOptions,
  TSignResult,
  TDetachedResult,
  TVerification,
> {
  signFile(file: TFile, key: TKey, options?: TSignOptions): Promise<TSignResult>;
  signFileDetached(file: TFile, key: TKey, options?: TDetachedOptions): Promise<TDetachedResult>;
  verifyFile(file: TFile, options?: TVerifyOptions): Promise<TVerification>;
}

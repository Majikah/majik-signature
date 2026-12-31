/**
 * Normalized protocol session capability.
 *
 * Session context schemas and verification requirements remain versioned.
 */
export interface MajikSignatureSessionImplementationContract<
  TFile,
  TKey,
  TSignOptions,
  TSignResult,
  TEnvelope,
  TVerifyOptions,
  TVerifyResult,
> {
  signFile(file: TFile, key: TKey, options: TSignOptions): Promise<TSignResult>;
  verifyFile(file: TFile, envelope: TEnvelope, options: TVerifyOptions): Promise<TVerifyResult>;
}

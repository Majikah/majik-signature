/**
 * Shared contract implemented by each versioned signing protocol.
 *
 * Protocol handlers are instances so the stable MajikSignature facade can
 * delegate without binding application code to a wire-format implementation.
 * Every handler shares the same operation names; their wire records, trusted
 * signer models, options, and results remain version-specific and typed.
 */
import type { MajikKey } from "@majikah/majik-key";
import type { StreamingByteSource } from "../core/streaming/types.js";

export type ProtocolVersion = 1 | 2;

export interface ProtocolHandler<
  TVersion extends ProtocolVersion,
  TFile,
  TSignature,
  TSignatureInput,
  TSigner,
  TExpectedSigner,
  TSignOptions,
  TStreamSignOptions,
  TVerifyOptions,
  TStreamVerifyOptions,
  TVerification,
  TFileSignOptions,
  TFileDetachedSignOptions,
  TFileSignResult,
  TFileDetachedSignResult,
  TFileVerification,
  TVerifyFileArgs extends unknown[],
  TVerifyFileDetachedArgs extends unknown[],
  TSealer,
  TSealOptions,
  TSealResult,
  TTsaRequest,
  TTsaOptions,
  TTimestamp,
> {
  readonly version: TVersion;
  sign(content: Uint8Array | string, key: MajikKey, options?: TSignOptions): Promise<TSignature>;
  signStream(source: StreamingByteSource, key: MajikKey, options?: TStreamSignOptions): Promise<TSignature>;
  verify(content: Uint8Array | string, signature: TSignatureInput, signer: TSigner, options?: TVerifyOptions): TVerification | Promise<TVerification>;
  verifyStream(source: StreamingByteSource, signature: TSignatureInput, signer: TSigner, options?: TStreamVerifyOptions): Promise<TVerification>;
  fromJSON(input: unknown): TSignature;
  expectedSignerFromKey(key: MajikKey, algorithms?: readonly string[]): TExpectedSigner;
  signFile(file: TFile, key: MajikKey, options?: TFileSignOptions): Promise<TFileSignResult>;
  signFileDetached(file: TFile, key: MajikKey, options?: TFileDetachedSignOptions): Promise<TFileDetachedSignResult>;
  verifyFile(...args: TVerifyFileArgs): Promise<TFileVerification>;
  verifyFileDetached(...args: TVerifyFileDetachedArgs): Promise<TFileVerification>;
  sealFile(file: TFile, sealer: TSealer, options?: TSealOptions): Promise<TSealResult>;
  signTSA(request: TTsaRequest, key: MajikKey, tsa: { id: string; signerFingerprint: string }, options?: TTsaOptions): Promise<TTimestamp>;
}

/**
 * Shared typed contract implemented by each versioned signing protocol.
 *
 * All protocol handler operations accept a named input object. This makes
 * options self-documenting and lets future fields be added without changing
 * positional argument order. Concrete handlers may additionally expose
 * deprecated positional overloads for source compatibility.
 */
import type { MajikKey } from "@majikah/majik-key";
import type { StreamingByteSource } from "../core/streaming/types.js";

export type ProtocolVersion = 1 | 2;

export interface ProtocolSignInput<TOptions> {
  content: Uint8Array | string;
  key: MajikKey;
  options?: TOptions;
}

export interface ProtocolSignStreamInput<TOptions> {
  source: StreamingByteSource;
  key: MajikKey;
  options?: TOptions;
}

export interface ProtocolVerifyInput<TSignatureInput, TSigner, TOptions> {
  content: Uint8Array | string;
  signature: TSignatureInput;
  signer: TSigner;
  options?: TOptions;
}

export interface ProtocolVerifyStreamInput<TSignatureInput, TSigner, TOptions> {
  source: StreamingByteSource;
  signature: TSignatureInput;
  signer: TSigner;
  options?: TOptions;
}

export interface ProtocolExpectedSignerInput {
  key: MajikKey;
  algorithms?: readonly string[];
}

export interface ProtocolPublicKeysInput {
  key: MajikKey;
}

export interface ProtocolVerifyWithKeyInput<TSignatureInput> {
  content: Uint8Array | string;
  signature: TSignatureInput;
  key: MajikKey;
}

export interface ProtocolFileSignInput<TFile, TOptions> {
  file: TFile;
  key: MajikKey;
  options?: TOptions;
}

export interface ProtocolFileDetachedSignInput<TFile, TOptions> {
  file: TFile;
  key: MajikKey;
  options?: TOptions;
}

export interface ProtocolFileInput<TFile, TOptions = undefined> {
  file: TFile;
  options?: TOptions;
}

export interface ProtocolSealFileInput<TFile, TSealer, TOptions> {
  file: TFile;
  sealer: TSealer;
  options?: TOptions;
}

export interface ProtocolSignTSAInput<TRequest, TTsa, TOptions> {
  request: TRequest;
  key: MajikKey;
  tsa: TTsa;
  options?: TOptions;
}

export interface ProtocolSignSessionFileInput<TFile, TOptions> {
  file: TFile;
  key: MajikKey;
  options: TOptions;
}

export interface ProtocolVerifySessionFileInput<TFile, TEnvelope, TOptions> {
  file: TFile;
  envelope: TEnvelope;
  options: TOptions;
}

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
  TVerifyFileInput,
  TVerifyFileDetachedInput,
  TSealer,
  TSealOptions,
  TSealResult,
  TTsaRequest,
  TTsaOptions,
  TTimestamp,
> {
  readonly version: TVersion;
  sign(input: ProtocolSignInput<TSignOptions>): Promise<TSignature>;
  signStream(input: ProtocolSignStreamInput<TStreamSignOptions>): Promise<TSignature>;
  verify(input: ProtocolVerifyInput<TSignatureInput, TSigner, TVerifyOptions>): TVerification | Promise<TVerification>;
  verifyStream(input: ProtocolVerifyStreamInput<TSignatureInput, TSigner, TStreamVerifyOptions>): Promise<TVerification>;
  fromJSON(input: unknown): TSignature;
  expectedSignerFromKey(input: ProtocolExpectedSignerInput): TExpectedSigner;
  signFile(input: ProtocolFileSignInput<TFile, TFileSignOptions>): Promise<TFileSignResult>;
  signFileDetached(input: ProtocolFileDetachedSignInput<TFile, TFileDetachedSignOptions>): Promise<TFileDetachedSignResult>;
  verifyFile(input: TVerifyFileInput): Promise<TFileVerification>;
  verifyFileDetached(input: TVerifyFileDetachedInput): Promise<TFileVerification>;
  sealFile(input: ProtocolSealFileInput<TFile, TSealer, TSealOptions>): Promise<TSealResult>;
  signTSA(input: ProtocolSignTSAInput<TTsaRequest, { id: string; signerFingerprint: string }, TTsaOptions>): Promise<TTimestamp>;
}

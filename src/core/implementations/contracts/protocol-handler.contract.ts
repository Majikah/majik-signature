/**
 * Shared typed operation contract implemented by versioned protocol handlers.
 *
 * The broad handler contract is a composition of common named operations.
 * Capabilities that do not exist in a protocol remain expressed through
 * capability-specific contracts and typed implementation descriptors.
 */
import type { MajikKey } from "@majikah/majik-key";
import type { StreamingByteSource } from "../../streaming/types.js";
import type { ProtocolVersion } from "./protocol-version.contract.js";

export type { ProtocolVersion } from "./protocol-version.contract.js";

/** Named input for a protocol-specific message-signing operation, including the content, unlocked Majik Key, and optional signing settings. */
export interface ProtocolSignInput<TOptions> {
  content: Uint8Array | string;
  key: MajikKey;
  options?: TOptions;
}
/** Named input for a protocol-specific streaming-sign operation. The source is consumed according to the streaming-source contract. */
export interface ProtocolSignStreamInput<TOptions> {
  source: StreamingByteSource;
  key: MajikKey;
  options?: TOptions;
}
/** Named input for protocol-specific verification, including the exact content, parsed signature, trusted signer descriptor, and optional verification settings. */
export interface ProtocolVerifyInput<TSignatureInput, TSigner, TOptions> {
  content: Uint8Array | string;
  signature: TSignatureInput;
  signer: TSigner;
  options?: TOptions;
}
/** Named input for protocol-specific verification of a one-shot streaming content source. */
export interface ProtocolVerifyStreamInput<TSignatureInput, TSigner, TOptions> {
  source: StreamingByteSource;
  signature: TSignatureInput;
  signer: TSigner;
  options?: TOptions;
}
/** Input used to derive a protocol-version-specific expected-signer descriptor from a Majik Key. */
export interface ProtocolExpectedSignerInput {
  key: MajikKey;
  algorithms?: readonly string[];
}
/** Input used to extract public verification-key material from an unlocked Majik Key. */
export interface ProtocolPublicKeysInput {
  key: MajikKey;
}
/** Named input for verifying a protocol record using public keys obtained from a Majik Key. */
export interface ProtocolVerifyWithKeyInput<TSignatureInput> {
  content: Uint8Array | string;
  signature: TSignatureInput;
  key: MajikKey;
}
/** Input for a protocol-specific embedded-file signing operation. */
export interface ProtocolFileSignInput<TFile, TOptions> {
  file: TFile;
  key: MajikKey;
  options?: TOptions;
}
/** Input for protocol-specific detached file signing, which keeps the file bytes separate from the signature envelope. */
export interface ProtocolFileDetachedSignInput<TFile, TOptions> {
  file: TFile;
  key: MajikKey;
  options?: TOptions;
}
/** Common file input shared by protocol-specific file inspection and verification capabilities. */
export interface ProtocolFileInput<TFile, TOptions = undefined> {
  file: TFile;
  options?: TOptions;
}
/** Input for applying a protocol-specific authenticated or integrity seal to a file. */
export interface ProtocolSealFileInput<TFile, TSealer, TOptions> {
  file: TFile;
  sealer: TSealer;
  options?: TOptions;
}
/** Input for issuing a protocol-specific timestamp token over a validated request. */
export interface ProtocolSignTSAInput<TRequest, TTsa, TOptions> {
  request: TRequest;
  key: MajikKey;
  tsa: TTsa;
  options?: TOptions;
}
/** Input for signing a file with protocol-specific session context. */
export interface ProtocolSignSessionFileInput<TFile, TOptions> {
  file: TFile;
  key: MajikKey;
  options: TOptions;
}
/** Input for verifying a session-bound file and its detached or embedded envelope. */
export interface ProtocolVerifySessionFileInput<TFile, TEnvelope, TOptions> {
  file: TFile;
  envelope: TEnvelope;
  options: TOptions;
}

/**
 * Versioned operation contract used by V1/V2 legacy-compatible handlers.
 * V3 has a capability-specific protocol contract and implementation descriptor
 * because its policy-bound envelope lifecycle differs materially.
 */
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

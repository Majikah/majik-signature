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

/** Logical signature-protocol version implemented by a handler. */
export type ProtocolVersion = 1 | 2 | 3;

/** Named arguments for signing in-memory content with a protocol handler. */
export interface ProtocolSignInput<TOptions> {
  content: Uint8Array | string;
  key: MajikKey;
  options?: TOptions;
}

/** Named arguments for signing a supported streaming byte source. */
export interface ProtocolSignStreamInput<TOptions> {
  source: StreamingByteSource;
  key: MajikKey;
  options?: TOptions;
}

/** Named arguments for verifying in-memory content and a versioned signature. */
export interface ProtocolVerifyInput<TSignatureInput, TSigner, TOptions> {
  content: Uint8Array | string;
  signature: TSignatureInput;
  signer: TSigner;
  options?: TOptions;
}

/** Named arguments for verifying content supplied as a streaming byte source. */
export interface ProtocolVerifyStreamInput<TSignatureInput, TSigner, TOptions> {
  source: StreamingByteSource;
  signature: TSignatureInput;
  signer: TSigner;
  options?: TOptions;
}

/** Input for deriving the protocol's expected-signer representation from a MajikKey. */
export interface ProtocolExpectedSignerInput {
  key: MajikKey;
  algorithms?: readonly string[];
}

/** Input for extracting the protocol-specific public-key representation from a MajikKey. */
export interface ProtocolPublicKeysInput {
  key: MajikKey;
}

/** Named arguments for the convenience verification operation that accepts a MajikKey. */
export interface ProtocolVerifyWithKeyInput<TSignatureInput> {
  content: Uint8Array | string;
  signature: TSignatureInput;
  key: MajikKey;
}

/** Named arguments for signing and embedding a file. */
export interface ProtocolFileSignInput<TFile, TOptions> {
  file: TFile;
  key: MajikKey;
  options?: TOptions;
}

/** Named arguments for signing a file while keeping its signature envelope detached. */
export interface ProtocolFileDetachedSignInput<TFile, TOptions> {
  file: TFile;
  key: MajikKey;
  options?: TOptions;
}

/** Named file input used by parse, extract, or verify operations. */
export interface ProtocolFileInput<TFile, TOptions = undefined> {
  file: TFile;
  options?: TOptions;
}

/** Named arguments for applying a protocol-specific envelope seal to a file. */
export interface ProtocolSealFileInput<TFile, TSealer, TOptions> {
  file: TFile;
  sealer: TSealer;
  options?: TOptions;
}

/** Named arguments for issuing a timestamp token with the selected protocol. */
export interface ProtocolSignTSAInput<TRequest, TTsa, TOptions> {
  request: TRequest;
  key: MajikKey;
  tsa: TTsa;
  options?: TOptions;
}

/** Named arguments for signing a file with a protocol-specific session context. */
export interface ProtocolSignSessionFileInput<TFile, TOptions> {
  file: TFile;
  key: MajikKey;
  options: TOptions;
}

/** Named arguments for verifying a session-bound file and its detached envelope. */
export interface ProtocolVerifySessionFileInput<TFile, TEnvelope, TOptions> {
  file: TFile;
  envelope: TEnvelope;
  options: TOptions;
}

/**
 * Versioned operation contract implemented by the V1 and V2 handlers.
 * Each generic parameter preserves that protocol's own wire record, signer,
 * options, results, and file/TSA models without conflating versions.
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
  /** Logical protocol version implemented by this handler. */
  readonly version: TVersion;
  /** Sign bytes or UTF-8 text and return the protocol's immutable record. */
  sign(input: ProtocolSignInput<TSignOptions>): Promise<TSignature>;
  /** Sign a stream using the protocol's configured streaming hash path. */
  signStream(input: ProtocolSignStreamInput<TStreamSignOptions>): Promise<TSignature>;
  /** Verify content and a record using the caller-supplied signer trust input. */
  verify(input: ProtocolVerifyInput<TSignatureInput, TSigner, TVerifyOptions>): TVerification | Promise<TVerification>;
  /** Verify a record against a streaming content source. */
  verifyStream(input: ProtocolVerifyStreamInput<TSignatureInput, TSigner, TStreamVerifyOptions>): Promise<TVerification>;
  /** Parse and structurally validate one record of this protocol version. */
  fromJSON(input: unknown): TSignature;
  /** Derive the protocol's expected-signer representation from a MajikKey. */
  expectedSignerFromKey(input: ProtocolExpectedSignerInput): TExpectedSigner;
  /** Sign a file and embed the protocol envelope in its native format. */
  signFile(input: ProtocolFileSignInput<TFile, TFileSignOptions>): Promise<TFileSignResult>;
  /** Sign a file while returning the signature evidence separately. */
  signFileDetached(input: ProtocolFileDetachedSignInput<TFile, TFileDetachedSignOptions>): Promise<TFileDetachedSignResult>;
  /** Extract and verify the envelope embedded in a file. */
  verifyFile(input: TVerifyFileInput): Promise<TFileVerification>;
  /** Verify file bytes against a separately supplied envelope. */
  verifyFileDetached(input: TVerifyFileDetachedInput): Promise<TFileVerification>;
  /** Apply an integrity seal to the file's protocol envelope. */
  sealFile(input: ProtocolSealFileInput<TFile, TSealer, TSealOptions>): Promise<TSealResult>;
  /** Sign a timestamp request using the TSA's configured protocol key. */
  signTSA(input: ProtocolSignTSAInput<TTsaRequest, { id: string; signerFingerprint: string }, TTsaOptions>): Promise<TTimestamp>;
}

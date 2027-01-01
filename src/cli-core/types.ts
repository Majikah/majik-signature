/**
 * src/cli/types.ts
 *
 * Internal types used by the Majik Signature CLI.
 *
 * These types deliberately represent CLI intent rather than the lower-level
 * SDK request objects. The CLI parses argv into these shapes and the operation
 * layer translates them into calls against MajikSignature.
 */

export type SignMode = "embedded" | "detached" | "map" | "cosign-map";

/** Parsed inputs and policies for the CLI sign operation. */
export interface SignCliOptions {
  /** Protocol version for signing; V3 is the default and supports single-file workflows. */
  schemaVersion?: 1 | 2 | 3;
  /** Registered Majik Key signature algorithm IDs; defaults to the current hybrid profile. */
  algorithms?: string[];
  /** Namespaced hash algorithm ID; defaults to hash:sha-256. */
  hashAlgorithm?: import("../core/hash/index.js").HashAlgorithmId;
  input: string;
  keyPath: string;

  mode: SignMode;

  output?: string;

  contentType?: string;
  timestamp?: string;
  validUntil?: string;

  /**
   * Additional key files used to establish the expected-signer allowlist.
   *
   * The primary signing key is always included automatically.
   */
  allowKeyPaths: string[];

  /** Required signer fingerprints committed into the new V2 or V3 policy. */
  requiredSignerIds?: string[];
  /** Minimum distinct signer count committed into the new V2 or V3 policy. */
  quorumSize?: number;

  /**
   * Apply the signing operation to all files in a folder, continuing after
   * individual failures.
   */
  continueOnError: boolean;

  /**
   * Create a bundle alongside an MJKSMAP.
   */
  bundle: boolean;

  /**
   * Apply a seal after signing.
   */
  seal: boolean;

  /**
   * TSA token JSON containing an already-issued MajikTimestamp.
   */
  tsaTokenPath?: string;

  /**
   * Permit replacing existing files.
   */
  overwrite: boolean;

  /**
   * Emit JSON instead of human-readable output.
   */
  json: boolean;

  /**
   * Existing map to cosign.
   */
  cosignMapPath?: string;
}

/** Parsed inputs and verification requirements for the CLI verify operation. */
export interface VerifyCliOptions {
  /** Protocol version for verification; V3 is the default. */
  schemaVersion?: 1 | 2 | 3;
  input: string;

  /**
   * Optional MajikKey JSON used as a trusted verification key.
   *
   * When omitted, verification uses the public keys carried inside the
   * signature envelope.
   */
  keyPath?: string;

  /** Repeatable public-key-only ExpectedSignerV2 or ExpectedSignerV3 JSON descriptors. */
  trustedSignerPaths?: string[];

  /** Public-key-only ExpectedSignerV3 descriptor for the authenticated envelope sealer. */
  trustedSealerPath?: string;

  /** Public-key-only ExpectedSignerV3 descriptor for the V3 timestamp authority. */
  trustedTsaPath?: string;

  /** Fail verification unless each signer has a trusted signature-scope V3 timestamp. */
  requireTrustedTimestamps?: boolean;

  /** Optional maximum age of attached V3 timestamp tokens in milliseconds. */
  maxTimestampAgeMs?: number;

  /** Maximum future timestamp skew in milliseconds; defaults to zero. */
  maxTimestampFutureSkewMs?: number;

  /** Require an envelope seal to be present. This does not establish sealer identity. */
  requireSealed?: boolean;

  /** Optional JSON file containing a canonical MajikHashJSON policy-hash pin. */
  expectedPolicyHashPath?: string;

  /** Fail verification unless the envelope seal matches the caller-trusted sealer. */
  requireTrustedSealer?: boolean;

  /** Fail the verification operation unless every signature has a caller-trusted key. */
  requireTrusted?: boolean;

  /** Explicitly permit V3 signatures verified only against their embedded public keys. */
  allowEmbeddedSigners?: boolean;

  /** Additional signer fingerprints that must be present and caller-trusted in V3. */
  requiredSignerIds?: string[];
  /** Additional minimum number of distinct caller-trusted signers required in V3. */
  quorumSize?: number;

  /**
   * Detached .mjksig sidecar.
   */
  detachedPath?: string;

  /**
   * .mjksmap manifest.
   */
  mapPath?: string;

  /**
   * Ordered signer fingerprints.
   */
  order: string[];

  /**
   * When true, additional signers outside --order cause failure.
   */
  strict: boolean;

  json: boolean;
}

/** Generate a requester-bound V3 timestamp request from an existing signature. */
export interface TsaRequestCliOptions {
  input: string;
  detachedPath?: string;
  signerId?: string;
  scope: "content" | "signature";
  output: string;
  overwrite: boolean;
  json: boolean;
}

/** Attach an already-issued V3 timestamp token to an existing signer record. */
export interface TsaAttachCliOptions {
  input: string;
  detachedPath?: string;
  signerId: string;
  tokenPath: string;
  /** The exact request previously emitted by tsa-request; required for nonce and request-ID binding. */
  requestPath: string;
  output?: string;
  overwrite: boolean;
  json: boolean;
}

/** Parsed inputs for sealing an existing embedded envelope. */
export interface SealCliOptions {
  schemaVersion?: 1 | 2 | 3;
  input: string;
  keyPath: string;
  output?: string;
  timestamp?: string;
  hashAlgorithm?: import("../core/hash/index.js").HashAlgorithmId;
  overwrite: boolean;
  json: boolean;
}

/** Parsed inputs for checking whether a key can sign a target file. */
export interface CanSignCliOptions {
  input: string;
  keyPath: string;
  json: boolean;
}

/** Parsed inputs for non-verifying inspection of an embedded envelope. */
export interface InspectCliOptions {
  input: string;
  json: boolean;
}

/** Machine-readable result returned by a CLI operation before it is rendered for the terminal. */
export interface CliResult {
  ok: boolean;
  command: string;
  message: string;

  [key: string]: unknown;
}

/** File discovered during recursive folder selection for a batch CLI command. */
export interface FolderFile {
  absolutePath: string;
  relativePath: string;
  blob: Blob;
  size: number;
  mimeType: string;
}

/** CLI-level per-file verification summary, including paths and verification status. */
export interface VerificationFileResult {
  path: string;
  status: "verified" | "invalid" | "tampered" | "not_in_map";
  reason?: string;
  relocatedFrom?: string;
  signatures?: unknown[];
  order?: unknown;
}

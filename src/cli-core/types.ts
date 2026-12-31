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
  /** Opt into algorithm-agile v2 output for supported single-file modes. */
  schemaVersion?: 1 | 2;
  /** Registered Majik Key signature algorithm IDs; defaults to Ed25519 + ML-DSA-87. */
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

  /** Required signer fingerprints committed into the new V2 policy. */
  requiredSignerIds?: string[];
  /** Minimum distinct signer count committed into the new V2 policy. */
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
  /** Opt into the v2 envelope/file verifier. */
  schemaVersion?: 1 | 2;
  input: string;

  /**
   * Optional MajikKey JSON used as a trusted verification key.
   *
   * When omitted, verification uses the public keys carried inside the
   * signature envelope.
   */
  keyPath?: string;

  /** Repeatable public-key-only ExpectedSignerV2 JSON descriptors. */
  trustedSignerPaths?: string[];

  /** Fail the verification operation unless every signature has a caller-trusted key. */
  requireTrusted?: boolean;

  /** Additional signer fingerprints that must be present in the verified envelope. */
  requiredSignerIds?: string[];
  /** Additional minimum number of distinct signers required at verification time. */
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

/** Parsed inputs for sealing an existing embedded envelope. */
export interface SealCliOptions {
  schemaVersion?: 1 | 2;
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

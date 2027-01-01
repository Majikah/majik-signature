import type { MajikSignatureProtocolFacadeContract } from "../../core/implementations/contracts/protocol-facade.contract.js";
/**
 * Explicit V3 protocol facade.
 *
 * V3 record signing always requires an envelope-policy commitment. Use
 * createEnvelope() for the issuer's first signature and coSign() for every
 * subsequent participant so all signers authenticate the same policy hash.
 */
import type { KeyId, MajikKey } from "@majikah/majik-key";

import {
  DEFAULT_SIGNATURE_ALGORITHMS,
  resolveSignatureAlgorithms,
} from "../../core/signature/index.js";
import { HASH_ALGORITHM_ID, MajikHash, type HashAlgorithmId } from "../../core/hash/index.js";
import { MajikSignatureRecordV3 } from "./signature.js";
import { MajikSignatureEnvelopeV3 } from "./envelope.js";
import { MajikSignatureEmbedV3 } from "./embed.js";
import type {
  EnvelopeInputV3,
  SignFileV3Options,
  SignFileV3Result,
  SignFileDetachedV3Result,
  VerifyFileV3Options,
  FileVerificationV3,
} from "./embed.js";
import type { FileLike } from "../v1/types.js";
import type {
  EnvelopePolicyOptionsV3,
  ExpectedSignerV3,
  MajikSignatureV3JSON,
  SignOptionsV3,
  VerificationResultV3,
  VerifyOptionsV3,
  VerifyEnvelopeOptionsV3,
  EnvelopeVerificationV3,
  MajikTSARequestV3,
  MajikTimestampV3,
  SignTSAOptionsV3,
  TSAVerificationOptionsV3,
  TSAVerificationResultV3,
} from "./types.js";

/** Options for creating an issuer-authenticated V3 envelope, including signer and algorithm rules and optional required-signer or quorum constraints. */
export interface CreateEnvelopeV3Options extends EnvelopePolicyOptionsV3 {
  issuerAlgorithms?: readonly KeyId[];
  hashAlgorithm?: HashAlgorithmId;
  timestamp?: string;
  contentType?: string;
  validUntil?: string;
  sessionContextHash?: MajikHash;
  algorithmPolicyProvider?: import("../../core/algorithm-policy/types.js").SignatureAlgorithmPolicyProvider;
}

/** Public V3 implementation responsible for majik signature v3 operations. */
export class MajikSignatureV3 implements MajikSignatureProtocolFacadeContract<3, typeof MajikSignatureRecordV3, typeof MajikSignatureEnvelopeV3> {
  readonly version = 3 as const;

  /** Performs the  signature operation for this V3 implementation. */
  get Signature(): typeof MajikSignatureRecordV3 { return MajikSignatureRecordV3; }
  /** Performs the  envelope operation for this V3 implementation. */
  get Envelope(): typeof MajikSignatureEnvelopeV3 { return MajikSignatureEnvelopeV3; }

  static readonly Signature = MajikSignatureRecordV3;
  static readonly Envelope = MajikSignatureEnvelopeV3;

  /** Creates a V3 signature for the supplied input using the provided signer and options. */
  sign(
    content: Uint8Array | string,
    key: MajikKey,
    options: SignOptionsV3,
  ): Promise<MajikSignatureRecordV3> {
    return MajikSignatureRecordV3.sign(content, key, options);
  }

  /** Verifies the  using the supplied V3 verification requirements. */
  verify(
    content: Uint8Array | string,
    signature: MajikSignatureRecordV3 | MajikSignatureV3JSON,
    expectedSigner: ExpectedSignerV3,
    options: VerifyOptionsV3 = {},
  ): Promise<VerificationResultV3> {
    return MajikSignatureRecordV3.verify(content, signature, expectedSigner, options);
  }

  /** Verify a V3 signature against its signed digest without re-reading content bytes. */
  async verifyCommitment(
    signature: MajikSignatureRecordV3 | MajikSignatureV3JSON,
    expectedSigner: ExpectedSignerV3,
    options: VerifyOptionsV3 = {},
  ): Promise<VerificationResultV3 & { commitmentOnly: true }> {
    const record = MajikSignatureRecordV3.fromJSON(signature);
    const result = await MajikSignatureRecordV3.verifyHash(
      record.contentHash,
      record,
      expectedSigner,
      options,
    );
    return { ...result, commitmentOnly: true };
  }

  /** Verify a V3 record against a caller-supplied algorithm-tagged digest. */
  async verifyDigest(
    expectedContentHash: import("../../core/hash/index.js").MajikHash | import("../../core/hash/index.js").MajikHashJSON,
    signature: MajikSignatureRecordV3 | MajikSignatureV3JSON,
    expectedSigner: ExpectedSignerV3,
    options: VerifyOptionsV3 = {},
  ): Promise<VerificationResultV3 & { commitmentOnly: true }> {
    const digest = expectedContentHash instanceof MajikHash
      ? expectedContentHash
      : MajikHash.fromJSON(expectedContentHash);
    if (!(digest instanceof MajikHash)) {
      throw new TypeError("V3 digest verification requires a validated MajikHash or MajikHashJSON");
    }
    const record = MajikSignatureRecordV3.fromJSON(signature);
    const result = await MajikSignatureRecordV3.verifyHash(digest, record, expectedSigner, options);
    return { ...result, commitmentOnly: true };
  }

  /** Verifies the  with key using the supplied V3 verification requirements. */
  verifyWithKey(
    content: Uint8Array | string,
    signature: MajikSignatureRecordV3 | MajikSignatureV3JSON,
    key: MajikKey,
    options: VerifyOptionsV3 = {},
  ): Promise<VerificationResultV3> {
    const record = MajikSignatureRecordV3.fromJSON(signature);
    const expected = MajikSignatureRecordV3.expectedSignerFromKey(key, record.algorithms);
    return MajikSignatureRecordV3.verify(content, record, expected, options);
  }

  /** Builds an expected-signer descriptor from the selected public keys in a Majik Key. */
  expectedSignerFromKey(
    key: MajikKey,
    algorithms: readonly KeyId[] = DEFAULT_SIGNATURE_ALGORITHMS,
  ): ExpectedSignerV3 {
    return MajikSignatureRecordV3.expectedSignerFromKey(key, algorithms);
  }

  /** Creates a V3 object from the supplied json representation after validating its structure. */
  fromJSON(input: unknown): MajikSignatureRecordV3 {
    return MajikSignatureRecordV3.fromJSON(input);
  }

  /** Creates a V3 object from the supplied cbor representation after validating its structure. */
  fromCBOR(input: Uint8Array | ArrayBuffer): MajikSignatureRecordV3 {
    return MajikSignatureRecordV3.fromCBOR(input);
  }

  /**
   * Create a new envelope and its issuer signature as one operation. The
   * returned envelope has the issuer policy hash committed by its first record.
   */
  async createEnvelope(
    content: Uint8Array | string,
    issuer: MajikKey,
    options: CreateEnvelopeV3Options,
  ): Promise<MajikSignatureEnvelopeV3> {
    const bytes = typeof content === "string" ? new TextEncoder().encode(content) : content;
    if (!(bytes instanceof Uint8Array)) throw new TypeError("V3 envelope content must be bytes or UTF-8 text");
    const contentHash = MajikHash.digest(bytes, options.hashAlgorithm ?? HASH_ALGORITHM_ID.SHA_256);
    return this.createEnvelopeFromHash(contentHash, issuer, options);
  }

  /**
   * Create a V3 issuer envelope from a previously computed digest.
   * This is used by bounded-memory batch/stream workflows so the source is
   * consumed once and the exact digest is signed without materializing bytes.
   */
  async createEnvelopeFromHash(
    contentHash: MajikHash,
    issuer: MajikKey,
    options: CreateEnvelopeV3Options,
  ): Promise<MajikSignatureEnvelopeV3> {
    if (!(contentHash instanceof MajikHash)) {
      throw new TypeError("createEnvelopeFromHash() requires a validated MajikHash");
    }
    const selectedHash = options.hashAlgorithm ?? contentHash.alg;
    if (selectedHash !== contentHash.alg) {
      throw new TypeError("hashAlgorithm must match the supplied content hash algorithm");
    }
    const algorithms = [...resolveSignatureAlgorithms(
      options.issuerAlgorithms ?? DEFAULT_SIGNATURE_ALGORITHMS,
    )].map((entry) => entry.keyId);
    const policy = MajikSignatureEnvelopeV3.empty({
      signers: options.signers,
      algorithms: options.algorithms,
      ...(options.requiredSigners !== undefined ? { requiredSigners: options.requiredSigners } : {}),
      ...(options.quorum !== undefined ? { quorum: options.quorum } : {}),
    }, issuer.fingerprint, algorithms);
    const commitment = policy.createPolicyHash(selectedHash);
    const signature = await MajikSignatureRecordV3.signHash(contentHash, issuer, {
      algorithms,
      hashAlgorithm: selectedHash,
      policyHash: commitment,
      ...(options.timestamp !== undefined ? { timestamp: options.timestamp } : {}),
      ...(options.contentType !== undefined ? { contentType: options.contentType } : {}),
      ...(options.validUntil !== undefined ? { validUntil: options.validUntil } : {}),
      ...(options.sessionContextHash ? { sessionContextHash: options.sessionContextHash } : {}),
      ...(options.algorithmPolicyProvider ? { algorithmPolicyProvider: options.algorithmPolicyProvider } : {}),
    });
    return policy.withSignature(signature);
  }

  /** Add a participant signature while retaining the issuer's policy commitment. */
  async coSign(
    content: Uint8Array | string,
    envelope: MajikSignatureEnvelopeV3,
    signer: MajikKey,
    options: {
      algorithms?: readonly KeyId[];
      hashAlgorithm?: HashAlgorithmId;
      timestamp?: string;
      contentType?: string;
      validUntil?: string;
      sessionContextHash?: MajikHash;
      algorithmPolicyProvider?: import("../../core/algorithm-policy/types.js").SignatureAlgorithmPolicyProvider;
    } = {},
  ): Promise<MajikSignatureEnvelopeV3> {
    if (!(envelope instanceof MajikSignatureEnvelopeV3)) {
      throw new TypeError("coSign() requires a V3 envelope");
    }
    if (envelope.isSealed) throw new TypeError("Cannot co-sign a sealed V3 envelope");
    if (!envelope.hasAuthenticatedSigningOrder) {
      throw new TypeError("Cannot extend a legacy V3 envelope without a complete authenticated predecessor chain; preserve it as historical evidence and start a new envelope");
    }
    const algorithms = [...resolveSignatureAlgorithms(
      options.algorithms ?? envelope.policy.issuerAlgorithms,
    )].map((entry) => entry.keyId);
    const expectedSigner = MajikSignatureRecordV3.expectedSignerFromKey(signer, algorithms);
    envelope.assertCanSign(expectedSigner, algorithms);
    const hashAlgorithm = options.hashAlgorithm ?? HASH_ALGORITHM_ID.SHA_256;
    const record = await MajikSignatureRecordV3.sign(content, signer, {
      algorithms,
      hashAlgorithm,
      policyHash: envelope.createPolicyHash(envelope.signatures[0]?.policyHash.alg ?? HASH_ALGORITHM_ID.SHA_256),
      ...(options.timestamp !== undefined ? { timestamp: options.timestamp } : {}),
      ...(options.contentType !== undefined ? { contentType: options.contentType } : {}),
      ...(options.validUntil !== undefined ? { validUntil: options.validUntil } : {}),
      ...(options.sessionContextHash ? { sessionContextHash: options.sessionContextHash } : {}),
      previousSignatureHash: MajikSignatureRecordV3.hashForChain(envelope.signatures[envelope.signatures.length - 1]!).toJSON(),
      ...(options.algorithmPolicyProvider ? { algorithmPolicyProvider: options.algorithmPolicyProvider } : {}),
    });
    return envelope.withSignature(record);
  }

  /** Issue a version-3 timestamp token for a caller-created V3 TSA request. */
  signTSA(
    request: MajikTSARequestV3,
    key: MajikKey,
    tsa: { id: string; signerFingerprint: string; policyId?: string },
    options: SignTSAOptionsV3 = {},
  ): Promise<MajikTimestampV3> {
    return MajikSignatureRecordV3.signTSA(request, key, tsa, options);
  }

  /** Verify an attached V3 timestamp token using explicit authority trust inputs. */
  verifyTSA(
    signature: MajikSignatureRecordV3,
    options: TSAVerificationOptionsV3 = {},
  ): Promise<TSAVerificationResultV3> {
    return signature.verifyTSA(options);
  }

  /** Attach a V3 timestamp token to one signer record in an unsealed envelope. */
  attachTSA(
    envelope: MajikSignatureEnvelopeV3,
    signerId: ExpectedSignerV3["signerId"],
    token: MajikTimestampV3,
    options: TSAVerificationOptionsV3 = {},
  ): Promise<MajikSignatureEnvelopeV3> {
    return envelope.withTSA(signerId, token, options);
  }

  /** Verifies a V3 envelope using caller-supplied signer and trust requirements. */
  verifyEnvelope(
    envelope: MajikSignatureEnvelopeV3,
    options: VerifyEnvelopeOptionsV3 = {},
  ): Promise<EnvelopeVerificationV3> {
    return envelope.verify(options);
  }

  /** Creates an authenticated V3 snapshot seal for an envelope. */
  sealEnvelope(
    envelope: MajikSignatureEnvelopeV3,
    sealer: MajikKey,
    options: {
      timestamp?: string;
      hashAlgorithm?: HashAlgorithmId;
      algorithmPolicyProvider?: import("../../core/algorithm-policy/types.js").SignatureAlgorithmPolicyProvider;
    } = {},
  ): Promise<MajikSignatureEnvelopeV3> {
    return envelope.withSeal(sealer, options);
  }

  /** Verifies the authenticated snapshot seal attached to this envelope. */
  verifySeal(
    envelope: MajikSignatureEnvelopeV3,
    expectedSealer?: ExpectedSignerV3,
    options: VerifyOptionsV3 = {},
  ) {
    return envelope.verifySeal(expectedSealer, options);
  }

  /** Signs a file using the V3 single-file workflow. */
  signFile(file: FileLike, key: MajikKey, options: SignFileV3Options = {}): Promise<SignFileV3Result> {
    return MajikSignatureEmbedV3.signFile(file, key, options);
  }

  /** Signs a file and returns a detached V3 envelope without embedding it in the original file. */
  signFileDetached(file: FileLike, key: MajikKey, options: SignFileV3Options = {}): Promise<SignFileDetachedV3Result> {
    return MajikSignatureEmbedV3.signFileDetached(file, key, options);
  }

  /** Verifies an embedded V3 file against the caller's signer expectations. */
  verifyFile(file: FileLike, options: VerifyFileV3Options = {}): Promise<FileVerificationV3> {
    return MajikSignatureEmbedV3.verifyFile(file, options);
  }

  /** Pins one participant to a caller-held Majik Key while verifying an embedded V3 file. */
  verifyFileWithKey(
    file: FileLike,
    key: MajikKey,
    options: Omit<VerifyFileV3Options, "expectedSigners" | "allowEmbeddedSigners" | "requireTrustedSigners"> = {},
  ): Promise<FileVerificationV3> {
    return MajikSignatureEmbedV3.verifyFileWithKey(file, key, options);
  }

  /** Verifies file bytes against a detached V3 envelope. */
  verifyFileDetached(file: FileLike, envelope: EnvelopeInputV3, options: VerifyFileV3Options = {}): Promise<FileVerificationV3> {
    return MajikSignatureEmbedV3.verifyFileDetached(file, envelope, options);
  }

  /** Pins one participant to a caller-held Majik Key while verifying detached V3 file bytes. */
  verifyFileDetachedWithKey(
    file: FileLike,
    envelope: EnvelopeInputV3,
    key: MajikKey,
    options: Omit<VerifyFileV3Options, "expectedSigners" | "allowEmbeddedSigners" | "requireTrustedSigners"> = {},
  ): Promise<FileVerificationV3> {
    return MajikSignatureEmbedV3.verifyFileDetachedWithKey(file, envelope, key, options);
  }

  /** Performs the seal file operation for this V3 implementation. */
  sealFile(file: FileLike, sealer: MajikKey, options: {
    timestamp?: string;
    hashAlgorithm?: HashAlgorithmId;
    mimeType?: string;
    forceFallback?: boolean;
    algorithmPolicyProvider?: import("../../core/algorithm-policy/types.js").SignatureAlgorithmPolicyProvider;
  } = {}) {
    return MajikSignatureEmbedV3.sealFile(file, sealer, options);
  }

  /** Verifies the authenticated V3 seal embedded in a file. */
  verifySealFile(file: FileLike, options: { mimeType?: string; forceFallback?: boolean; expectedSealer?: ExpectedSignerV3 } = {}) {
    return MajikSignatureEmbedV3.verifySealFile(file, options);
  }

  /** Extracts the V3 envelope from a supported file. */
  extractEnvelope(file: FileLike, options: { mimeType?: string; forceFallback?: boolean } = {}) {
    return MajikSignatureEmbedV3.extractEnvelope(file, options);
  }
}

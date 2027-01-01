/**
 * V2-native chronological signing-order verification.
 *
 * Historical V2 signatures can cover different file revisions. Their signed
 * commitments are verified independently; only the latest revision is checked
 * against the bytes supplied to this operation. Archive-assisted verification
 * of all prior bytes is provided by the V2 revision-set verifier.
 */

import type {
  OrderViolation,
  SignatureOrderResult,
  SignerOrderStatus,
  SoftTieWarning,
  TimestampSource,
} from "../../core/order.js";
import { MajikHash } from "../../core/hash/index.js";
import { MajikSignatureEnvelopeV2, type SealVerificationV2 } from "./envelope.js";
import { MajikSignatureRecordV2 } from "./signature.js";
import type { MajikKeyFingerprint } from "@majikah/majik-key";
import type {
  ExpectedSignerV2,
  EnvelopeQuorumV2,
  PolicyEvaluationV2,
} from "./types.js";
import type { VerifyOptionsV2 } from "./signature.js";

const MAX_EXPECTED_SIGNERS_V2 = 10_000;

/** Trusted TSA keys are required before a V2 TSA timestamp is treated as attested. */
export interface VerifySignatureOrderV2Options extends VerifyOptionsV2 {
  /** Fail when any envelope signer is absent from expectedOrder. */
  strict?: boolean;
  /** Explicit trusted signer keys used for the latest revision when not in expectedOrder. */
  expectedSigners?: readonly ExpectedSignerV2[];
  /** Permit embedded keys for latest signers not present in expectedSigners. */
  allowEmbeddedSigners?: boolean;
  /** TSA public-key sets trusted by the caller, indexed by signer fingerprint. */
  trustedTsaSigners?: readonly ExpectedSignerV2[];
  /** Additional caller-required signer identities; these cannot relax issuer policy. */
  requiredSigners?: readonly MajikKeyFingerprint[];
  /** Additional minimum of distinct verified signers. */
  quorum?: EnvelopeQuorumV2;
}

/**
 * V2 order result with explicit integrity and timestamp-trust information.
 * The base fields intentionally match the legacy SignatureOrderResult shape.
 */
export interface SignatureOrderResultV2 extends SignatureOrderResult {
  /** Policy, revision-chain, and optional seal integrity all passed. */
  integrityValid: boolean;
  /** Committed and caller-supplied required signer/quorum outcomes. */
  policyEvaluation: PolicyEvaluationV2;
  /** The supplied latest file bytes match and verify against the latest revision. */
  fileContentValid: boolean;
  /** Trust source used to verify the latest revision signature. */
  latestKeySource: "caller" | "embedded";
  /** Every signature record in the envelope passed cryptographic commitment verification. */
  envelopeSignaturesValid: boolean;
  /** Envelope signatures that failed commitment verification, including non-expected signers. */
  invalidEnvelopeSigners: string[];
  /** Signers whose TSA token was not validated against a caller-trusted TSA key. */
  untrustedTsaSigners: string[];
}

function isExpectedSignerDescriptor(value: unknown): value is ExpectedSignerV2 {
  if (!value || typeof value !== "object" || Array.isArray(value)) return false;
  const signer = value as ExpectedSignerV2;
  if (
    typeof signer.signerId !== "string" ||
    signer.signerId.length === 0 ||
    signer.signerId.length > 256 ||
    !Array.isArray(signer.keys) ||
    signer.keys.length === 0 ||
    signer.keys.length > 32
  ) {
    return false;
  }

  const algorithms = new Set<string>();
  for (const key of signer.keys) {
    if (
      !key ||
      typeof key !== "object" ||
      typeof key.id !== "string" ||
      key.id.length === 0 ||
      key.id.length > 128 ||
      typeof key.publicKey !== "string" ||
      key.publicKey.length === 0 ||
      key.publicKey.length > 32_768 ||
      algorithms.has(key.id)
    ) {
      return false;
    }
    algorithms.add(key.id);
  }
  return true;
}

function validateSignerList(
  signers: readonly ExpectedSignerV2[],
  field: string,
  allowEmpty: boolean,
): void {
  if (
    !Array.isArray(signers) ||
    (!allowEmpty && signers.length === 0) ||
    signers.length > MAX_EXPECTED_SIGNERS_V2
  ) {
    throw new TypeError(
      `${field} must be an array containing ${allowEmpty ? "no more than" : "at least one and no more than"} ${MAX_EXPECTED_SIGNERS_V2} signer(s)`,
    );
  }

  const seen = new Set<string>();
  for (let index = 0; index < signers.length; index++) {
    const signer = signers[index];
    if (!isExpectedSignerDescriptor(signer)) {
      throw new TypeError(`${field}[${index}] is not a valid ExpectedSignerV2`);
    }
    if (seen.has(signer.signerId)) {
      throw new TypeError(
        `Duplicate signerId in ${field}: "${signer.signerId}"`,
      );
    }
    seen.add(signer.signerId);
  }
}

function validateExpectedOrder(
  expectedOrder: readonly ExpectedSignerV2[],
): void {
  validateSignerList(expectedOrder, "expectedOrder", false);
}

function findSignatureVersionIndex(
  signature: MajikSignatureRecordV2,
  versions: readonly MajikSignatureEnvelopeV2["fileVersions"][number][],
): number {
  const candidates = versions
    .map((version, index) => ({ version, index }))
    .filter(({ version }) => version.contentHash.equals(signature.contentHash));
  if (candidates.length === 0) return -1;

  if (signature.versionChainHash) {
    return candidates.find(({ index }) => {
      const prefix = versions.slice(0, index + 1).map((version) => ({
        hashVersion: version.hashVersion,
        version: version.version,
        timestamp: version.timestamp,
        contentHash: version.contentHash.toJSON(),
        ...(version.previousVersionHash
          ? { previousVersionHash: version.previousVersionHash.toJSON() }
          : {}),
        ...(version.createdBy !== undefined ? { createdBy: version.createdBy } : {}),
        ...(version.message !== undefined ? { message: version.message } : {}),
      }));
      const expected = MajikSignatureEnvelopeV2.hashFileVersionChain(
        prefix,
        signature.versionChainHash!.alg,
      );
      return expected.equals(signature.versionChainHash!);
    })?.index ?? -1;
  }

  if (signature.payloadVersion === 2) return -1;
  const exactTimestamp = candidates.find(
    ({ version }) =>
      version.timestamp === signature.timestamp &&
      (version.createdBy === undefined || version.createdBy === signature.signerId),
  );
  return exactTimestamp?.index ?? candidates[0].index;
}


function embeddedSigner(
  signature: MajikSignatureRecordV2,
): ExpectedSignerV2 {
  return {
    signerId: signature.signerId,
    keys: signature.keys.map((key) => ({ ...key })),
  };
}

async function resolveEffectiveTimestamp(
  signature: MajikSignatureRecordV2,
  trustedTsaSigners: readonly ExpectedSignerV2[],
): Promise<{
  timestamp: string;
  source: TimestampSource;
  untrustedTsa: boolean;
}> {
  const tsa = signature.tsa;
  if (tsa) {
    const trusted = trustedTsaSigners.find(
      (signer) => signer.signerId === tsa.payload.tsa.signerFingerprint,
    );
    if (trusted) {
      const verification = await signature.verifyTSA(trusted);
      if (verification.valid && verification.trusted && verification.timestamp) {
        return {
          timestamp: verification.timestamp,
          source: "tsa",
          untrustedTsa: false,
        };
      }
    }
    // An embedded TSA token is not an independently trusted clock by itself.
    return {
      timestamp: signature.timestamp,
      source: "self-reported",
      untrustedTsa: true,
    };
  }
  return {
    timestamp: signature.timestamp,
    source: "self-reported",
    untrustedTsa: false,
  };
}

/**
 * Verify V2 signer identities, signature commitments, chronological order,
 * and the latest supplied file bytes.
 *
 * For a revision-aware envelope, earlier signatures are checked with
 * verifyCommitment() because the bytes for those revisions may no longer be
 * present. The latest revision is always hashed and cryptographically verified
 * against originalBytes. Use verifyFileRevisions() when archived historical
 * files are available and actual prior-revision bytes must also be proven.
 */
export async function verifySignatureOrderV2(
  envelope: MajikSignatureEnvelopeV2,
  originalBytes: Uint8Array,
  expectedOrder: readonly ExpectedSignerV2[],
  options: VerifySignatureOrderV2Options = {},
): Promise<SignatureOrderResultV2> {
  if (!(envelope instanceof MajikSignatureEnvelopeV2)) {
    throw new TypeError("envelope must be a MajikSignatureEnvelopeV2 instance");
  }
  if (!(originalBytes instanceof Uint8Array)) {
    throw new TypeError("originalBytes must be a Uint8Array");
  }
  if (!options || typeof options !== "object" || Array.isArray(options)) {
    throw new TypeError("options must be an object");
  }
  validateExpectedOrder(expectedOrder);
  if (options.expectedSigners !== undefined) {
    validateSignerList(options.expectedSigners, "options.expectedSigners", true);
  }
  if (options.trustedTsaSigners !== undefined) {
    validateSignerList(options.trustedTsaSigners, "options.trustedTsaSigners", true);
  }

  const now = options.now ?? new Date();
  if (!(now instanceof Date) || !Number.isFinite(now.getTime())) {
    throw new TypeError("Verification time must be a valid Date");
  }

  const strict = options.strict ?? false;
  const verifyOptions: VerifyOptionsV2 = {
    now,
    ...(options.requiredAlgorithms
      ? { requiredAlgorithms: options.requiredAlgorithms }
      : {}),
  };
  const versions = envelope.fileVersions;
  const latestVersion = versions.at(-1);
  const policyIntegrity = envelope.verifyPolicyIntegrity();
  const baseVersionChainIntegrity = envelope.verifyVersionChainIntegrity();
  const signatureRevisionIntegrity = envelope.verifySignatureRevisionIntegrity();
  const versionChainIntegrity = {
    valid: baseVersionChainIntegrity.valid && signatureRevisionIntegrity.valid,
    ...(!baseVersionChainIntegrity.valid
      ? { reason: baseVersionChainIntegrity.reason }
      : !signatureRevisionIntegrity.valid
        ? { reason: signatureRevisionIntegrity.reason }
        : {}),
  };
  const sealIntegrity: SealVerificationV2 = envelope.isSealed
    ? envelope.verifySeal()
    : { valid: true, authenticated: false };
  const integrityValid =
    policyIntegrity.valid && versionChainIntegrity.valid && sealIntegrity.valid;

  const expectedById = new Map(
    expectedOrder.map((signer) => [signer.signerId, signer]),
  );
  const signaturesById = new Map(
    envelope.signatures.map((signature) => [signature.signerId, signature]),
  );
  const invalidEnvelopeSigners: string[] = [];
  const verifiedEnvelopeSignerIds: string[] = [];
  const trustedEnvelopeSignerIds: string[] = [];
  for (const signature of envelope.signatures) {
    const trustedSigner =
      expectedById.get(signature.signerId) ??
      options.expectedSigners?.find(
        (signer) => signer.signerId === signature.signerId,
      );
    if (
      !trustedSigner &&
      options.expectedSigners !== undefined &&
      !options.allowEmbeddedSigners
    ) {
      invalidEnvelopeSigners.push(signature.signerId);
      continue;
    }
    const requiresCallerTrust =
      !trustedSigner &&
      options.expectedSigners !== undefined &&
      !options.allowEmbeddedSigners;
    const verification =
      versions.length === 0
        ? await MajikSignatureRecordV2.verify(
            originalBytes,
            signature,
            trustedSigner ?? embeddedSigner(signature),
            verifyOptions,
          )
        : await MajikSignatureRecordV2.verifyCommitment(
            signature,
            trustedSigner ?? embeddedSigner(signature),
            verifyOptions,
          );
    if (verification.valid) {
      verifiedEnvelopeSignerIds.push(signature.signerId);
      if (trustedSigner) trustedEnvelopeSignerIds.push(signature.signerId);
    }
    if (!verification.valid || requiresCallerTrust) {
      invalidEnvelopeSigners.push(signature.signerId);
    }
  }
  const envelopeSignaturesValid = invalidEnvelopeSigners.length === 0;
  const policyEvaluation = envelope.evaluatePolicyRequirements(
    verifiedEnvelopeSignerIds,
    trustedEnvelopeSignerIds,
    {
      ...(options.requiredSigners !== undefined ? { requiredSigners: options.requiredSigners } : {}),
      ...(options.quorum !== undefined ? { quorum: options.quorum } : {}),
    },
  );

  let fileContentValid = true;
  let latestKeySource: "caller" | "embedded" = "embedded";
  let fileContentReason: string | undefined;

  if (latestVersion) {
    const actualHash = MajikHash.digest(originalBytes, latestVersion.contentHash.alg);
    if (!actualHash.equals(latestVersion.contentHash)) {
      fileContentValid = false;
      fileContentReason = "Latest file bytes do not match the final fileVersions content hash";
    }

    const latestSignature = [...envelope.signatures]
      .reverse()
      .find((signature) =>
        findSignatureVersionIndex(signature, versions) === versions.length - 1,
      );
    if (!latestSignature) {
      fileContentValid = false;
      fileContentReason ??= "No signature matches the latest file revision";
    } else {
      const latestTrustedSigner =
        expectedById.get(latestSignature.signerId) ??
        options.expectedSigners?.find(
          (signer) => signer.signerId === latestSignature.signerId,
        );
      latestKeySource = latestTrustedSigner ? "caller" : "embedded";
      if (
        !latestTrustedSigner &&
        options.expectedSigners !== undefined &&
        !options.allowEmbeddedSigners
      ) {
        fileContentValid = false;
        fileContentReason ??=
          `No trusted public-key set was supplied for latest signer ${latestSignature.signerId}`;
      }
      const latestVerification = await MajikSignatureRecordV2.verify(
        originalBytes,
        latestSignature,
        latestTrustedSigner ?? embeddedSigner(latestSignature),
        verifyOptions,
      );
      if (!latestVerification.valid) {
        fileContentValid = false;
        fileContentReason ??=
          latestVerification.reason ?? "Latest file signature verification failed";
      }
    }
  } else if (envelope.signatures.length === 0) {
    fileContentValid = false;
    fileContentReason = "Envelope contains no signatures";
  }

  const signers: SignerOrderStatus[] = [];
  const pendingSigners: string[] = [];
  const invalidSigners: string[] = [];
  const considered: Array<{
    signerId: string;
    timestamp: string;
    timeMs: number;
  }> = [];
  const untrustedTsaSigners: string[] = [];
  let usesUnattestedTimestamp = false;

  for (let index = 0; index < expectedOrder.length; index++) {
    const expected = expectedOrder[index];
    const signature = signaturesById.get(expected.signerId);

    if (!signature) {
      pendingSigners.push(expected.signerId);
      signers.push({
        signerId: expected.signerId,
        expectedPosition: index,
        hasSigned: false,
      });
      continue;
    }

    let verification;
    if (versions.length > 0) {
      const versionIndex = findSignatureVersionIndex(signature, versions);
      if (versionIndex < 0) {
        verification = {
          valid: false,
          reason: "No fileVersions entry matches this signer's signed content",
        };
      } else if (
        signature.payloadVersion === 2 &&
        !signature.versionChainHash
      ) {
        verification = {
          valid: false,
          reason: "V2 file signature is missing its revision-chain commitment",
        };
      } else if (versionIndex === versions.length - 1) {
        verification = await MajikSignatureRecordV2.verify(
          originalBytes,
          signature,
          expected,
          verifyOptions,
        );
      } else {
        verification = await MajikSignatureRecordV2.verifyCommitment(
          signature,
          expected,
          verifyOptions,
        );
      }
    } else {
      verification = await MajikSignatureRecordV2.verify(
        originalBytes,
        signature,
        expected,
        verifyOptions,
      );
    }

    if (!verification.valid) {
      invalidSigners.push(expected.signerId);
      signers.push({
        signerId: expected.signerId,
        expectedPosition: index,
        hasSigned: true,
        valid: false,
        reason: verification.reason,
        effectiveTimestamp: signature.timestamp,
        timestampSource: "self-reported",
      });
      continue;
    }

    const effective = await resolveEffectiveTimestamp(
      signature,
      options.trustedTsaSigners ?? [],
    );
    if (effective.source === "self-reported") usesUnattestedTimestamp = true;
    if (effective.untrustedTsa) untrustedTsaSigners.push(expected.signerId);

    signers.push({
      signerId: expected.signerId,
      expectedPosition: index,
      hasSigned: true,
      valid: true,
      effectiveTimestamp: effective.timestamp,
      timestampSource: effective.source,
    });
    considered.push({
      signerId: expected.signerId,
      timestamp: effective.timestamp,
      timeMs: Date.parse(effective.timestamp),
    });
  }

  const violations: OrderViolation[] = [];
  const softTieWarnings: SoftTieWarning[] = [];
  for (let i = 0; i < considered.length; i++) {
    for (let j = i + 1; j < considered.length; j++) {
      const earlier = considered[i];
      const later = considered[j];
      if (earlier.timeMs > later.timeMs) {
        violations.push({
          earlier: earlier.signerId,
          later: later.signerId,
          earlierTimestamp: earlier.timestamp,
          laterTimestamp: later.timestamp,
        });
      } else if (earlier.timeMs === later.timeMs) {
        softTieWarnings.push({
          a: earlier.signerId,
          b: later.signerId,
          timestamp: earlier.timestamp,
        });
      }
    }
  }

  const seenExpected = new Set(expectedOrder.map((signer) => signer.signerId));
  const unexpectedSigners = strict
    ? envelope.signatures
        .filter((signature) => !seenExpected.has(signature.signerId))
        .map((signature) => signature.signerId)
    : [];
  const allExpectedSigned = pendingSigners.length === 0;
  const allValid = invalidSigners.length === 0;
  const orderRespected = violations.length === 0;
  const strictSatisfied = !strict || unexpectedSigners.length === 0;
  const valid =
    allExpectedSigned &&
    allValid &&
    orderRespected &&
    strictSatisfied &&
    integrityValid &&
    policyEvaluation.satisfied &&
    envelopeSignaturesValid &&
    fileContentValid;

  let reason: string | undefined;
  if (!allExpectedSigned) {
    reason = `Missing signature(s) from: ${pendingSigners.join(", ")}`;
  } else if (!allValid) {
    reason = `Invalid signature(s) from: ${invalidSigners.join(", ")}`;
  } else if (!strictSatisfied) {
    reason = `Unexpected signer(s) present (strict mode): ${unexpectedSigners.join(", ")}`;
  } else if (!orderRespected) {
    reason = `Signing order violated: ${violations
      .map((violation) =>
        `"${violation.earlier}" expected before "${violation.later}" but signed after`,
      )
      .join("; ")}`;
  } else if (!integrityValid) {
    reason =
      policyIntegrity.reason ??
      versionChainIntegrity.reason ??
      sealIntegrity.reason ??
      "V2 envelope integrity verification failed";
  } else if (!policyEvaluation.satisfied) {
    reason = policyEvaluation.reason ?? "V2 signer/quorum requirements were not met";
  } else if (!envelopeSignaturesValid) {
    reason = `Invalid envelope signature commitment(s): ${invalidEnvelopeSigners.join(", ")}`;
  } else if (!fileContentValid) {
    reason = fileContentReason ?? "Latest file content verification failed";
  } else if (softTieWarnings.length > 0) {
    reason = `All expected signatures are valid and in order, but ${softTieWarnings.length} pair(s) share an identical timestamp`;
  }

  return {
    valid,
    allExpectedSigned,
    allValid,
    orderRespected,
    strict,
    unexpectedSigners,
    pendingSigners,
    invalidSigners,
    violations,
    usesUnattestedTimestamp,
    softTieWarnings,
    signers,
    integrityValid,
    policyEvaluation,
    fileContentValid,
    latestKeySource,
    envelopeSignaturesValid,
    invalidEnvelopeSigners,
    untrustedTsaSigners,
    ...(reason ? { reason } : {}),
  };
}

/**
 * Version-2 SignRoom session signing and verification.
 *
 * The V2 session binding is deliberately isolated from the legacy V1
 * signature class. Callers must supply authoritative session context and
 * trusted signer keys when verifying a session envelope.
 */
import type { MajikKey } from "@majikah/majik-key";
import { MajikHash, HASH_ALGORITHM_ID } from "../../core/hash/majik-hash.js";
import { MAJIK_SESSION_CONTEXT_V2_DOMAIN, buildSessionContextHashV2 } from "../../core/session-context.js";
import type { FileLike } from "../v1/types.js";
import { MajikSignatureEnvelopeV2, type SealVerificationV2 } from "./envelope.js";
import { MajikSignatureRecordV2, type VerificationResultV2 } from "./signature.js";
import {
  MajikSignatureEmbedV2,
  type EnvelopeInputV2,
} from "./embed.js";
import type {
  SessionFileSignOptionsV2,
  SessionFileVerifyOptionsV2,
  SessionFileVerificationResultV2,
  SessionFileTsaVerificationResultV2,
} from "./types.js";

/**
 * V2 SignRoom session APIs for detached, session-context-bound file signatures.
 * Verification requires authoritative session contexts and caller-supplied
 * signer keys; the embedded envelope alone is not a source of session or identity trust.
 */
export class MajikSignatureSessionV2 {
  /** Create a detached V2 signature bound to the participant's session context. */
  static async signFile(
    file: FileLike,
    key: MajikKey,
    options: SessionFileSignOptionsV2,
  ) {
    if (!options || !options.sessionContext) {
      throw new TypeError("sessionContext is required for v2 SignRoom signing");
    }
    const sessionContextHash = buildSessionContextHashV2(options.sessionContext, options.hashAlgorithm);
    const {
      sessionContext: _sessionContext,
      tsa,
      trustedTsaSigner,
      ...signingOptions
    } = options;

    const signed = await MajikSignatureEmbedV2.signFileDetached(
      file,
      key,
      {
        ...signingOptions,
        sessionContextHash,
      },
    );

    let signature = signed.signature;
    let envelope = signed.envelope;
    if (tsa) {
      signature = await signature.withTSA(tsa, trustedTsaSigner);
      envelope = envelope.withSignature(signature);
    }

    return {
      ...signed,
      signature,
      envelope,
      mjksig: envelope.toMJKSIG(),
      sessionContextHash,
    };
  }

  /** Verify session context, every signer record, envelope integrity, and configured TSA policy. */
  static async verifyFile(
    file: FileLike,
    envelopeInput: EnvelopeInputV2,
    options: SessionFileVerifyOptionsV2,
  ): Promise<SessionFileVerificationResultV2> {
    if (
      !options ||
      !options.expectedSessionContexts ||
      typeof options.expectedSessionContexts !== "object" ||
      !options.expectedSignerPublicKeys ||
      typeof options.expectedSignerPublicKeys !== "object"
    ) {
      throw new TypeError(
        "expectedSessionContexts and expectedSignerPublicKeys must be signer-keyed maps",
      );
    }
    if (options.requireTrustedTSA && !options.trustedTsaPublicKeys) {
      throw new TypeError(
        "trustedTsaPublicKeys is required when requireTrustedTSA is enabled",
      );
    }

    const envelope = envelopeInput instanceof MajikSignatureEnvelopeV2
      ? envelopeInput
      : envelopeInput instanceof Blob ||
          envelopeInput instanceof Uint8Array ||
          envelopeInput instanceof ArrayBuffer
        ? await MajikSignatureEnvelopeV2.fromMJKSIG(envelopeInput)
        : MajikSignatureEnvelopeV2.fromJSON(envelopeInput);

    const signatures = [...envelope.signatures];
    if (signatures.length === 0) {
      return {
        valid: false,
        results: [],
        tsaResults: [],
        policyIntegrity: envelope.verifyPolicyIntegrity(),
        policyEvaluation: envelope.evaluatePolicyRequirements(
          [],
          [],
          {
            ...(options.requiredSigners !== undefined ? { requiredSigners: options.requiredSigners } : {}),
            ...(options.quorum !== undefined ? { quorum: options.quorum } : {}),
          },
        ),
        versionChainIntegrity: envelope.verifyVersionChainIntegrity(),
        sealIntegrity: envelope.isSealed ? envelope.verifySeal() : { valid: true, authenticated: false },
        reason: "Session envelope contains no participant signatures",
      };
    }

    const bytes = file instanceof Blob
      ? new Uint8Array(await file.arrayBuffer())
      : file instanceof Uint8Array
        ? Uint8Array.from(file)
        : file instanceof ArrayBuffer
          ? new Uint8Array(file.slice(0))
          : (() => { throw new TypeError("Unsupported session file input"); })();
    const now = options.now ?? new Date();
    if (!Number.isFinite(now.getTime())) {
      throw new TypeError("Verification time must be a valid Date");
    }

    const resolvedContexts = signatures.map((signature) => ({
      signerId: signature.signerId,
      context: Object.prototype.hasOwnProperty.call(
        options.expectedSessionContexts,
        signature.signerId,
      )
        ? options.expectedSessionContexts[signature.signerId]
        : undefined,
    }));
    const completeContexts = resolvedContexts.filter(
      (entry): entry is {
        signerId: string;
        context: NonNullable<typeof entry.context>;
      } => entry.context !== undefined,
    );
    const sessionIds = new Set(completeContexts.map((entry) => entry.context.sessionId));
    const policyHashes = new Set(completeContexts.map((entry) => entry.context.policyHash));
    const challengeIds = completeContexts.map((entry) => entry.context.challengeId);
    const scopeReason =
      completeContexts.length !== signatures.length
        ? undefined
        : sessionIds.size !== 1
          ? "All participant signatures must belong to the same SignRoom session"
          : policyHashes.size !== 1
            ? "All participant signatures must commit to the same immutable session policy"
            : new Set(challengeIds).size !== challengeIds.length
              ? "Each participant must use a distinct one-time challenge"
              : undefined;

    const latestVersion = envelope.fileVersions[envelope.fileVersions.length - 1];
    const latestContentMatches = latestVersion
      ? MajikHash.digest(bytes, latestVersion.contentHash.alg)
          .equals(latestVersion.contentHash)
      : true;
    const latestRevisionSigned = latestVersion
      ? signatures.some((signature) =>
          signature.signerId === latestVersion.createdBy &&
          signature.timestamp === latestVersion.timestamp &&
          signature.contentHash.equals(latestVersion.contentHash),
        )
      : true;

    const results: VerificationResultV2[] = [];
    for (const signature of signatures) {
      const trustedKeys = options.expectedSignerPublicKeys[signature.signerId];
      if (!trustedKeys) {
        results.push({
          valid: false,
          signerId: signature.signerId,
          contentHash: signature.contentHash.toJSON(),
          timestamp: signature.timestamp,
          ...(signature.contentType !== undefined
            ? { contentType: signature.contentType }
            : {}),
          reason: `No trusted public keys were supplied for signer ${signature.signerId}`,
        });
        continue;
      }

      const context = options.expectedSessionContexts[signature.signerId];
      if (!context) {
        results.push({
          valid: false,
          signerId: signature.signerId,
          contentHash: signature.contentHash.toJSON(),
          timestamp: signature.timestamp,
          ...(signature.contentType !== undefined
            ? { contentType: signature.contentType }
            : {}),
          reason: `No authoritative session context was supplied for signer ${signature.signerId}`,
        });
        continue;
      }

      if (scopeReason) {
        results.push({
          valid: false,
          signerId: signature.signerId,
          contentHash: signature.contentHash.toJSON(),
          timestamp: signature.timestamp,
          reason: scopeReason,
        });
        continue;
      }

      let expectedContextHash: MajikHash;
      try {
        expectedContextHash = buildSessionContextHashV2(context, signature.sessionContextHash?.alg ?? HASH_ALGORITHM_ID.SHA_256);
      } catch (error) {
        results.push({
          valid: false,
          signerId: signature.signerId,
          contentHash: signature.contentHash.toJSON(),
          timestamp: signature.timestamp,
          reason: error instanceof Error
            ? `Invalid expected session context: ${error.message}`
            : "Invalid expected session context",
        });
        continue;
      }

      if (
        !signature.sessionContextHash ||
        !signature.sessionContextHash.equals(expectedContextHash)
      ) {
        results.push({
          valid: false,
          signerId: signature.signerId,
          contentHash: signature.contentHash.toJSON(),
          timestamp: signature.timestamp,
          reason: "Signature session context does not match the authoritative session, challenge, and policy",
        });
        continue;
      }

      if (envelope.allowlist) {
        const allowed = envelope.allowlist.some((entry) =>
          entry.signerId === signature.signerId &&
          entry.keys.length === signature.keys.length &&
          entry.keys.every((keyEntry) =>
            signature.keys.some((signatureKey) =>
              signatureKey.id === keyEntry.id &&
              signatureKey.publicKey === keyEntry.publicKey,
            ),
          ),
        );
        if (!allowed) {
          results.push({
            valid: false,
            signerId: signature.signerId,
            contentHash: signature.contentHash.toJSON(),
            timestamp: signature.timestamp,
            reason: "Signer is not authorized by the v2 envelope allowlist",
          });
          continue;
        }
      }

      const suppliedContentHash = MajikHash.digest(bytes, signature.contentHash.alg);
      if (suppliedContentHash.equals(signature.contentHash)) {
        results.push(
          await MajikSignatureRecordV2.verify(bytes, signature, trustedKeys, { now }),
        );
      } else if (signature.versionChainHash && envelope.fileVersions.length > 0) {
        results.push(
          await MajikSignatureRecordV2.verifyCommitment(
            signature,
            trustedKeys,
            { now },
          ),
        );
      } else {
        results.push({
          valid: false,
          signerId: signature.signerId,
          contentHash: signature.contentHash.toJSON(),
          timestamp: signature.timestamp,
          reason: "Signature content hash does not match the supplied file and no revision history is available",
        });
      }
    }

    const tsaResults: SessionFileTsaVerificationResultV2[] = [];
    for (const signature of signatures) {
      if (!signature.hasTSA) {
        tsaResults.push({
          signerId: signature.signerId,
          present: false,
          valid: options.requireTSA !== true,
          trusted: false,
          ...(options.requireTSA
            ? { reason: "A TSA attestation is required for this participant" }
            : {}),
        });
        continue;
      }
      const tsa = await signature.verifyTSA(options.trustedTsaPublicKeys);
      tsaResults.push({
        signerId: signature.signerId,
        present: true,
        valid: tsa.valid,
        trusted: tsa.trusted,
        ...(tsa.reason ? { reason: tsa.reason } : {}),
      });
    }

    const policyIntegrity = envelope.verifyPolicyIntegrity();
    const verifiedSignerIds = results
      .filter((result) => result.valid && result.signerId)
      .map((result) => result.signerId!);
    const policyEvaluation = envelope.evaluatePolicyRequirements(
      verifiedSignerIds,
      verifiedSignerIds,
      {
        ...(options.requiredSigners !== undefined ? { requiredSigners: options.requiredSigners } : {}),
        ...(options.quorum !== undefined ? { quorum: options.quorum } : {}),
      },
    );
    const versionChainIntegrity = envelope.verifyVersionChainIntegrity();
    const sealIntegrity: SealVerificationV2 = envelope.isSealed
      ? envelope.verifySeal()
      : { valid: true, authenticated: false };
    const trustedTsaValid =
      options.requireTrustedTSA !== true ||
      tsaResults.every((result) =>
        result.present && result.valid && result.trusted,
      );
    const tsaValid = tsaResults.every((result) => result.valid);
    const valid =
      latestContentMatches &&
      latestRevisionSigned &&
      results.every((result) => result.valid) &&
      policyIntegrity.valid &&
      policyEvaluation.satisfied &&
      versionChainIntegrity.valid &&
      sealIntegrity.valid &&
      tsaValid &&
      trustedTsaValid;

    const reason =
      (!latestContentMatches
        ? "Current file bytes do not match the latest v2 FileVersion"
        : undefined) ??
      (!latestRevisionSigned
        ? "The latest v2 FileVersion is not signed by its recorded creator"
        : undefined) ??
      results.find((result) => !result.valid)?.reason ??
      policyIntegrity.reason ??
      policyEvaluation.reason ??
      versionChainIntegrity.reason ??
      sealIntegrity.reason ??
      tsaResults.find((result) => !result.valid)?.reason ??
      (!trustedTsaValid
        ? "Every TSA attestation must verify against the trusted TSA public key"
        : undefined);

    return {
      valid,
      results,
      tsaResults,
      policyIntegrity,
      policyEvaluation,
      versionChainIntegrity,
      sealIntegrity,
      ...(reason ? { reason } : {}),
    };
  }
}

export { MAJIK_SESSION_CONTEXT_V2_DOMAIN, buildSessionContextHashV2 };

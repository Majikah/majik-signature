/**
 * V3 SignRoom session orchestration.
 *
 * Each participant receives an independently provisioned context containing a
 * session ID, one-time challenge ID, and immutable policy digest. The context
 * hash is committed into that participant's V3 signature preimage.
 */
import type { MajikKey } from "@majikah/majik-key";
import {
  HASH_ALGORITHM_ID,
  MajikHash,
  type HashAlgorithmId,
} from "../../core/hash/index.js";
import {
  buildSignRoomContextHashV3,
} from "../../core/payload-v3.js";
import { MajikSignatureEmbedV3, type EnvelopeInputV3, type VerifyFileV3Options, type SignFileV3Options, type SignFileV3Result, type SignFileDetachedV3Result } from "./embed.js";
import { MajikSignatureEnvelopeV3 } from "./envelope.js";
import { MajikSignatureV3, type CreateEnvelopeV3Options } from "./handler.js";
import type {
  FileLike,
} from "../v1/types.js";
import type {
  MajikSessionSigningContextV3,
  SessionFileVerificationResultV3,
  VerifyEnvelopeOptionsV3,
} from "./types.js";


/** Options for signing a file with V3 SignRoom session context. */
export interface SignRoomSignFileV3Options extends Omit<SignFileV3Options, "sessionContextHash"> {
  context: MajikSessionSigningContextV3;
}

/** Result of a V3 SignRoom embedded-file signing operation. */
export interface SignRoomSignFileV3Result extends SignFileV3Result {
  sessionContextHash: ReturnType<MajikHash["toJSON"]>;
}

/** Result of a V3 SignRoom detached-file signing operation. */
export interface SignRoomSignFileDetachedV3Result extends SignFileDetachedV3Result {
  sessionContextHash: ReturnType<MajikHash["toJSON"]>;
}

/** Verification options for a V3 SignRoom file, including independently supplied session context and signer expectations. */
export interface SignRoomVerifyFileV3Options extends Omit<VerifyFileV3Options, "content"> {
  expectedSessionContexts: Readonly<Record<string, MajikSessionSigningContextV3>>;
}

function validateContexts(
  signatures: readonly import("./types.js").MajikSignatureV3JSON[],
  expectedContexts: Readonly<Record<string, MajikSessionSigningContextV3>>,
): { valid: boolean; sessionId?: string; policyHash?: ReturnType<MajikHash["toJSON"]>; reason?: string } {
  if (signatures.length === 0) return { valid: false, reason: "V3 SignRoom envelope has no participants" };
  const ids = new Set(signatures.map((signature) => signature.signerId));
  if (ids.size !== signatures.length) {
    return { valid: false, reason: "V3 SignRoom envelope contains duplicate participant identities" };
  }
  if (Object.keys(expectedContexts).length !== signatures.length) {
    return { valid: false, reason: "The authoritative V3 SignRoom context set must match the envelope participant set exactly" };
  }
  const contexts = signatures.map((signature) => expectedContexts[signature.signerId]);
  if (contexts.some((context) => context === undefined)) {
    return { valid: false, reason: "An authoritative V3 SignRoom participant context is missing" };
  }
  const first = contexts[0]!;
  if (first.version !== 3 || typeof first.sessionId !== "string" ||
      typeof first.challengeId !== "string" || !first.policyHash) {
    return { valid: false, reason: "The authoritative V3 SignRoom context is malformed" };
  }
  const policyHash = MajikHash.fromJSON(first.policyHash);
  const sessionIds = new Set<string>();
  const challengeIds = new Set<string>();
  for (let index = 0; index < signatures.length; index++) {
    const signature = signatures[index]!;
    const context = contexts[index]!;
    if (context.version !== 3 || context.sessionId !== first.sessionId) {
      return { valid: false, reason: "All V3 SignRoom participants must share the same session ID" };
    }
    if (!MajikHash.fromJSON(context.policyHash).equals(policyHash)) {
      return { valid: false, reason: "All V3 SignRoom participants must share the same immutable policy hash" };
    }
    if (!signature.sessionContextHash) {
      return { valid: false, reason: "A V3 SignRoom participant signature is missing its session-context commitment" };
    }
    const expectedHash = buildSignRoomContextHashV3(context, signature.sessionContextHash.alg);
    if (!expectedHash.equals(MajikHash.fromJSON(signature.sessionContextHash))) {
      return { valid: false, reason: "A V3 SignRoom participant signature does not match its authoritative session context" };
    }
    sessionIds.add(context.sessionId);
    challengeIds.add(context.challengeId);
  }
  if (sessionIds.size !== 1 || challengeIds.size !== signatures.length) {
    return { valid: false, reason: "V3 SignRoom participants require one session and distinct one-time challenges" };
  }
  return {
    valid: true,
    sessionId: first.sessionId,
    policyHash: policyHash.toJSON(),
  };
}

/** Public V3 implementation responsible for majik signature session v3 operations. */
export class MajikSignatureSessionV3 {
  /** Create the issuer's initial V3 SignRoom envelope with its participant context committed. */
  static async createEnvelope(
    content: Uint8Array | string,
    issuer: MajikKey,
    context: MajikSessionSigningContextV3,
    options: Omit<CreateEnvelopeV3Options, "sessionContextHash">,
  ): Promise<MajikSignatureEnvelopeV3> {
    const sessionContextHash = buildSignRoomContextHashV3(
      context,
      options.hashAlgorithm ?? HASH_ALGORITHM_ID.SHA_256,
    );
    return new MajikSignatureV3().createEnvelope(content, issuer, {
      ...options,
      sessionContextHash,
    });
  }

  /** Add one participant using their own session challenge commitment. */
  static async coSign(
    content: Uint8Array | string,
    envelope: MajikSignatureEnvelopeV3,
    signer: MajikKey,
    context: MajikSessionSigningContextV3,
    options: {
      algorithms?: readonly import("@majikah/majik-key").KeyId[];
      hashAlgorithm?: HashAlgorithmId;
      timestamp?: string;
      contentType?: string;
      validUntil?: string;
      algorithmPolicyProvider?: import("../../core/algorithm-policy/types.js").SignatureAlgorithmPolicyProvider;
    } = {},
  ): Promise<MajikSignatureEnvelopeV3> {
    const sessionContextHash = buildSignRoomContextHashV3(
      context,
      options.hashAlgorithm ?? HASH_ALGORITHM_ID.SHA_256,
    );
    return new MajikSignatureV3().coSign(content, envelope, signer, {
      ...options,
      sessionContextHash,
    });
  }

  /** Verify authoritative participant contexts and then verify the full V3 envelope. */
  static async verifyEnvelope(
    content: Uint8Array | string,
    envelope: MajikSignatureEnvelopeV3,
    options: {
      expectedSessionContexts: Readonly<Record<string, MajikSessionSigningContextV3>>;
    } & VerifyEnvelopeOptionsV3,
  ): Promise<SessionFileVerificationResultV3> {
    const { expectedSessionContexts, ...verifyOptions } = options;
    const context = validateContexts(
      envelope.signatures.map((signature) => signature.toJSON()),
      expectedSessionContexts,
    );
    const verification = await envelope.verify({
      ...verifyOptions,
      content,
    });
    return {
      valid: context.valid && verification.valid,
      contextValid: context.valid,
      ...(context.sessionId ? { sessionId: context.sessionId } : {}),
      ...(context.policyHash ? { policyHash: context.policyHash } : {}),
      envelope: verification,
      ...(!context.valid ? { reason: context.reason } : (!verification.valid ? { reason: verification.reason ?? "V3 SignRoom envelope verification failed" } : {})),
    };
  }

  /** Computes the domain-separated hash of a V3 SignRoom session context. */
  static buildContextHash(
    context: MajikSessionSigningContextV3,
    algorithm: HashAlgorithmId = HASH_ALGORITHM_ID.SHA_256,
  ): MajikHash {
    return buildSignRoomContextHashV3(context, algorithm);
  }

  /** Signs a file using the V3 single-file workflow. */
  static async signFile(
    file: FileLike,
    key: MajikKey,
    options: SignRoomSignFileV3Options,
  ): Promise<SignRoomSignFileV3Result> {
    const hash = buildSignRoomContextHashV3(
      options.context,
      options.hashAlgorithm ?? HASH_ALGORITHM_ID.SHA_256,
    );
    const result = await MajikSignatureEmbedV3.signFile(file, key, {
      ...options,
      sessionContextHash: hash,
    });
    return { ...result, sessionContextHash: hash.toJSON() };
  }

  /** Signs a file and returns a detached V3 envelope without embedding it in the original file. */
  static async signFileDetached(
    file: FileLike,
    key: MajikKey,
    options: SignRoomSignFileV3Options,
  ): Promise<SignRoomSignFileDetachedV3Result> {
    const hash = buildSignRoomContextHashV3(
      options.context,
      options.hashAlgorithm ?? HASH_ALGORITHM_ID.SHA_256,
    );
    const result = await MajikSignatureEmbedV3.signFileDetached(file, key, {
      ...options,
      sessionContextHash: hash,
    });
    return { ...result, sessionContextHash: hash.toJSON() };
  }

  /** Verifies an embedded V3 file against the caller's signer expectations. */
  static async verifyFile(
    file: FileLike,
    options: SignRoomVerifyFileV3Options,
  ): Promise<SessionFileVerificationResultV3> {
    const { expectedSessionContexts, ...verifyOptions } = options;
    const result = await MajikSignatureEmbedV3.verifyFile(file, verifyOptions);
    const context = validateContexts(
      result.envelope.signatures.map((signature) => signature.toJSON()),
      options.expectedSessionContexts,
    );
    return {
      valid: context.valid && result.valid,
      contextValid: context.valid,
      ...(context.sessionId ? { sessionId: context.sessionId } : {}),
      ...(context.policyHash ? { policyHash: context.policyHash } : {}),
      envelope: result,
      ...(!context.valid ? { reason: context.reason } : (!result.valid ? { reason: result.reason ?? "V3 SignRoom envelope verification failed" } : {})),
    };
  }

  /** Verifies file bytes against a detached V3 envelope. */
  static async verifyFileDetached(
    file: FileLike,
    envelope: EnvelopeInputV3,
    options: SignRoomVerifyFileV3Options,
  ): Promise<SessionFileVerificationResultV3> {
    const parsed = envelope instanceof MajikSignatureEnvelopeV3
      ? envelope
      : envelope instanceof Blob || envelope instanceof Uint8Array || envelope instanceof ArrayBuffer
        ? await MajikSignatureEnvelopeV3.fromMJKSIG(envelope)
        : MajikSignatureEnvelopeV3.fromJSON(envelope);
    const { expectedSessionContexts, ...verifyOptions } = options;
    const context = validateContexts(
      parsed.signatures.map((signature) => signature.toJSON()),
      expectedSessionContexts,
    );
    const result = await MajikSignatureEmbedV3.verifyFileDetached(file, parsed, verifyOptions);
    return {
      valid: context.valid && result.valid,
      contextValid: context.valid,
      ...(context.sessionId ? { sessionId: context.sessionId } : {}),
      ...(context.policyHash ? { policyHash: context.policyHash } : {}),
      envelope: result,
      ...(!context.valid ? { reason: context.reason } : (!result.valid ? { reason: result.reason ?? "V3 SignRoom envelope verification failed" } : {})),
    };
  }
}

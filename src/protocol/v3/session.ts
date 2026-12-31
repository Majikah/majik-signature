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
import { MajikSignatureEmbedV3 } from "./embed.js";
import type {
  FileLike,
} from "../v1/types.js";
import type {
  MajikSessionSigningContextV3,
  SessionFileVerificationResultV3,
  VerifyEnvelopeOptionsV3,
} from "./types.js";
import type {
  SignFileV3Options,
  SignFileV3Result,
  SignFileDetachedV3Result,
  EnvelopeInputV3,
  FileVerificationV3,
  VerifyFileV3Options,
} from "./embed.js";

export interface SignRoomSignFileV3Options extends Omit<SignFileV3Options, "sessionContextHash"> {
  context: MajikSessionSigningContextV3;
}

export interface SignRoomSignFileV3Result extends SignFileV3Result {
  sessionContextHash: ReturnType<MajikHash["toJSON"]>;
}

export interface SignRoomSignFileDetachedV3Result extends SignFileDetachedV3Result {
  sessionContextHash: ReturnType<MajikHash["toJSON"]>;
}

export interface SignRoomVerifyFileV3Options extends Omit<VerifyFileV3Options, "content"> {
  expectedSessionContexts: Readonly<Record<string, MajikSessionSigningContextV3>>;
}

function validateContexts(
  signatures: readonly import("./types.js").MajikSignatureV3JSON[],
  expectedContexts: Readonly<Record<string, MajikSessionSigningContextV3>>,
  algorithm: HashAlgorithmId,
): { valid: boolean; sessionId?: string; policyHash?: ReturnType<MajikHash["toJSON"]>; reason?: string } {
  if (signatures.length === 0) return { valid: false, reason: "V3 SignRoom envelope has no participants" };
  const ids = new Set(signatures.map((signature) => signature.signerId));
  if (ids.size !== signatures.length) {
    return { valid: false, reason: "V3 SignRoom envelope contains duplicate participant identities" };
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
    if (context.version !== 3 || context.sessionId !== first.sessionId ||
        !MajikHash.fromJSON(context.policyHash).equals(policyHash)) {
      return { valid: false, reason: "All V3 SignRoom participants must share one session ID and immutable policy hash" };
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

export class MajikSignatureSessionV3 {
  static buildContextHash(
    context: MajikSessionSigningContextV3,
    algorithm: HashAlgorithmId = HASH_ALGORITHM_ID.SHA_256,
  ): MajikHash {
    return buildSignRoomContextHashV3(context, algorithm);
  }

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

  static async verifyFile(
    file: FileLike,
    options: SignRoomVerifyFileV3Options,
  ): Promise<SessionFileVerificationResultV3> {
    const result = await MajikSignatureEmbedV3.verifyFile(file, options);
    const context = validateContexts(
      result.envelope.signatures.map((signature) => signature.toJSON()),
      options.expectedSessionContexts,
      HASH_ALGORITHM_ID.SHA_256,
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

  static async verifyFileDetached(
    file: FileLike,
    envelope: EnvelopeInputV3,
    options: SignRoomVerifyFileV3Options,
  ): Promise<SessionFileVerificationResultV3> {
    const parsed = envelope instanceof Object && "version" in envelope && "signatures" in envelope
      ? await import("./envelope.js").then(({ MajikSignatureEnvelopeV3 }) => MajikSignatureEnvelopeV3.fromJSON(envelope))
      : envelope;
    const signatures = parsed instanceof Object && "signatures" in parsed
      ? (parsed as import("./envelope.js").MajikSignatureEnvelopeV3).signatures
      : (await import("./envelope.js")).MajikSignatureEnvelopeV3.fromJSON(parsed).signatures;
    const context = validateContexts(
      signatures.map((signature) => signature.toJSON()),
      options.expectedSessionContexts,
      HASH_ALGORITHM_ID.SHA_256,
    );
    const result = await MajikSignatureEmbedV3.verifyFileDetached(file, envelope, options);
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

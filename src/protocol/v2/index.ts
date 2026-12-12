/** Public V2 protocol implementation and wire contracts. */
export type { EnvelopeHandler } from "../envelope-handler.js";
export { MajikSignatureV2 } from "./handler.js";
export { MajikSignatureRecordV2 } from "./signature.js";
export { MajikSignatureEnvelopeV2 } from "./envelope.js";
export type { SealVerificationV2 } from "./envelope.js";
export { MajikSignatureEmbedV2 } from "./embed.js";
export { verifySignatureOrderV2 } from "./order.js";
export type { SignatureOrderResultV2, VerifySignatureOrderV2Options } from "./order.js";

export { MajikSignatureMapV2 } from "./mjksmap.js";
export { MajikSignatureBatchV2 } from "./batch.js";
export type * from "./batch.js";
export { MajikSignatureSessionV2, MAJIK_SESSION_CONTEXT_V2_DOMAIN, buildSessionContextHashV2 } from "./session.js";
export type {
  MjksMapV2JSON,
  MjksMapEntryV2,
  MjksMapV2FindResult,
  MjksMapResolveStatusV2,
  MjksMapResolveResultV2,
} from "./mjksmap.js";
export type * from "./types.js";
export type { SignOptionsV2, VerifyOptionsV2, VerificationResultV2 } from "./signature.js";
export * from "./errors.js";
export * from "./validator.js";
export type {
  SignFileV2Options,
  VerifyFileV2Options,
  VerifyFileOrderV2Options,
  VerifyFileRevisionsV2Options,
  ResolveExpectedSignerV2,
  RevisionCheckResultV2,
  RevisionSetVerificationV2,
  FileSignatureVerificationV2,
  FileVerificationV2,
  SignFileV2Result,
  SignFileDetachedV2Result,
  EnvelopeInputV2,
} from "./embed.js";

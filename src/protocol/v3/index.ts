/** Public Version 3 signing protocol and deterministic wire contracts. */
export { MajikSignatureV3 } from "./handler.js";
export type { CreateEnvelopeV3Options } from "./handler.js";
export { MajikSignatureRecordV3 } from "./signature.js";
export { MajikSignatureEnvelopeV3 } from "./envelope.js";
export { MajikSignatureEmbedV3 } from "./embed.js";
export { MajikSignatureMapV3 } from "./mjksmap.js";
export { MajikSignatureBatchV3 } from "./batch.js";
export type * from "./batch.js";
export { MajikSignatureSessionV3 } from "./session.js";
export { MajikSignatureOrderV3, buildSigningOrderEnvelopeHashV3, buildSigningOrderPayloadV3 } from "./order.js";
export type { SigningOrderV3JSON, SigningOrderVerificationV3 } from "./order.js";
export type {
  SignRoomSignFileV3Options,
  SignRoomSignFileV3Result,
  SignRoomSignFileDetachedV3Result,
  SignRoomVerifyFileV3Options,
} from "./session.js";
export type * from "./types.js";
export * from "../../core/trust/index.js";
export * from "../../core/algorithm-policy/index.js";
export {
  preserveLegacyArtifactForV3,
  verifyLegacyArtifactEvidenceV3,
} from "./migration.js";
export type {
  LegacyArtifactEncodingV3,
  LegacyArtifactEvidenceV3,
  LegacyMigrationVerificationV3,
} from "./migration.js";

export type {
  EnvelopeInputV3,
  SignFileV3Options,
  SignFileV3Result,
  SignFileDetachedV3Result,
  VerifyFileV3Options,
  FileVerificationV3,
} from "./embed.js";

export {
  encodeDeterministicCBOR,
  decodeDeterministicCBOR,
} from "../../core/cbor/deterministic.js";
export {
  buildSigningPayloadV3,
  buildEnvelopePolicyPayloadV3,
  buildEnvelopeSnapshotPayloadV3,
  buildEnvelopeSealPayloadV3,
  MAJIK_SIGNATURE_V3_DOMAIN,
  MAJIK_ENVELOPE_POLICY_V3_DOMAIN,
  MAJIK_ENVELOPE_SNAPSHOT_V3_DOMAIN,
  MAJIK_ENVELOPE_SEAL_V3_DOMAIN,
} from "../../core/payload-v3.js";

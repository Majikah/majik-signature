/**
 * index.ts
 * Public API surface for majik-signature.
 */

export type * from "./core/implementations/contracts/index.js";
export {
  MajikSignatureProtocolImplementations,
  MajikSignatureProtocolImplementationV1,
  MajikSignatureProtocolImplementationV2,
  MajikSignatureProtocolImplementationV3,
} from "./core/implementations/index.js";

export type {
  ProtocolHandler,
  ProtocolSignInput,
  ProtocolSignStreamInput,
  ProtocolVerifyInput,
  ProtocolVerifyStreamInput,
  ProtocolExpectedSignerInput,
  ProtocolPublicKeysInput,
  ProtocolVerifyWithKeyInput,
  ProtocolFileSignInput,
  ProtocolFileDetachedSignInput,
  ProtocolSealFileInput,
  ProtocolSignTSAInput,
  ProtocolSignSessionFileInput,
  ProtocolVerifySessionFileInput,
  ProtocolFileInput,
} from "./protocol/protocol-handler.js";
export type * from "./protocol/envelope-handler.js";

// ── Main class ────────────────────────────────────────────────────────────────
/** Main high-level signing, verification, embedding, and batch API. */
export { MajikSignature } from "./majik-signature.js";
export type { SignatureInput, MajikSignatureSignOptionsV3 } from "./majik-signature.js";

// Explicit protocol namespaces and legacy class.
export { MajikSignatureV1 } from "./protocol/v1/handler.js";
export { MajikSignatureRecordV1 } from "./protocol/v1/signature.js";
export * as V1 from "./protocol/v1/index.js";
export * as V2 from "./protocol/v2/index.js";
export * as V3 from "./protocol/v3/index.js";
export * as Experimental from "./experimental/index.js";

// ── Types ─────────────────────────────────────────────────────────────────────
/** Public signature, envelope, batch, and verification data contracts. */
export type * from "./protocol/v1/types.js";
export type * from "./protocol/v2/types.js";
export type * from "./protocol/v3/types.js";
export type * from "./protocol/v3/embed.js";
export type * from "./protocol/v2/batch.js";
export type * from "./protocol/v2/order.js";

export { MajikSignatureV2 } from "./protocol/v2/handler.js";
export { MajikSignatureV3 } from "./protocol/v3/handler.js";
export { MajikSignatureBatchV2 } from "./protocol/v2/batch.js";
export { MajikSignatureRecordV2 } from "./protocol/v2/signature.js";
export { MajikSignatureRecordV3 } from "./protocol/v3/signature.js";
export { MajikSignatureSessionV2 } from "./protocol/v2/session.js";
export { MajikSignatureEnvelopeV2 } from "./protocol/v2/envelope.js";
export { MajikSignatureEnvelopeV3 } from "./protocol/v3/envelope.js";
export { MajikSignatureEmbedV3 } from "./protocol/v3/embed.js";
export { MajikSignatureMapV3 } from "./protocol/v3/mjksmap.js";
export { MajikSignatureBatchV3 } from "./protocol/v3/batch.js";
export { MajikSignatureSessionV3 } from "./protocol/v3/session.js";
export { MajikSignatureOrderV3, buildSigningOrderEnvelopeHashV3, buildSigningOrderPayloadV3 } from "./protocol/v3/order.js";
export type { SigningOrderV3JSON, SigningOrderVerificationV3 } from "./protocol/v3/order.js";
export type * from "./protocol/v3/batch.js";
export type {
  SignRoomSignFileV3Options,
  SignRoomSignFileV3Result,
  SignRoomSignFileDetachedV3Result,
  SignRoomVerifyFileV3Options,
} from "./protocol/v3/session.js";
export type { SealVerificationV2 } from "./protocol/v2/envelope.js";
export type {
  SignOptionsV2,
  VerifyOptionsV2,
  VerificationResultV2,
} from "./protocol/v2/signature.js";
export type {
  SessionFileSignOptionsV2,
  SessionFileVerifyOptionsV2,
  SessionFileVerificationResultV2,
  SessionFileTsaVerificationResultV2,
} from "./protocol/v2/types.js";
/** Public file-handler and file-embedding option/result contracts. */
export type * from "./core/embed/types.js";

// ── Errors ────────────────────────────────────────────────────────────────────
export * from "./core/errors.js";
export * from "./core/trust/index.js";
export * from "./core/algorithm-policy/index.js";

// ── Constants ─────────────────────────────────────────────────────────────────
export * from "./core/constants.js";

export * from "./core/embed/handlers/index.js";

export * from "./core/embed/majik-embed.js";
export { MajikSignatureEmbedV2 } from "./protocol/v2/embed.js";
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
} from "./protocol/v2/embed.js";
export { verifySignatureOrderV2 } from "./protocol/v2/order.js";
export * from "./core/embed/utils.js";
export * from "./core/embed/fallback.js";
export * from "./core/embed/canonical.js";

export * from "./protocol/v1/envelope.js";

export * from "./protocol/v1/mjksmap.js";
export { MajikSignatureMapV2 } from "./protocol/v2/mjksmap.js";
export type {
  MjksMapV2JSON,
  MjksMapEntryV2,
  MjksMapV2FindResult,
  MjksMapResolveStatusV2,
  MjksMapResolveResultV2,
} from "./protocol/v2/mjksmap.js";

export * from "./core/order.js";

// ── V1 to V2 migration helpers ───────────────────────────────────────────────
export * from "./utils.js";

// ── Chain Anchor ─────────────────────────────────────────────────────────────────
/** Public chain-anchor metadata types. */
export type * from "./anchor/types.js";

// ── CBOR ─────────────────────────────────────────────────────────────────
export * from "./core/cbor/index.js";
export * from "./core/payload-v3.js";

// ── Low-level utilities (opt-in) ──────────────────────────────────────────────
// These are exported for consumers who want to build on top of the primitives
// without going through MajikSignature (e.g. streaming hash pipelines,
// custom envelope formats). Not needed for normal sign/verify usage.
export {
  buildSignatureAttestationBytes,
  buildSigningPayload,
} from "./core/payload.js";

export {
  hashContent,
  hashContentWithAlgorithm,
  bytesToBase64,
  base64ToBytes,
} from "./core/hash/index.js";
export { MajikHash, HASH_ALGORITHM_ID, HASH_HANDLER_REGISTRY, HashHandlerRegistry, MajikHashHandler, HashValidator } from "./core/hash/index.js";
export {
  DEFAULT_SIGNATURE_ALGORITHMS,
  SIGNATURE_PROFILE_HYBRID_STANDARD_ALGORITHMS,
  SIGNATURE_PROFILE_HYBRID_LIGHT_ALGORITHMS,
  SIGNATURE_PROFILE_PQ_HYBRID_COMPACT_ALGORITHMS,
  SIGNATURE_PROFILE_MAXIMUM_PQ_ALGORITHMS,
  SIGNATURE_PROFILE_COMPOSITE_ML_DSA_44_ED25519_ALGORITHMS,
  SIGNATURE_PROFILE_COMPOSITE_ML_DSA_65_ED25519_ALGORITHMS,
  SIGNATURE_PROFILE_COMPOSITE_ML_DSA_65_ECDSA_P256_ALGORITHMS,
  buildRFC10073MessageRepresentative,
  knownSignatureAlgorithms,
  getSignatureAlgorithm,
  resolveSignatureAlgorithms,
  signatureAlgorithmIds,
  MajikSignatureHandler,
  SignatureHandlerRegistry,
  SIGNATURE_HANDLER_REGISTRY,
  SignatureValidator,
  encodeEcdsaDerSignature,
  decodeEcdsaDerSignature,
  signBytes,
  verifyBytes,
  publicKeyFromMajikKey,
  CLASSICAL_SIGNATURE_HANDLERS,
} from "./core/signature/index.js";
export type { RFC10073CompositeKeyId } from "./core/signature/index.js";
export type {
  RsaSignaturePadding,
  RsaSignatureOptions,
  SignBytesOptions,
  VerifyBytesOptions,
} from "./core/signature/index.js";
export { MajikKeySignatureAdapter } from "./adapters/majik-key/index.js";
export type {
  MajikKeySignatureReference,
  MajikKeySignatureKeyProvider,
} from "./adapters/majik-key/index.js";
export type {
  SignatureAlgorithm,
  SignatureHandler,
  SignatureHandlerSizes,
  SignatureByteLength,
  SignatureSignInput,
  SignatureVerifyInput,
  MaybePromise,
} from "./core/signature/index.js";
export type {
  HashAlgorithmId,
  HashAlgorithmInfo,
  HashEntry,
  MajikHashJSON,
  MajikHashBase64JSON,
  MajikHashCBOR,
  MajikHashWriter,
  HashHandler,
  IncrementalHasher,
  MajikHashHandlerOptions,
} from "./core/hash/index.js";
export { MajikSignatureValidator } from "./protocol/v1/validator.js";

export * from "./protocol/v1/session.js";
export { MAJIK_SESSION_CONTEXT_V2_DOMAIN, buildSessionContextHashV2 } from "./protocol/v2/session.js";

// ── Streaming content hashing ────────────────────────────────────────────────
export * from "./core/hash/streaming/index.js";

// V3 non-destructive legacy artifact preservation.
export { preserveLegacyArtifactForV3, verifyLegacyArtifactEvidenceV3 } from "./protocol/v3/migration.js";
export type { LegacyArtifactEncodingV3, LegacyArtifactEvidenceV3, LegacyMigrationVerificationV3 } from "./protocol/v3/migration.js";

// ── Caller-configured signer trust providers ──────────────────────────────────

/** Public V2 protocol handler, record model, envelope, map, and wire types. */
export { MajikSignatureV2 } from "./handler.js";
export { MajikSignatureRecordV2 } from "./majik-signature-v2.js";
export { MajikSignatureEnvelopeV2 } from "./majik-signature-envelope-v2.js";
export type { SealVerificationV2 } from "./majik-signature-envelope-v2.js";
export { MajikSignatureEmbedV2 } from "./majik-embed-v2.js";
export { MajikSignatureMapV2 } from "./mjksmap-v2.js";
export { MajikSignatureSessionV2 } from "./session.js";
export type { MjksMapV2JSON, MjksMapEntryV2, MjksMapV2FindResult } from "./mjksmap-v2.js";
export type * from "./types.js";
export type { SignOptionsV2, VerifyOptionsV2, VerificationResultV2 } from "./majik-signature-v2.js";
export type { SignFileV2Options, VerifyFileV2Options, FileSignatureVerificationV2, FileVerificationV2, SignFileV2Result, SignFileDetachedV2Result, EnvelopeInputV2 } from "./majik-embed-v2.js";

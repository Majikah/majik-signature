/**
 * Version-neutral file-embedding facade. The common unsuffixed sign, detached
 * sign, verify, envelope-extraction, and sealing operations delegate to V2.
 * The complete V1 implementation remains available through the `v1` property.
 */
import { MajikSignatureEmbedV1 } from "../../protocol/v1/embed.js";
import { MajikSignatureEmbedV2 } from "../../protocol/v2/embed.js";

export type { MajikSignatureAdapter, MajikSignatureStaticAdapter } from "../../protocol/v1/embed.js";

/**
 * V2-first static file-embedding facade with an explicit V1 compatibility handler.
 * This class preserves the historical adapter export while routing its common
 * signing and verification entry points to the current V2 implementation.
 */
export class MajikSignatureEmbed extends MajikSignatureEmbedV1 {
  /** Complete legacy V1 file-embedding implementation. */
  static readonly v1 = MajikSignatureEmbedV1;
  /** Direct access to the current V2 file-embedding implementation. */
  static readonly v2 = MajikSignatureEmbedV2;

  /** Sign and embed a V2 envelope in a supported file. */
  static signFile(...args: Parameters<typeof MajikSignatureEmbedV2.signFile>) {
    return MajikSignatureEmbedV2.signFile(...args);
  }
  /** Sign a file and return its V2 envelope separately from the clean file bytes. */
  static signFileDetached(...args: Parameters<typeof MajikSignatureEmbedV2.signFileDetached>) {
    return MajikSignatureEmbedV2.signFileDetached(...args);
  }
  /** Extract and verify the V2 envelope embedded in a file. */
  static verifyFile(...args: Parameters<typeof MajikSignatureEmbedV2.verifyFile>) {
    return MajikSignatureEmbedV2.verifyFile(...args);
  }
  /** Verify file bytes against a separately supplied V2 envelope. */
  static verifyFileDetached(...args: Parameters<typeof MajikSignatureEmbedV2.verifyFileDetached>) {
    return MajikSignatureEmbedV2.verifyFileDetached(...args);
  }
  /** Extract a V2 envelope without treating embedded signer keys as trusted. */
  static extractEnvelope(...args: Parameters<typeof MajikSignatureEmbedV2.extractEnvelope>) {
    return MajikSignatureEmbedV2.extractEnvelope(...args);
  }
  /** Add a V2 integrity seal to the file's embedded envelope. */
  static sealFile(...args: Parameters<typeof MajikSignatureEmbedV2.sealFile>) {
    return MajikSignatureEmbedV2.sealFile(...args);
  }
}
Object.freeze(MajikSignatureEmbed);

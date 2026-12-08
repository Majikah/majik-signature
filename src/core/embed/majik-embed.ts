/**
 * Version-neutral file embedding facade. Unsuffixed file operations use V2;
 * the complete legacy V1 embedding surface remains available under .v1.
 */
import { MajikSignatureEmbedV1 } from "../../protocol/v1/embed.js";
import { MajikSignatureEmbedV2 } from "../../protocol/v2/embed.js";

export type { MajikSignatureAdapter, MajikSignatureStaticAdapter } from "../../protocol/v1/embed.js";

export class MajikSignatureEmbed extends MajikSignatureEmbedV1 {
  static readonly v1 = MajikSignatureEmbedV1;
  static readonly v2 = MajikSignatureEmbedV2;

  static signFile(...args: Parameters<typeof MajikSignatureEmbedV2.signFile>) {
    return MajikSignatureEmbedV2.signFile(...args);
  }
  static signFileDetached(...args: Parameters<typeof MajikSignatureEmbedV2.signFileDetached>) {
    return MajikSignatureEmbedV2.signFileDetached(...args);
  }
  static verifyFile(...args: Parameters<typeof MajikSignatureEmbedV2.verifyFile>) {
    return MajikSignatureEmbedV2.verifyFile(...args);
  }
  static verifyFileDetached(...args: Parameters<typeof MajikSignatureEmbedV2.verifyFileDetached>) {
    return MajikSignatureEmbedV2.verifyFileDetached(...args);
  }
  static extractEnvelope(...args: Parameters<typeof MajikSignatureEmbedV2.extractEnvelope>) {
    return MajikSignatureEmbedV2.extractEnvelope(...args);
  }
  static sealFile(...args: Parameters<typeof MajikSignatureEmbedV2.sealFile>) {
    return MajikSignatureEmbedV2.sealFile(...args);
  }
}
Object.freeze(MajikSignatureEmbed);

/**
 * V3 batch signing and verification over authenticated MJKSMAP manifests.
 *
 * Each file is signed with its own V3 envelope. The manifest root envelope
 * separately authenticates the path-to-digest mapping for the whole batch.
 */
import type { MajikKey } from "@majikah/majik-key";
import { normalizeToBytes } from "../../core/embed/utils.js";
import { MajikHash } from "../../core/hash/index.js";
import type { FileLike } from "../v1/types.js";
import { MajikSignatureEmbedV3, type SignFileV3Options, type SignFileDetachedV3Result } from "./embed.js";
import { MajikSignatureMapV3, type CreateMjksMapV3Options } from "./mjksmap.js";
import type {
  EnvelopeVerificationV3,
  VerifyEnvelopeOptionsV3,
} from "./types.js";

export interface BatchFileInputV3 {
  path: string;
  file: FileLike;
}

export interface SignBatchMapV3Options {
  fileOptions?: SignFileV3Options;
  manifestOptions?: CreateMjksMapV3Options;
}

export interface BatchSignedFileV3 {
  path: string;
  size: number;
  signed: SignFileDetachedV3Result;
}

export interface SignBatchMapV3Result {
  manifest: MajikSignatureMapV3;
  files: readonly BatchSignedFileV3[];
}

export interface BatchVerifyFileInputV3 {
  path: string;
  file: FileLike;
}

export interface BatchFileVerificationV3 {
  path: string;
  valid: boolean;
  status: "path_match" | "path_tampered" | "relocated" | "not_found";
  reason?: string;
  entryVerification?: EnvelopeVerificationV3;
}

export interface BatchMapVerificationV3 {
  valid: boolean;
  manifestVerification: EnvelopeVerificationV3;
  files: readonly BatchFileVerificationV3[];
  verifiedCount: number;
  failedCount: number;
  reason?: string;
}

export class MajikSignatureBatchV3 {
  /** Sign every file with a V3 envelope and authenticate the path/digest manifest. */
  static async signMap(
    files: readonly BatchFileInputV3[],
    signer: MajikKey,
    options: SignBatchMapV3Options = {},
  ): Promise<SignBatchMapV3Result> {
    if (!Array.isArray(files) || files.length === 0) {
      throw new TypeError("V3 batch signing requires at least one file");
    }
    const signed: BatchSignedFileV3[] = [];
    const entries = [];
    for (const input of files) {
      if (!input || typeof input.path !== "string" || !input.file) {
        throw new TypeError("V3 batch file input must contain a path and file");
      }
      const bytes = await normalizeToBytes(input.file);
      const result = await MajikSignatureEmbedV3.signFileDetached(
        input.file,
        signer,
        options.fileOptions ?? {},
      );
      signed.push({
        path: input.path,
        size: bytes.byteLength,
        signed: result,
      });
      entries.push({
        path: input.path,
        contentHash: result.signature.contentHash.toJSON(),
        size: bytes.byteLength,
        mimeType: result.mimeType,
        envelope: result.envelope.toJSON(),
      });
    }
    const manifest = await MajikSignatureMapV3.create(
      entries,
      signer,
      options.manifestOptions,
    );
    return { manifest, files: Object.freeze(signed) };
  }

  /** Authenticate the manifest and verify each supplied file against its declared path and V3 envelope. */
  static async verifyMap(
    manifest: MajikSignatureMapV3,
    files: readonly BatchVerifyFileInputV3[],
    options: VerifyEnvelopeOptionsV3 = {},
  ): Promise<BatchMapVerificationV3> {
    const manifestVerification = await manifest.verifyRoot(options);
    const results: BatchFileVerificationV3[] = [];
    for (const input of files) {
      const entry = manifest.getByPath(input.path);
      if (!entry) {
        results.push({
          path: input.path,
          valid: false,
          status: "not_found",
          reason: "V3 batch path does not exist in the authenticated manifest",
        });
        continue;
      }
      const result = await MajikSignatureEmbedV3.verifyFileDetached(
        input.file,
        entry.envelope,
        options,
      );
      const matchingDigests = result.results.every((item) =>
        item.verification.contentHash !== undefined &&
        MajikHash.fromJSON(item.verification.contentHash)
          .equals(MajikHash.fromJSON(entry.contentHash)),
      );
      const valid = manifestVerification.valid && result.valid && matchingDigests;
      results.push({
        path: input.path,
        valid,
        status: matchingDigests ? "path_match" : "path_tampered",
        entryVerification: result,
        ...(!valid ? {
          reason: !matchingDigests
            ? "V3 batch file content digest does not match the path committed by the manifest"
            : (result.reason ?? "V3 batch file signature verification failed"),
        } : {}),
      });
    }
    const verifiedCount = results.filter((entry) => entry.valid).length;
    const failedCount = results.length - verifiedCount;
    const valid = manifestVerification.valid && failedCount === 0 &&
      results.length === manifest.size;
    return {
      valid,
      manifestVerification,
      files: Object.freeze(results),
      verifiedCount,
      failedCount,
      ...(!manifestVerification.valid
        ? { reason: manifestVerification.reason ?? "V3 batch manifest root authentication failed" }
        : failedCount > 0
          ? { reason: "One or more V3 batch files failed path, digest, or signature verification" }
          : results.length !== manifest.size
            ? { reason: "V3 batch verification did not include every manifest entry" }
            : {}),
    };
  }
}

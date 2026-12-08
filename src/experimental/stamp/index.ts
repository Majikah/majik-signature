/**
 * experimental/stamp/index.ts
 *
 * Barrel for the stamp subsystem — dual-layer compression-resistant image signing.
 *
 * Experimental API: this image format retains its existing v1 steganographic
 * wire contract and is deliberately excluded from the stable v2 root API.
 * Import this barrel only when you explicitly opt into the experimental image
 * stamp implementation and its lower-level primitives.
 *
 * Folder structure (relative to majik-signature/src/):
 *   experimental/stamp/
 *     index.ts                ← this file
 *     image-signature.ts      ← MajikImageSignature class
 *     core/
 *       types.ts
 *       phash.ts
 *       dct-stego.ts
 *       reed-solomon.ts
 *       stub.ts
 *       payload.ts
 *       pixel-row.ts
 *       image-utils.ts
 *
 * @example Explicit opt-in
 * ```ts
 * import { MajikSignatureRecordV1 } from '@majikah/majik-signature/v1';
 * import { MajikImageSignature } from '@majikah/majik-signature/experimental/stamp';
 *
 * const { blob } = await MajikImageSignature.sign(imageBlob, key, MajikSignatureRecordV1);
 * ```
 */

// ── Primary class ─────────────────────────────────────────────────────────────

/** Lower-level experimental image-signature API and its typed errors. */
export {
  MajikImageSignature,
  MajikImageSignatureError,
  MajikImageCapacityError,
} from "./image-signature.js";

/** Verification summary types for the experimental image-stamp pipeline. */
export type {
  ImageVerificationResult,
  VerificationLayer,
} from "./image-signature.js";

// ── Types ─────────────────────────────────────────────────────────────────────

/** Compact DCT stub and dual-layer signing options. */
export type { ImageSignatureStub, ImageSignOptions } from "./core/types.js";

// ── Advanced / testing primitives ─────────────────────────────────────────────
//
// These are intentionally not re-exported from the main majik-signature index.
// Import from '@majikah/majik-signature/experimental/stamp' if you need them directly.

export { computePHash, hammingDistance, pHashMatches } from "./core/phash.js";

export { dctEmbed, dctExtract, dctCapacity } from "./core/dct-stego.js";

export {
  rsEncode,
  rsDecode,
  RS_DATA_BYTES,
  RS_ECC_BYTES,
  RS_TOTAL_BYTES,
} from "./core/reed-solomon.js";

export { serializeStub, deserializeStub, STUB_SIZE } from "./core/stub.js";

export { buildImageSigningPayload } from "./core/payload.js";

export {
  pixelRowEmbed,
  pixelRowExtract,
  pixelRowStrip,
  pixelRowHasSignature,
} from "./core/pixel-row.js";

export {
  decodeImage,
  encodeImage,
  padToMinimum,
  MIN_DIMENSION,
} from "./core/image-utils.js";

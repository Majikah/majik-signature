/**
 * handlers/office.ts — OOXML Office format handler (DOCX / XLSX / PPTX)
 *
 * Office Open XML formats are ZIP archives. We add a file named
 * "majik-signature.json" to the root of the ZIP.
 *
 * ODF formats (ODT / ODS / ODP) are also supported.
 *
 * Important:
 *   `[Content_Types].xml` alone is NOT sufficient to identify Office.
 *   MSIX/AppX packages are also OPC/ZIP-based and may contain that file.
 *
 * Uses fflate for pure-JS ZIP manipulation (works in browser + Node).
 */

import { unzipSync, zipSync, strToU8, strFromU8 } from "fflate";
import { CANONICAL_MTIME, OFFICE_ZIP_ENTRY } from "../constants.js";
import { FormatHandler } from "../types.js";
import { toZippable } from "../utils.js";

const OFFICE_MIME_TYPES = [
  "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
  "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
  "application/vnd.openxmlformats-officedocument.presentationml.presentation",
  "application/vnd.ms-word.document.macroEnabled.12",
  "application/vnd.ms-excel.sheet.macroEnabled.12",
  "application/vnd.ms-powerpoint.presentation.macroEnabled.12",
  "application/vnd.oasis.opendocument.text",
  "application/vnd.oasis.opendocument.spreadsheet",
  "application/vnd.oasis.opendocument.presentation",
] as const;

const ODF_MIME_TYPES = new Set([
  "application/vnd.oasis.opendocument.text",
  "application/vnd.oasis.opendocument.spreadsheet",
  "application/vnd.oasis.opendocument.presentation",
]);

const ZIP_MAGIC = new Uint8Array([0x50, 0x4b, 0x03, 0x04]);

/**
 * Generic OPC metadata must NOT be treated as an Office identifier.
 *
 * MSIX/AppX packages can also contain [Content_Types].xml.
 */
const MSIX_PACKAGE_ENTRIES = new Set([
  "AppxManifest.xml",
  "AppxBlockMap.xml",
  "AppxSignature.p7x",
]);

const OOXML_ENTRIES = new Set([
  "word/document.xml",
  "xl/workbook.xml",
  "ppt/presentation.xml",
]);

const SNIFF_ENTRIES = new Set([
  "[Content_Types].xml",
  "mimetype",
  ...MSIX_PACKAGE_ENTRIES,
  ...OOXML_ENTRIES,
]);

const MAX_SIGNATURE_ENTRY_BYTES = 8 * 1024 * 1024;

/** Maximum aggregate uncompressed ZIP size accepted by the Office/ODF handler. */
export const MAX_UNZIPPED_BYTES = 512 * 1024 * 1024;

/**
 * Decompress an Office/ODF ZIP package with the handler's per-entry and total
 * output limits. Returns the extracted package files keyed by archive path.
 */
function unzipBounded(bytes: Uint8Array): Record<string, Uint8Array> {
  let total = 0;

  return unzipSync(bytes, {
    filter: (f) => {
      total += f.originalSize;

      if (total > MAX_UNZIPPED_BYTES) {
        throw new Error("Archive too large to process");
      }

      return true;
    },
  });
}

/**
 * Distinct UTC offsets used by IANA timezones at the canonical ZIP timestamp.
 * ZIP DOS timestamps contain local wall-clock time, so historical signatures
 * produced with the same canonical Date instant can differ by signer timezone.
 */
let cachedLegacyZipTimezoneOffsets: readonly number[] | undefined;

function legacyZipTimezoneOffsets(): readonly number[] {
  if (cachedLegacyZipTimezoneOffsets) return cachedLegacyZipTimezoneOffsets;

  // Always include common offsets as a fallback for runtimes without the
  // modern Intl timezone enumeration API.
  const offsets = new Set<number>([
    -720, -660, -600, -570, -540, -510, -480, -420, -360, -300, -240,
    -180, -150, -120, -60, 0, 60, 120, 180, 210, 240, 270, 300, 330,
    345, 360, 390, 420, 480, 525, 540, 570, 600, 630, 660, 690, 720,
    780, 825, 840,
  ]);

  try {
    if (typeof Intl.supportedValuesOf === "function") {
      for (const timeZone of Intl.supportedValuesOf("timeZone")) {
        const name = new Intl.DateTimeFormat("en-US", {
          timeZone,
          timeZoneName: "longOffset",
        })
          .formatToParts(CANONICAL_MTIME)
          .find((part) => part.type === "timeZoneName")?.value;

        if (!name) continue;
        if (name === "GMT") {
          offsets.add(0);
          continue;
        }

        const match = /^GMT([+-])(\d{2}):(\d{2})$/.exec(name);
        if (!match) continue;

        const minutes = Number(match[2]) * 60 + Number(match[3]);
        offsets.add(match[1] === "-" ? -minutes : minutes);
      }
    }
  } catch {
    // The fallback offset set remains sufficient for runtimes with limited
    // Intl timezone data or unsupported timezone-name formatting.
  }

  cachedLegacyZipTimezoneOffsets = [...offsets].sort((left, right) => left - right);
  return cachedLegacyZipTimezoneOffsets;
}

/** Handle embedding/extraction of signature metadata in Office/ODF ZIP-based documents. */
export class OfficeHandler implements FormatHandler {
  readonly name = "Office (DOCX/XLSX/PPTX/ODF)";

  readonly supportedMimeTypes =
    OFFICE_MIME_TYPES as unknown as readonly string[];

  /** Detect supported OOXML/ODF packages using MIME hints and package contents. */
  canHandle(bytes: Uint8Array, mimeType?: string): boolean {
    /*
     * MIME type is authoritative only for known Office/ODF MIME types.
     */
    if (mimeType && OFFICE_MIME_TYPES.includes(mimeType as never)) {
      return true;
    }

    if (!this._isZip(bytes)) {
      return false;
    }

    try {
      const files = unzipSync(bytes, {
        filter: (f) =>
          SNIFF_ENTRIES.has(f.name) &&
          f.originalSize <= MAX_SIGNATURE_ENTRY_BYTES,
      });

      /*
       * Explicitly reject MSIX/AppX packages.
       *
       * This is important because MSIX is also an OPC/ZIP container.
       */
      if (
        "AppxManifest.xml" in files ||
        "AppxBlockMap.xml" in files ||
        "AppxSignature.p7x" in files
      ) {
        return false;
      }

      /*
       * OOXML:
       *
       * Do not use [Content_Types].xml by itself.
       *
       * Require an actual Office document payload.
       */
      if (
        "word/document.xml" in files ||
        "xl/workbook.xml" in files ||
        "ppt/presentation.xml" in files
      ) {
        return true;
      }

      /*
       * ODF:
       *
       * The "mimetype" entry must actually contain one of the expected
       * OpenDocument MIME types.
       */
      if ("mimetype" in files) {
        const detectedMime = strFromU8(files.mimetype).trim();

        return ODF_MIME_TYPES.has(detectedMime);
      }

      return false;
    } catch {
      return false;
    }
  }

  /** Embed signature JSON in the package's designated custom metadata entry. */
  async embed(bytes: Uint8Array, signatureJson: string): Promise<Uint8Array> {
    try {
      const files = unzipBounded(bytes);

      delete files[OFFICE_ZIP_ENTRY];

      files[OFFICE_ZIP_ENTRY] = strToU8(signatureJson);

      return zipSync(toZippable(files), { level: 0 });
    } catch (err) {
      throw new Error(`OfficeHandler.embed failed: ${err}`);
    }
  }

  /** Extract the Majik metadata entry from a supported Office/ODF package. */
  async extract(bytes: Uint8Array): Promise<string | null> {
    if (!this.canHandle(bytes)) {
      return null;
    }

    try {
      const files = unzipSync(bytes, {
        filter: (f) =>
          f.name === OFFICE_ZIP_ENTRY &&
          f.originalSize <= MAX_SIGNATURE_ENTRY_BYTES,
      });

      if (!(OFFICE_ZIP_ENTRY in files)) {
        return null;
      }

      return strFromU8(files[OFFICE_ZIP_ENTRY]);
    } catch {
      return null;
    }
  }

  /** Remove the Majik-owned metadata entry and rebuild the package without unrelated entries. */
  async strip(bytes: Uint8Array): Promise<Uint8Array> {
    if (!this.canHandle(bytes)) {
      return bytes;
    }

    try {
      const files = unzipBounded(bytes);

      /*
       * Canonicalize Office/ODF ZIP contents.
       *
       * The signing and verification paths must both reproduce this
       * exact representation.
       */
      delete files[OFFICE_ZIP_ENTRY];

      return zipSync(toZippable(files), { level: 0 });
    } catch {
      return bytes;
    }
  }

  /**
   * Prepare exact detached-signature bytes. If the package has no Majik-owned
   * metadata entry, preserve the raw ZIP bytes; if it does, remove that entry
   * using the same canonical representation as the embedded workflow.
   */
  async stripDetached(bytes: Uint8Array): Promise<Uint8Array> {
    if (!this.canHandle(bytes)) {
      return bytes;
    }
    if ((await this.extract(bytes)) === null) {
      return bytes;
    }
    return this.strip(bytes);
  }

  /**
   * Recreate the canonical ZIP bytes used by older detached-signature versions.
   * This representation is verification-only; new detached signatures use the
   * exact raw bytes returned by stripDetached().
   */
  async stripDetachedLegacy(bytes: Uint8Array): Promise<Uint8Array> {
    return this.strip(bytes);
  }

  /**
   * Yield historical canonical ZIP representations for the timezone offsets
   * used by IANA zones at CANONICAL_MTIME. fflate encodes ZIP DOS timestamps
   * using local Date getters; shifting the instant lets us reproduce each
   * signer's historical local wall-clock timestamp without mutating process
   * timezone state.
   */
  async *stripDetachedLegacyCandidates(
    bytes: Uint8Array,
  ): AsyncGenerator<Uint8Array> {
    if (!this.canHandle(bytes)) return;

    let files: Record<string, Uint8Array>;
    try {
      files = unzipBounded(bytes);
    } catch {
      yield bytes;
      return;
    }

    delete files[OFFICE_ZIP_ENTRY];

    const localOffsetMinutes = -CANONICAL_MTIME.getTimezoneOffset();
    const availableOffsets = legacyZipTimezoneOffsets();
    const preferredOffsets = [
      localOffsetMinutes,
      480, // Asia/Manila and other UTC+08:00 legacy signatures.
      0,
      60,
      120,
      330,
      345,
      540,
    ];
    const orderedOffsets = [
      ...new Set([
        ...preferredOffsets,
        ...availableOffsets,
      ]),
    ];

    // Each candidate must be generated with its own mtime. fflate writes
    // data descriptors after local ZIP records, so rebuilding with the target
    // timestamp is safer than patching headers in place.
    for (const offsetMinutes of orderedOffsets) {
      const adjustedMtime = new Date(
        CANONICAL_MTIME.getTime() +
          (offsetMinutes - localOffsetMinutes) * 60_000,
      );
      yield zipSync(toZippable(files, adjustedMtime), { level: 0 });
    }
  }

  /** Check the ZIP local-file-header magic used by OOXML and ODF containers. */
  private _isZip(bytes: Uint8Array): boolean {
    return (
      bytes.length >= 4 &&
      bytes[0] === ZIP_MAGIC[0] &&
      bytes[1] === ZIP_MAGIC[1] &&
      bytes[2] === ZIP_MAGIC[2] &&
      bytes[3] === ZIP_MAGIC[3]
    );
  }
}

Object.freeze(OfficeHandler);
Object.freeze(OfficeHandler.prototype);

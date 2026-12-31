/**
 * handlers/png.ts — PNG handler
 *
 * Embeds the MajikSignature as a PNG iTXt (International Text) chunk.
 * iTXt is the standard way to store arbitrary UTF-8 metadata in PNG files.
 * All PNG-compatible tools ignore unknown chunks they don't need.
 *
 * Chunk layout:
 *   [4B length][4B type "iTXt"][keyword\0][compression_flag][compression_method][lang\0][translated_keyword\0][text][4B CRC]
 */

import { FormatHandler } from "../types.js";
import { PNG_KEYWORD } from "../constants.js";
import {
  concatBytes,
  crc32,
  readUint32BE,
  textDecode,
  textEncode,
  writeUint32BE,
} from "../utils.js";

const PNG_SIGNATURE = new Uint8Array([
  0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a,
]);
const ITXT_TYPE = textEncode("iTXt");
const IEND_TYPE = textEncode("IEND");\n\nclass DuplicateMajikPngChunkError extends Error {\n  constructor() {\n    super("PNG contains multiple Majik iTXt signature chunks");\n    this.name = "DuplicateMajikPngChunkError";\n  }\n}

/** Handle embedding/extraction of signature metadata in PNG ancillary chunks. */
export class PngHandler implements FormatHandler {
  readonly name = "PNG";
  readonly supportedMimeTypes = ["image/png"] as const;

  /** Detect PNG content from its MIME hint or eight-byte PNG signature. */
  canHandle(bytes: Uint8Array, mimeType?: string): boolean {
    if (mimeType === "image/png") return true;
    if (bytes.length < 8) return false;
    return PNG_SIGNATURE.every((b, i) => bytes[i] === b);
  }

  /** Embed signature JSON as a Majik-owned iTXt chunk before the PNG IEND chunk. */
  async embed(bytes: Uint8Array, signatureJson: string): Promise<Uint8Array> {
    const clean = await this.strip(bytes);
    const chunks = this._parseChunks(clean);

    // Build iTXt chunk data
    const chunkData = this._buildITxtData(PNG_KEYWORD, signatureJson);
    const sigChunk = this._buildChunk("iTXt", chunkData);

    // Insert before IEND chunk
    const iendIdx = chunks.findIndex((c) => c.type === "IEND");
    const insertAt = iendIdx >= 0 ? iendIdx : chunks.length;

    const parts: Uint8Array[] = [PNG_SIGNATURE];
    for (let i = 0; i < insertAt; i++) parts.push(chunks[i].raw);
    parts.push(sigChunk);
    for (let i = insertAt; i < chunks.length; i++) parts.push(chunks[i].raw);

    return concatBytes(...parts);
  }

  /** Extract the sole Majik-owned iTXt payload; duplicate payloads are ambiguous and rejected. */
  async extract(bytes: Uint8Array): Promise<string | null> {
    if (!this.canHandle(bytes)) return null;
    try {
      const payloads = this._parseChunks(bytes)
        .filter((chunk) => chunk.type === "iTXt")
        .map((chunk) => this._readITxtData(chunk.data))
        .filter((entry): entry is { keyword: string; text: string } =>
          entry?.keyword === PNG_KEYWORD,
        );
      if (payloads.length > 1) throw new DuplicateMajikPngChunkError();
      return payloads[0]?.text ?? null;
    } catch (error) {
      if (error instanceof DuplicateMajikPngChunkError) throw error;
      return null;
    }
  }

  /** Remove the sole Majik-owned iTXt chunk while retaining other PNG chunks. */
  async strip(bytes: Uint8Array): Promise<Uint8Array> {
    if (!this.canHandle(bytes)) return bytes;
    try {
      const chunks = this._parseChunks(bytes);
      const owned = chunks.filter((chunk) => {
        if (chunk.type !== "iTXt") return false;
        return this._readITxtData(chunk.data)?.keyword === PNG_KEYWORD;
      });
      if (owned.length > 1) throw new DuplicateMajikPngChunkError();
      const kept = chunks.filter((chunk) => {
        if (chunk.type !== "iTXt") return true;
        return this._readITxtData(chunk.data)?.keyword !== PNG_KEYWORD;
      });
      return concatBytes(PNG_SIGNATURE, ...kept.map((chunk) => chunk.raw));
    } catch (error) {
      if (error instanceof DuplicateMajikPngChunkError) throw error;
      return bytes;
    }
  }

  // ─── Chunk Parsing ──────────────────────────────────────────────────────────

  /** Parse PNG chunks and retain their original serialized byte ranges. */
  private _parseChunks(
    bytes: Uint8Array,
  ): Array<{ type: string; data: Uint8Array; raw: Uint8Array }> {
    const chunks: Array<{ type: string; data: Uint8Array; raw: Uint8Array }> =
      [];
    let offset = 8; // skip PNG signature

    while (offset < bytes.length) {
      if (offset + 8 > bytes.length) break;
      const length = readUint32BE(bytes, offset);
      const typeBytes = bytes.slice(offset + 4, offset + 8);
      const type = textDecode(typeBytes);
      const data = bytes.slice(offset + 8, offset + 8 + length);
      const totalLength = 4 + 4 + length + 4; // length + type + data + crc
      const raw = bytes.slice(offset, offset + totalLength);
      chunks.push({ type, data, raw });
      offset += totalLength;
    }

    return chunks;
  }

  /** Serialize a PNG chunk with its length, type, data, and CRC-32 checksum. */
  private _buildChunk(type: string, data: Uint8Array): Uint8Array {
    const typeBytes = textEncode(type);
    const lengthBytes = writeUint32BE(data.length);
    const crcData = concatBytes(typeBytes, data);
    const crcBytes = writeUint32BE(crc32(crcData));
    return concatBytes(lengthBytes, typeBytes, data, crcBytes);
  }

  /** Encode an uncompressed iTXt payload for the supplied keyword and UTF-8 text. */
  private _buildITxtData(keyword: string, text: string): Uint8Array {
    // keyword\0 + compression_flag(0) + compression_method(0) + lang\0 + translated_keyword\0 + text
    return concatBytes(
      textEncode(keyword),
      new Uint8Array([0x00, 0x00, 0x00]), // null, no_compression, method=0
      new Uint8Array([0x00]), // empty lang tag + null
      new Uint8Array([0x00]), // empty translated keyword + null
      textEncode(text),
    );
  }

  /** Decode a PNG iTXt chunk and return its keyword/text pair when valid. */
  private _readITxtData(
    data: Uint8Array,
  ): { keyword: string; text: string } | null {
    try {
      // Find null terminator for keyword
      const nullIdx = data.indexOf(0x00);
      if (nullIdx < 0) return null;

      const keyword = textDecode(data.slice(0, nullIdx));
      // Skip: compression_flag(1) + compression_method(1) + lang(until null) + translated_keyword(until null)
      let cursor = nullIdx + 1 + 1 + 1; // past keyword null + 2 bytes

      // Skip lang tag
      const langEnd = data.indexOf(0x00, cursor);
      if (langEnd < 0) return null;
      cursor = langEnd + 1;

      // Skip translated keyword
      const tkEnd = data.indexOf(0x00, cursor);
      if (tkEnd < 0) return null;
      cursor = tkEnd + 1;

      const text = textDecode(data.slice(cursor));
      return { keyword, text };
    } catch {
      return null;
    }
  }
}

// Freeze static methods
Object.freeze(PngHandler);

// Freeze instance methods
Object.freeze(PngHandler.prototype);

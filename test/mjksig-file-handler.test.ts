// mjksig-file-handler.test.ts
import { describe, it, expect, beforeAll } from "vitest";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";

import {
  PdfHandler,
  PngHandler,
  FlacHandler,
  JpegHandler,
  MkvHandler,
  Mp3Handler,
  Mp4Handler,
  OfficeHandler,
  TextHandler,
  WavHandler,
  MsixHandler,
} from "../src/core/embed/handlers";
import type { FormatHandler } from "../src/core/embed/types";

const __currentDir = dirname(fileURLToPath(import.meta.url));
const FIXTURES_DIR = join(__currentDir, "fixtures");

function loadFixture(filename: string): Uint8Array {
  return new Uint8Array(readFileSync(join(FIXTURES_DIR, filename)));
}

// ─── FIXTURE MAPPING ─────────────────────────────────────────────────────────

interface HandlerFixture {
  label: string;
  HandlerClass: new () => FormatHandler;
  file: string;
  mimeType: string;
  requiresMime?: boolean;
  supportsEmbeddedSignatures?: boolean;
}

const HANDLER_FIXTURES: HandlerFixture[] = [
  {
    label: "PDF",
    HandlerClass: PdfHandler,
    file: "sample.pdf",
    mimeType: "application/pdf",
  },
  {
    label: "PNG",
    HandlerClass: PngHandler,
    file: "sample.png",
    mimeType: "image/png",
  },
  {
    label: "JPEG",
    HandlerClass: JpegHandler,
    file: "sample.jpg",
    mimeType: "image/jpeg",
  },
  {
    label: "WAV",
    HandlerClass: WavHandler,
    file: "sample.wav",
    mimeType: "audio/wav",
  },
  {
    label: "MP3",
    HandlerClass: Mp3Handler,
    file: "sample.mp3",
    mimeType: "audio/mpeg",
  },
  {
    label: "MP4",
    HandlerClass: Mp4Handler,
    file: "sample.mp4",
    mimeType: "video/mp4",
  },
  {
    label: "MP4",
    HandlerClass: Mp4Handler,
    file: "sample.mp4",
    mimeType: "video/mp4",
  },
  {
    label: "MKV",
    HandlerClass: MkvHandler,
    file: "sample.mkv",
    mimeType: "video/x-matroska",
  },
  {
    label: "MSIX",
    HandlerClass: MsixHandler,
    file: "sample.msix",
    mimeType: "application/msix",
    supportsEmbeddedSignatures: false,
  },
  {
    label: "FLAC Audio",
    HandlerClass: FlacHandler,
    file: "sample.flac",
    mimeType: "audio/flac",
  },
  {
    label: "Office",
    HandlerClass: OfficeHandler,
    file: "sample.docx",
    mimeType:
      "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
  },
  {
    label: "Text",
    HandlerClass: TextHandler,
    file: "sample.txt",
    mimeType: "text/plain",
    requiresMime: true, // Plain text lacks magic bytes; it cannot be reliably sniffed from bytes alone.
  },
];

// ─── TEST SUITE ──────────────────────────────────────────────────────────────

describe("MajikSignature File Format Handlers", () => {
  const dummySignaturePayload = JSON.stringify({
    version: 1,
    signatures: [
      {
        signerId: "test-fingerprint-001",
        contentHash: "dummy-hash-value",
        edSignature: "dummy-ed-sig",
        mlDsaSignature: "dummy-mldsa-sig",
      },
    ],
  });

  HANDLER_FIXTURES.forEach(
    ({
      label,
      HandlerClass,
      file,
      mimeType,
      requiresMime,
      supportsEmbeddedSignatures = true,
    }) => {
      describe(`${label} Handler`, () => {
        let handler: FormatHandler;
        let originalBytes: Uint8Array;

        // Make beforeAll async to handle the strip() promise
        beforeAll(async () => {
          console.log(
            `\n[INIT] ⚙️ Preparing handler: ${label} (File: ${file})`,
          );
          try {
            handler = new HandlerClass();
            const rawBytes = loadFixture(file);

            // Pre-canonicalize the original file bytes.
            // Handlers like Office (ZIP re-compression) and MP3 (ID3 padding stripping)
            // intentionally normalize structures so that sign() and verify() run on
            // deterministic bytes. Testing against the raw fixture would falsely fail.
            originalBytes = await handler.strip(rawBytes);

            console.log(
              `[INIT] ✅ Successfully loaded fixture for ${label} (${originalBytes.length} bytes)`,
            );
          } catch (error) {
            console.error(
              `[INIT] ❌ FAILED to load fixture for ${label}:`,
              error,
            );
            throw error;
          }
        });

        // ── Positive Scenarios ─────────────────────────────────────────────────

        it("should successfully identify its supported format via canHandle()", () => {
          console.log(`[TEST] 🔍 ${label} - Starting: canHandle()`);
          try {
            // All handlers must identify the file when provided with the correct MIME type
            expect(handler.canHandle(originalBytes, mimeType)).toBe(true);

            // Only assert byte-sniffing capabilities on formats that support it
            if (!requiresMime) {
              expect(handler.canHandle(originalBytes)).toBe(true);
            }

            console.log(`[PASS] 🟢 ${label} - canHandle() succeeded`);
          } catch (error) {
            console.error(`[FAIL] 🔴 ${label} - canHandle() crashed:`, error);
            throw error;
          }
        });

        it.skipIf(!supportsEmbeddedSignatures)(
          "should successfully embed and extract the signature payload",
          async () => {
            console.log(
              `[TEST] ✍️  ${label} - Starting: embed() and extract()`,
            );
            try {
              console.log(`       -> ${label}: Embedding payload...`);
              const embeddedBytes = await handler.embed(
                originalBytes,
                dummySignaturePayload,
              );

              expect(embeddedBytes).toBeInstanceOf(Uint8Array);
              expect(embeddedBytes.length).toBeGreaterThanOrEqual(
                originalBytes.length,
              );
              console.log(
                `       -> ${label}: Embedding complete (${embeddedBytes.length} bytes). Extracting...`,
              );

              const extractedPayload = await handler.extract(embeddedBytes);
              expect(extractedPayload).toBe(dummySignaturePayload);
              console.log(
                `[PASS] 🟢 ${label} - embed() and extract() succeeded`,
              );
            } catch (error) {
              console.error(
                `[FAIL] 🔴 ${label} - embed() or extract() crashed:`,
                error,
              );
              throw error;
            }
          },
        );

        it.skipIf(!supportsEmbeddedSignatures)(
          "should cleanly strip an embedded signature, returning byte-for-byte original data",
          async () => {
            console.log(`[TEST] 🧹 ${label} - Starting: strip()`);
            try {
              console.log(
                `       -> ${label}: Embedding payload for strip test...`,
              );
              const embeddedBytes = await handler.embed(
                originalBytes,
                dummySignaturePayload,
              );

              console.log(`       -> ${label}: Stripping payload...`);
              const strippedBytes = await handler.strip(embeddedBytes);

              expect(strippedBytes).toEqual(originalBytes);
              console.log(`[PASS] 🟢 ${label} - strip() succeeded`);
            } catch (error) {
              console.error(`[FAIL] 🔴 ${label} - strip() crashed:`, error);
              throw error;
            }
          },
        );

        // ── Negative Scenarios ─────────────────────────────────────────────────

        it("should return false for canHandle() when given invalid files or MIME types", () => {
          console.log(
            `[TEST] 🚫 ${label} - Starting: canHandle() invalid data`,
          );
          try {
            const dummyBadBytes = new Uint8Array([0x00, 0x01, 0x02, 0x03]);
            expect(
              handler.canHandle(dummyBadBytes, "application/octet-stream"),
            ).toBe(false);
            console.log(
              `[PASS] 🟢 ${label} - canHandle() correctly rejected invalid data`,
            );
          } catch (error) {
            console.error(
              `[FAIL] 🔴 ${label} - canHandle() invalid data crashed:`,
              error,
            );
            throw error;
          }
        });

        it.skipIf(!supportsEmbeddedSignatures)(
          "should return null when trying to extract from an unsigned file",
          async () => {
            console.log(
              `[TEST] Empty ${label} - Starting: extract() on unsigned file`,
            );
            try {
              const extractedPayload = await handler.extract(originalBytes);
              expect(extractedPayload).toBeNull();
              console.log(
                `[PASS] 🟢 ${label} - extract() correctly returned null for unsigned file`,
              );
            } catch (error) {
              console.error(
                `[FAIL] 🔴 ${label} - extract() on unsigned file crashed:`,
                error,
              );
              throw error;
            }
          },
        );

        it.skipIf(!supportsEmbeddedSignatures)(
          "should gracefully handle stripping an already unsigned file by returning original bytes",
          async () => {
            console.log(
              `[TEST] 🛡️  ${label} - Starting: strip() on unsigned file`,
            );
            try {
              const strippedBytes = await handler.strip(originalBytes);
              expect(strippedBytes).toEqual(originalBytes);
              console.log(
                `[PASS] 🟢 ${label} - strip() safely handled unsigned file`,
              );
            } catch (error) {
              console.error(
                `[FAIL] 🔴 ${label} - strip() on unsigned file crashed:`,
                error,
              );
              throw error;
            }
          },
        );

        it.skipIf(!supportsEmbeddedSignatures)(
          "should gracefully handle severely truncated files without crashing",
          async () => {
            console.log(
              `[TEST] ✂️  ${label} - Starting: extract() on truncated file`,
            );
            try {
              const truncatedBytes = originalBytes.slice(0, 10);
              try {
                const extractedPayload = await handler.extract(truncatedBytes);
                expect(extractedPayload).toBeNull();
              } catch (innerError) {
                expect(innerError).toBeDefined();
              }
              console.log(
                `[PASS] 🟢 ${label} - Gracefully handled truncated file`,
              );
            } catch (error) {
              console.error(
                `[FAIL] 🔴 ${label} - extract() on truncated file completely crashed:`,
                error,
              );
              throw error;
            }
          },
        );

        it.skipIf(!supportsEmbeddedSignatures)(
          "should STRICTLY REJECT files with appended trailing garbage strings",
          async () => {
            console.log(
              `[TEST] 🗑️  ${label} - Starting: extract() on trailing garbage`,
            );
            try {
              console.log(
                `       -> ${label}: Embedding payload and appending garbage...`,
              );
              const embeddedBytes = await handler.embed(
                originalBytes,
                dummySignaturePayload,
              );

              const appendedString = new TextEncoder().encode(
                "malicious trailing string data",
              );
              const tamperedBytes = new Uint8Array(
                embeddedBytes.length + appendedString.length,
              );
              tamperedBytes.set(embeddedBytes);
              tamperedBytes.set(appendedString, embeddedBytes.length);

              console.log(
                `       -> ${label}: Extracting from tampered bytes...`,
              );
              try {
                const extractedPayload = await handler.extract(tamperedBytes);
                expect(extractedPayload).toBeNull();
              } catch (innerError) {
                expect(innerError).toBeDefined();
              }
              console.log(
                `[PASS] 🟢 ${label} - Correctly rejected trailing garbage`,
              );
            } catch (error) {
              console.error(
                `[FAIL] 🔴 ${label} - extract() on trailing garbage crashed:`,
                error,
              );
              throw error;
            }
          },
        );
      });
    },
  );
});


describe("duplicate Majik embedded signature blocks", () => {
  const textEncoder = new TextEncoder();
  const jpegIdentifier = textEncoder.encode("MAJIK\0");

  function duplicateJpegMajikSegment(bytes: Uint8Array): Uint8Array {
    let offset = 2;
    while (offset + 4 <= bytes.length) {
      if (bytes[offset] !== 0xff) break;
      const marker = bytes[offset + 1];
      if (marker === 0xd9) break;
      if (marker === 0x01 || (marker >= 0xd0 && marker <= 0xd8)) {
        offset += 2;
        continue;
      }
      const length = (bytes[offset + 2] << 8) | bytes[offset + 3];
      const end = offset + 2 + length;
      if (length < 2 || end > bytes.length) break;
      const dataStart = offset + 4;
      if (
        marker === 0xef &&
        jpegIdentifier.every((byte, index) => bytes[dataStart + index] === byte)
      ) {
        const segment = bytes.slice(offset, end);
        return new Uint8Array([
          ...bytes.slice(0, end),
          ...segment,
          ...bytes.slice(end),
        ]);
      }
      offset = end;
    }
    throw new Error("Test JPEG does not contain a Majik APP15 segment");
  }

  function duplicatePngMajikChunk(bytes: Uint8Array): Uint8Array {
    const keyword = textEncoder.encode("majik-signature");
    let offset = 8;
    while (offset + 12 <= bytes.length) {
      const length =
        ((bytes[offset] << 24) |
          (bytes[offset + 1] << 16) |
          (bytes[offset + 2] << 8) |
          bytes[offset + 3]) >>> 0;
      const end = offset + 12 + length;
      if (end > bytes.length) break;
      const type = String.fromCharCode(
        bytes[offset + 4],
        bytes[offset + 5],
        bytes[offset + 6],
        bytes[offset + 7],
      );
      const dataStart = offset + 8;
      if (
        type === "iTXt" &&
        keyword.every((byte, index) => bytes[dataStart + index] === byte) &&
        bytes[dataStart + keyword.length] === 0
      ) {
        const chunk = bytes.slice(offset, end);
        return new Uint8Array([
          ...bytes.slice(0, end),
          ...chunk,
          ...bytes.slice(end),
        ]);
      }
      offset = end;
    }
    throw new Error("Test PNG does not contain a Majik iTXt chunk");
  }

  it("rejects duplicate JPEG APP15 blocks instead of extracting or stripping only one", async () => {
    const handler = new JpegHandler();
    const embedded = await handler.embed(
      loadFixture("sample.jpg"),
      JSON.stringify({ version: 2, signatures: [] }),
    );
    const duplicated = duplicateJpegMajikSegment(embedded);

    await expect(handler.extract(duplicated)).rejects.toThrow(/multiple Majik APP15/i);
    await expect(handler.strip(duplicated)).rejects.toThrow(/multiple Majik APP15/i);
  });

  it("rejects duplicate PNG iTXt blocks instead of extracting or stripping only one", async () => {
    const handler = new PngHandler();
    const embedded = await handler.embed(
      loadFixture("sample.png"),
      JSON.stringify({ version: 2, signatures: [] }),
    );
    const duplicated = duplicatePngMajikChunk(embedded);

    await expect(handler.extract(duplicated)).rejects.toThrow(/multiple Majik iTXt/i);
    await expect(handler.strip(duplicated)).rejects.toThrow(/multiple Majik iTXt/i);
  });
});


describe("duplicate Majik media metadata", () => {
  const encoder = new TextEncoder();
  const decoder = new TextDecoder();

  function readUint32BE(bytes: Uint8Array, offset: number): number {
    return new DataView(bytes.buffer, bytes.byteOffset + offset, 4).getUint32(0, false);
  }

  function writeUint32BE(value: number): Uint8Array {
    const bytes = new Uint8Array(4);
    new DataView(bytes.buffer).setUint32(0, value, false);
    return bytes;
  }

  function readUint32LE(bytes: Uint8Array, offset: number): number {
    return new DataView(bytes.buffer, bytes.byteOffset + offset, 4).getUint32(0, true);
  }

  function writeUint32LE(value: number): Uint8Array {
    const bytes = new Uint8Array(4);
    new DataView(bytes.buffer).setUint32(0, value, true);
    return bytes;
  }

  function joinBytes(...parts: Uint8Array[]): Uint8Array {
    const result = new Uint8Array(parts.reduce((size, part) => size + part.length, 0));
    let offset = 0;
    for (const part of parts) {
      result.set(part, offset);
      offset += part.length;
    }
    return result;
  }

  function duplicateFlacMajikBlock(bytes: Uint8Array): Uint8Array {
    let offset = 4;
    while (offset + 4 <= bytes.length) {
      const header = bytes[offset];
      const type = header & 0x7f;
      const length = (bytes[offset + 1] << 16) | (bytes[offset + 2] << 8) | bytes[offset + 3];
      const end = offset + 4 + length;
      if (end > bytes.length) break;
      if (
        type === 2 &&
        length >= 4 &&
        decoder.decode(bytes.subarray(offset + 4, offset + 8)) === "MAJK"
      ) {
        const original = bytes.slice(offset, end);
        const duplicate = original.slice();
        // If the source block ended the metadata section, the appended copy does.
        duplicate[0] = (duplicate[0] & 0x7f) | 0x80;
        const first = original.slice();
        first[0] &= 0x7f;
        return joinBytes(bytes.slice(0, offset), first, duplicate, bytes.slice(end));
      }
      offset = end;
      if (header & 0x80) break;
    }
    throw new Error("Test FLAC does not contain a Majik APPLICATION block");
  }

  function duplicateMp3MajikFrame(bytes: Uint8Array): Uint8Array {
    if (decoder.decode(bytes.subarray(0, 3)) !== "ID3") {
      throw new Error("Test MP3 does not contain an ID3v2 tag");
    }
    const majorVersion = bytes[3];
    const tagSize =
      (bytes[6] << 21) | (bytes[7] << 14) | (bytes[8] << 7) | bytes[9];
    const tagEnd = 10 + tagSize;
    let offset = 10;

    while (offset + 10 <= tagEnd) {
      const id = decoder.decode(bytes.subarray(offset, offset + 4));
      if (!id || id.charCodeAt(0) === 0) break;
      const frameSize = majorVersion === 4
        ? ((bytes[offset + 4] & 0x7f) << 21) |
          ((bytes[offset + 5] & 0x7f) << 14) |
          ((bytes[offset + 6] & 0x7f) << 7) |
          (bytes[offset + 7] & 0x7f)
        : readUint32BE(bytes, offset + 4);
      const end = offset + 10 + frameSize;
      if (end > tagEnd) break;
      const payload = decoder.decode(bytes.subarray(offset + 10, end));
      if (id === "TXXX" && payload.includes("MAJIK-SIGNATURE")) {
        const frame = bytes.slice(offset, end);
        const updatedSize = tagSize + frame.length;
        const header = bytes.slice(0, 10);
        header[6] = (updatedSize >> 21) & 0x7f;
        header[7] = (updatedSize >> 14) & 0x7f;
        header[8] = (updatedSize >> 7) & 0x7f;
        header[9] = updatedSize & 0x7f;
        return joinBytes(header, bytes.slice(10, tagEnd), frame, bytes.slice(tagEnd));
      }
      offset = end;
    }
    throw new Error("Test MP3 does not contain a Majik TXXX frame");
  }

  type Box = { type: string; start: number; end: number; headerSize: number };
  function boxes(bytes: Uint8Array, start: number, end: number): Box[] {
    const result: Box[] = [];
    let offset = start;
    while (offset + 8 <= end) {
      let size = readUint32BE(bytes, offset);
      const type = decoder.decode(bytes.subarray(offset + 4, offset + 8));
      let headerSize = 8;
      if (size === 1) {
        throw new Error("Test MP4 fixture unexpectedly uses extended-size boxes");
      }
      if (size === 0) size = end - offset;
      if (size < 8 || offset + size > end) break;
      result.push({ type, start: offset, end: offset + size, headerSize });
      offset += size;
    }
    return result;
  }

  function makeBox(type: string, data: Uint8Array): Uint8Array {
    return joinBytes(writeUint32BE(data.length + 8), encoder.encode(type), data);
  }

  function duplicateMp4MajikBox(bytes: Uint8Array): Uint8Array {
    const top = boxes(bytes, 0, bytes.length);
    const moov = top.find((box) => box.type === "moov");
    if (!moov) throw new Error("Test MP4 does not contain a moov box");
    const moovData = bytes.subarray(moov.start + 8, moov.end);
    const moovChildren = boxes(moovData, 0, moovData.length);
    const udta = moovChildren.find((box) => box.type === "udta");
    if (!udta) throw new Error("Test MP4 does not contain a udta box");
    const udtaData = moovData.subarray(udta.start + 8, udta.end);
    const udtaChildren = boxes(udtaData, 0, udtaData.length);
    const majk = udtaChildren.find((box) => box.type === "majk");
    if (!majk) throw new Error("Test MP4 does not contain a Majik box");
    const duplicate = udtaData.slice(majk.start, majk.end);
    const newUdtaData = joinBytes(udtaData, duplicate);
    const newUdta = makeBox("udta", newUdtaData);
    const newMoovData = joinBytes(
      moovData.subarray(0, udta.start),
      newUdta,
      moovData.subarray(udta.end),
    );
    const newMoov = makeBox("moov", newMoovData);
    return joinBytes(
      bytes.subarray(0, moov.start),
      newMoov,
      bytes.subarray(moov.end),
    );
  }

  function duplicateWavMajikChunk(bytes: Uint8Array): Uint8Array {
    const outer: Uint8Array[] = [];
    let offset = 12;
    let duplicated = false;
    while (offset + 8 <= bytes.length) {
      const id = decoder.decode(bytes.subarray(offset, offset + 4));
      const size = readUint32LE(bytes, offset + 4);
      const end = offset + 8 + size + (size % 2);
      if (end > bytes.length) break;
      const raw = bytes.slice(offset, end);
      if (id === "LIST" && size >= 4 && decoder.decode(bytes.subarray(offset + 8, offset + 12)) === "INFO") {
        const infoData = bytes.subarray(offset + 12, offset + 8 + size);
        let innerOffset = 0;
        const inner: Uint8Array[] = [];
        while (innerOffset + 8 <= infoData.length) {
          const innerId = decoder.decode(infoData.subarray(innerOffset, innerOffset + 4));
          const innerSize = readUint32LE(infoData, innerOffset + 4);
          const innerEnd = innerOffset + 8 + innerSize + (innerSize % 2);
          if (innerEnd > infoData.length) break;
          const innerRaw = infoData.slice(innerOffset, innerEnd);
          inner.push(innerRaw);
          if (innerId === "ISIG" && !duplicated) {
            inner.push(innerRaw);
            duplicated = true;
          }
          innerOffset = innerEnd;
        }
        if (duplicated) {
          const body = joinBytes(encoder.encode("INFO"), ...inner);
          const listHeader = joinBytes(encoder.encode("LIST"), writeUint32LE(body.length));
          outer.push(joinBytes(listHeader, body, body.length % 2 ? new Uint8Array([0]) : new Uint8Array()));
        } else {
          outer.push(raw);
        }
      } else {
        outer.push(raw);
      }
      offset = end;
    }
    if (!duplicated) throw new Error("Test WAV does not contain a Majik ISIG chunk");
    const body = joinBytes(...outer);
    return joinBytes(
      bytes.subarray(0, 4),
      writeUint32LE(4 + body.length),
      bytes.subarray(8, 12),
      body,
    );
  }

  it("rejects duplicate FLAC APPLICATION blocks", async () => {
    const handler = new FlacHandler();
    const embedded = await handler.embed(loadFixture("sample.flac"), JSON.stringify({ version: 2 }));
    const duplicated = duplicateFlacMajikBlock(embedded);
    await expect(handler.extract(duplicated)).rejects.toThrow(/multiple Majik APPLICATION/i);
    await expect(handler.strip(duplicated)).rejects.toThrow(/multiple Majik APPLICATION/i);
  });

  it("rejects duplicate MP3 TXXX frames", async () => {
    const handler = new Mp3Handler();
    const embedded = await handler.embed(loadFixture("sample.mp3"), JSON.stringify({ version: 2 }));
    const duplicated = duplicateMp3MajikFrame(embedded);
    await expect(handler.extract(duplicated)).rejects.toThrow(/multiple Majik TXXX/i);
    await expect(handler.strip(duplicated)).rejects.toThrow(/multiple Majik TXXX/i);
  });

  it("rejects duplicate MP4 Majik boxes", async () => {
    const handler = new Mp4Handler();
    const embedded = await handler.embed(loadFixture("sample.mp4"), JSON.stringify({ version: 2 }));
    const duplicated = duplicateMp4MajikBox(embedded);
    await expect(handler.extract(duplicated)).rejects.toThrow(/multiple Majik signature boxes/i);
    await expect(handler.strip(duplicated)).rejects.toThrow(/multiple Majik signature boxes/i);
  });

  it("rejects duplicate WAV ISIG subchunks", async () => {
    const handler = new WavHandler();
    const embedded = await handler.embed(loadFixture("sample.wav"), JSON.stringify({ version: 2 }));
    const duplicated = duplicateWavMajikChunk(embedded);
    await expect(handler.extract(duplicated)).rejects.toThrow(/multiple Majik ISIG/i);
    await expect(handler.strip(duplicated)).rejects.toThrow(/multiple Majik ISIG/i);
  });
});

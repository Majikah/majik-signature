import { beforeAll, describe, expect, it } from "vitest";
import { KeyId, type MajikKey } from "@majikah/majik-key";
import { HASH_ALGORITHM_ID, MajikHash } from "../src/core/hash/index.js";
import { MajikSignatureBatchV3 } from "../src/protocol/v3/batch.js";
import { MajikSignature } from "../src/majik-signature.js";
import { MajikSignatureRecordV3 } from "../src/protocol/v3/signature.js";
import type { ExpectedSignerV3 } from "../src/protocol/v3/types.js";
import { getTestKey } from "./helpers/crypto.js";

const STAMP = "2026-12-31T12:00:00.000Z";
const ALGORITHMS = [KeyId.ED25519, KeyId.ML_DSA_87] as const;

function expectedSigner(key: MajikKey): ExpectedSignerV3 {
  return MajikSignatureRecordV3.expectedSignerFromKey(key, ALGORITHMS);
}

describe("Majik Signature V3 batch", () => {
  let signer: MajikKey;
  let expected: ExpectedSignerV3;

  beforeAll(async () => {
    signer = await getTestKey();
    expected = expectedSigner(signer);
  }, 120000);

  it("signs files into separate V3 envelopes and authenticates their manifest", async () => {
    const first = new Blob(["batch file one"], { type: "text/plain" });
    const second = new Blob(["batch file two"], { type: "text/plain" });
    const signed = await MajikSignatureBatchV3.signMap([
      { path: "documents/one.txt", file: first },
      { path: "documents/two.txt", file: second },
    ], signer, {
      fileOptions: {
        hashAlgorithm: HASH_ALGORITHM_ID.SHA3_256,
      },
      manifestOptions: {
        createdAt: STAMP,
        timestamp: STAMP,
      },
    });
    expect(signed.manifest.version).toBe(3);
    expect(signed.manifest.size).toBe(2);
    expect(signed.files).toHaveLength(2);
    expect(signed.files.every((file) => file.signed.envelope.version === 3)).toBe(true);

    const verified = await MajikSignatureBatchV3.verifyMap(
      signed.manifest,
      [
        { path: "documents/one.txt", file: first },
        { path: "documents/two.txt", file: second },
      ],
      {
        expectedSigners: [expected],
        requireTrustedSigners: true,
        now: new Date(STAMP),
      },
    );
    expect(verified.valid).toBe(true);
    expect(verified.verifiedCount).toBe(2);
    expect(verified.failedCount).toBe(0);
  });

  it("rejects changed file bytes and missing manifest paths", async () => {
    const file = new Blob(["original batch bytes"], { type: "text/plain" });
    const signed = await MajikSignatureBatchV3.signMap([
      { path: "docs/original.txt", file },
    ], signer, {
      manifestOptions: { createdAt: STAMP, timestamp: STAMP },
    });
    const changed = new Blob(["changed batch bytes"], { type: "text/plain" });
    const result = await MajikSignatureBatchV3.verifyMap(
      signed.manifest,
      [
        { path: "docs/original.txt", file: changed },
        { path: "docs/missing.txt", file },
      ],
      { expectedSigners: [expected], now: new Date(STAMP) },
    );
    expect(result.valid).toBe(false);
    expect(result.failedCount).toBe(2);
    expect(result.files[0]?.valid).toBe(false);
    expect(result.files[1]?.status).toBe("not_found");
  });

  it("reports a changed file as tampered without also calling its manifest path missing", async () => {
    const original = new Blob(["original content"], { type: "text/plain" });
    const signed = await MajikSignature.signBatchDetached([
      { path: "tamper/original.txt", file: original },
    ], signer, {
      fileOptions: { timestamp: STAMP },
      manifestOptions: { createdAt: STAMP, timestamp: STAMP },
    });
    const changed = new Blob(["modified content"], { type: "text/plain" });

    const buffered = await MajikSignature.verifyFilesFromMjksMap(
      signed.manifest,
      [{ path: "tamper/original.txt", file: changed }],
      { expectedSigners: [expected], now: new Date(STAMP) },
    );
    expect(buffered.valid).toBe(false);
    expect(buffered.failedCount).toBe(1);
    expect(buffered.missing).toEqual([]);
    expect(buffered.files[0]?.status).toBe("path_tampered");

    const changedBytes = new TextEncoder().encode("modified content");
    const stream = async function* () {
      yield changedBytes;
    };
    const streamed = await MajikSignature.verifyFilesFromMjksMapStream(
      signed.manifest,
      [{ path: "tamper/original.txt", source: stream(), totalBytes: changedBytes.byteLength }],
      { expectedSigners: [expected], now: new Date(STAMP) },
    );
    expect(streamed.valid).toBe(false);
    expect(streamed.failedCount).toBe(1);
    expect(streamed.missing).toEqual([]);
    expect(streamed.files[0]?.status).toBe("path_tampered");
  });

  it("routes root buffered and streaming batch methods through V3", async () => {
    const first = new Blob(["root facade buffered one"], { type: "text/plain" });
    const second = new Blob(["root facade buffered two"], { type: "text/plain" });
    const buffered = await MajikSignature.signBatchDetached([
      { path: "root/one.txt", file: first },
      { path: "root/two.txt", file: second },
    ], signer, {
      fileOptions: { timestamp: STAMP },
      manifestOptions: { createdAt: STAMP, timestamp: STAMP },
    });
    expect(buffered.manifest.version).toBe(3);
    const bufferedVerification = await MajikSignature.verifyFilesFromMjksMap(
      buffered.manifest,
      [
        { path: "root/one.txt", file: first },
        { path: "root/two.txt", file: second },
      ],
      { expectedSigners: [expected], requireTrustedSigners: true, now: new Date(STAMP) },
    );
    expect(bufferedVerification.valid).toBe(true);
    expect(MajikSignature.summarizeBatchVerification(bufferedVerification.files).allValid).toBe(true);

    const streamBytes = new TextEncoder().encode("root facade streamed content");
    const source = async function* () {
      yield streamBytes.subarray(0, 8);
      yield streamBytes.subarray(8);
    };
    const streamed = await MajikSignature.signBatchDetachedStream([
      { path: "root/stream.txt", source: source(), totalBytes: streamBytes.byteLength, mimeType: "text/plain" },
    ], signer, {
      fileOptions: { timestamp: STAMP },
      manifestOptions: { createdAt: STAMP, timestamp: STAMP },
    });
    expect(streamed.manifest.version).toBe(3);
    expect(streamed.files[0]?.mjksig).toBeInstanceOf(Blob);

    const verifySource = async function* () {
      yield streamBytes.subarray(0, 5);
      yield streamBytes.subarray(5);
    };
    const streamedVerification = await MajikSignature.verifyFilesFromMjksMapStream(
      streamed.manifest,
      [{ path: "root/stream.txt", source: verifySource(), totalBytes: streamBytes.byteLength }],
      { expectedSigners: [expected], requireTrustedSigners: true, now: new Date(STAMP) },
    );
    expect(streamedVerification.valid).toBe(true);
    expect(streamedVerification.verifiedCount).toBe(1);

    const keyPinned = await MajikSignature.verifyFilesFromMjksMapWithKey(
      buffered.manifest,
      [
        { path: "root/one.txt", file: first },
        { path: "root/two.txt", file: second },
      ],
      signer,
      { now: new Date(STAMP) },
    );
    expect(keyPinned.valid).toBe(true);
  });

  it("rejects a supplied MajikKey that is not a signer in the root or file envelopes", async () => {
    const wrongKey = await getTestKey();
    const file = new Blob(["key-pinned V3 batch"], { type: "text/plain" });
    const signed = await MajikSignature.signBatchDetached([
      { path: "keys/pinned.txt", file },
    ], signer, {
      fileOptions: { timestamp: STAMP },
      manifestOptions: { createdAt: STAMP, timestamp: STAMP },
    });

    const result = await MajikSignature.verifyFilesFromMjksMapWithKey(
      signed.manifest,
      [{ path: "keys/pinned.txt", file }],
      wrongKey,
      { now: new Date(STAMP) },
    );

    expect(result.valid).toBe(false);
    expect(result.manifestVerification.valid).toBe(false);
    expect(result.manifestVerification.reason).toMatch(/expected V3 signer/i);
    expect(result.files[0]?.valid).toBe(false);
    expect(result.files[0]?.reason).toMatch(/expected V3 signer/i);
  });

  it("uses format-aware unsigned bytes for previously embedded V3 file metadata", async () => {
    const source = new Blob(["pre-existing embedded signature"], { type: "text/plain" });
    const previouslySigned = await MajikSignature.signFile(source, signer, { timestamp: STAMP });
    const batch = await MajikSignature.signBatchDetached([
      { path: "documents/already-signed.txt", file: previouslySigned.blob },
    ], signer, {
      fileOptions: { timestamp: STAMP },
      manifestOptions: { createdAt: STAMP, timestamp: STAMP },
    });
    const verification = await MajikSignature.verifyFilesFromMjksMap(
      batch.manifest,
      [{ path: "documents/already-signed.txt", file: previouslySigned.blob }],
      { expectedSigners: [expected], requireTrustedSigners: true, now: new Date(STAMP) },
    );
    expect(verification.valid).toBe(true);
    expect(verification.files[0]?.status).toBe("path_match");
  });

  it("rejects truncated V3 batch streams and duplicate normalized paths", async () => {
    const bytes = new TextEncoder().encode("declared longer than source");
    const truncated = async function* () {
      yield bytes.subarray(0, 4);
    };
    await expect(MajikSignature.signBatchDetachedStream([
      { path: "stream/truncated.txt", source: truncated(), totalBytes: bytes.byteLength },
    ], signer, {
      fileOptions: { timestamp: STAMP },
      manifestOptions: { createdAt: STAMP, timestamp: STAMP },
    })).rejects.toThrow(/length|totalBytes/i);

    await expect(MajikSignature.signBatchDetached([
      { path: "same\\path.txt", file: new Blob(["a"]) },
      { path: "same/path.txt", file: new Blob(["b"]) },
    ], signer)).rejects.toThrow(/duplicate normalized path/i);
  });
});

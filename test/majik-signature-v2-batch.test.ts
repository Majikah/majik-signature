import { beforeAll, describe, expect, it } from "vitest";
import { KeyId, type MajikKey } from "@majikah/majik-key";
import { getTestKey } from "./helpers/crypto.js";
import { MajikSignature } from "../src/majik-signature.js";
import { MajikSignature as MajikSignaturePublic } from "../src/index.js";
import { HASH_ALGORITHM_ID } from "../src/core/hash/index.js";

describe("V2 detached batch compatibility", () => {
  let key: MajikKey;
  let secondKey: MajikKey;

  beforeAll(async () => {
    [key, secondKey] = await Promise.all([getTestKey(), getTestKey()]);
  }, 120000);

  it("signs a buffered batch into a V2 MJKSMAP and verifies every file", async () => {
    const files = [
      { path: "docs/one.txt", blob: new Blob(["first batch file"], { type: "text/plain" }) },
      { path: "assets/two.bin", blob: new Blob([new Uint8Array([1, 2, 3, 4])], { type: "application/octet-stream" }) },
    ];
    const signed = await MajikSignature.signBatchDetached(files, key, {
      hashAlgorithm: HASH_ALGORITHM_ID.SHA3_512,
    });

    expect(signed.mode).toBe("map");
    if (signed.mode !== "map") throw new Error("Expected map mode");
    expect(signed.map.version).toBe(2);
    expect(signed.map.size).toBe(2);
    expect(signed.mapBlob.type).toBe("application/vnd.majikah.mjksmap");
    expect(signed.map.entries[0].contentHash.alg).toBe(HASH_ALGORITHM_ID.SHA3_512);
    expect(signed.map.entries[0].envelope.version).toBe(2);
    expect(signed.map.entries[0].envelope.signatures[0].payloadVersion).toBe(2);

    const verification = await MajikSignature.verifyFilesFromMjksMap(
      signed.map,
      files,
      {
        expectedSigners: [MajikSignature.expectedSignerFromKey(key)],
        allowEmbeddedSigners: false,
      },
    );
    expect(verification.map((entry) => entry.status)).toEqual(["verified", "verified"]);
    expect(MajikSignature.summarizeBatchVerification(verification)).toEqual({
      total: 2,
      verified: 2,
      invalid: 0,
      tampered: 0,
      notInMap: 0,
      allValid: true,
    });
  });

  it("supports separate MJKSIG outputs and trusted detached verification", async () => {
    const file = new Blob(["separate mode"], { type: "text/plain" });
    const signed = await MajikSignature.signBatchDetached(
      [{ path: "separate.txt", blob: file }],
      key,
      { mode: "separate" },
    );
    expect(signed.mode).toBe("separate");
    if (signed.mode !== "separate") throw new Error("Expected separate mode");
    expect(signed.signatures).toHaveLength(1);
    expect(signed.signatures[0].blob.type).toBe("application/vnd.majikah.mjksig");

    const verification = await MajikSignature.verifyFileDetached(
      file,
      signed.signatures[0].blob,
      { expectedSigners: [MajikSignature.expectedSignerFromKey(key)] },
    );
    expect(verification.valid).toBe(true);
  });

  it("exposes detached file and buffered/streaming batch operations through the package root facade", async () => {
    expect(MajikSignaturePublic.currentProtocolVersion).toBe(2);
    expect(MajikSignaturePublic.v2.version).toBe(2);

    const original = new Blob(["package-root detached signing"], { type: "text/plain" });
    const detached = await MajikSignaturePublic.signFileDetached(original, key);
    expect(detached.mjksig.type).toBe("application/vnd.majikah.mjksig");
    const detachedVerification = await MajikSignaturePublic.verifyFileDetached(
      detached.blob,
      detached.mjksig,
      { expectedSigners: [MajikSignaturePublic.expectedSignerFromKey(key)] },
    );
    expect(detachedVerification.valid).toBe(true);

    const files = [
      { path: "root/buffered.txt", blob: new Blob(["root facade buffered batch"]) },
    ];
    const signed = await MajikSignaturePublic.signBatchDetached(files, key);
    expect(signed.mode).toBe("map");
    if (signed.mode !== "map") throw new Error("Expected map mode");
    const verified = await MajikSignaturePublic.verifyFilesFromMjksMap(signed.map, files, {
      expectedSigners: [MajikSignaturePublic.expectedSignerFromKey(key)],
    });
    expect(verified.map((entry) => entry.status)).toEqual(["verified"]);

    const streamBytes = new TextEncoder().encode("root facade streaming batch");
    const makeSource = () => (async function* () {
      yield streamBytes;
    })();
    const streamed = await MajikSignaturePublic.signBatchDetachedStream(
      [{
        path: "root/streamed.txt",
        source: makeSource(),
        totalBytes: streamBytes.byteLength,
      }],
      key,
    );
    expect(streamed.mode).toBe("map");
    if (streamed.mode !== "map") throw new Error("Expected map mode");
    const streamVerified = await MajikSignaturePublic.verifyFilesFromMjksMapStream(
      streamed.map,
      [{
        path: "root/streamed.txt",
        source: makeSource(),
        totalBytes: streamBytes.byteLength,
      }],
      { expectedSigners: [MajikSignaturePublic.expectedSignerFromKey(key)] },
    );
    expect(streamVerified.map((entry) => entry.status)).toEqual(["verified"]);
  });

  it("preserves path-first tamper detection and content-hash relocation", async () => {
    const original = new Blob(["unchanged content"], { type: "text/plain" });
    const signed = await MajikSignature.signBatchDetached(
      [{ path: "original/name.txt", blob: original }],
      key,
    );
    if (signed.mode !== "map") throw new Error("Expected map mode");

    const relocated = await MajikSignature.verifyFilesFromMjksMap(
      signed.map,
      [{ path: "moved/renamed.txt", blob: original }],
      {
        expectedSigners: [MajikSignature.expectedSignerFromKey(key)],
        requireAllPresent: true,
      },
    );
    expect(relocated[0].status).toBe("verified");
    expect(relocated[0].relocatedFrom).toBe("original/name.txt");

    const tampered = await MajikSignature.verifyFilesFromMjksMap(
      signed.map,
      [{ path: "original/name.txt", blob: new Blob(["changed content"], { type: "text/plain" }) }],
      { expectedSigners: [MajikSignature.expectedSignerFromKey(key)] },
    );
    expect(tampered[0].status).toBe("tampered");
    await expect(
      MajikSignature.verifyFilesFromMjksMap(
        signed.map,
        [
          {
            path: "missing.txt",
            blob: new Blob(["content absent from the manifest"], { type: "text/plain" }),
          },
        ],
        { requireAllPresent: true },
      ),
    ).rejects.toThrow(/not found/i);
  });

  it("supports bounded-memory streaming signing and one-pass multi-algorithm verification", async () => {
    const bytes = new TextEncoder().encode("one-shot V2 batch source");
    const makeSource = () => (async function* () {
      yield bytes.subarray(0, 5);
      yield bytes.subarray(5);
    })();
    const progress: number[] = [];
    const signed = await MajikSignature.signBatchDetachedStream(
      [{ path: "streamed/source.txt", source: makeSource(), totalBytes: bytes.byteLength, mimeType: "text/plain" }],
      key,
      {
        hashAlgorithm: HASH_ALGORITHM_ID.SHA3_512,
        streaming: { chunkSize: 64 * 1024 },
        onProgress: (event) => progress.push(event.bytesProcessed),
      },
    );
    expect(signed.mode).toBe("map");
    if (signed.mode !== "map") throw new Error("Expected map mode");
    expect(signed.map.entries[0].contentHash.alg).toBe(HASH_ALGORITHM_ID.SHA3_512);
    expect(progress.at(-1)).toBe(bytes.byteLength);

    const verifyProgress: number[] = [];
    const verified = await MajikSignature.verifyFilesFromMjksMapStream(
      signed.map,
      [{ path: "streamed/source.txt", source: makeSource(), totalBytes: bytes.byteLength }],
      {
        expectedSigners: [MajikSignature.expectedSignerFromKey(key)],
        allowEmbeddedSigners: false,
        streaming: { chunkSize: 64 * 1024 },
        onProgress: (event) => verifyProgress.push(event.bytesProcessed),
      },
    );
    expect(verified[0].status).toBe("verified");
    expect(verifyProgress.at(-1)).toBe(bytes.byteLength);
  });

  it("verifies a streaming batch whose signers selected different hash algorithms in one source pass", async () => {
    const bytes = new TextEncoder().encode("multi-algorithm V2 batch");
    const file = new Blob([bytes], { type: "text/plain" });
    const first = await MajikSignature.signFileDetached(file, key, {
      policy: {
        signers: { mode: "open" },
        algorithms: { mode: "open" },
      },
      hashAlgorithm: HASH_ALGORITHM_ID.SHA_256,
    });
    const second = await MajikSignature.signFileDetached(first.blob, secondKey, {
      existingEnvelope: first.envelope,
      algorithms: [KeyId.ML_DSA_87],
      hashAlgorithm: HASH_ALGORITHM_ID.SHA3_512,
    });
    const map = MajikSignature.Map.empty().withEntry({
      path: "multi/signer.txt",
      contentHash: first.signature.contentHash.toJSON(),
      size: bytes.byteLength,
      mimeType: "text/plain",
      envelope: second.envelope.toJSON(),
    });
    const makeSource = () => (async function* () {
      yield bytes.subarray(0, 3);
      yield bytes.subarray(3);
    })();

    const results = await MajikSignature.verifyFilesFromMjksMapStream(
      map,
      [{ path: "multi/signer.txt", source: makeSource(), totalBytes: bytes.byteLength }],
      {
        expectedSigners: [
          MajikSignature.expectedSignerFromKey(key),
          MajikSignature.expectedSignerFromKey(secondKey, [KeyId.ML_DSA_87]),
        ],
        allowEmbeddedSigners: false,
      },
    );
    expect(results[0].status).toBe("verified");
    expect(results[0].verification?.results).toHaveLength(2);
  });

  it("collects per-file streaming failures when continueOnError is enabled", async () => {
    const good = new TextEncoder().encode("valid stream");
    const signed = await MajikSignature.signBatchDetachedStream(
      [
        { path: "good.txt", source: good, totalBytes: good.byteLength },
        {
          path: "bad.txt",
          source: (async function* () { yield new Uint8Array([1, 2]); })(),
          totalBytes: 5,
        },
      ],
      key,
      { continueOnError: true },
    );
    expect(signed.mode).toBe("map");
    if (signed.mode !== "map") throw new Error("Expected map mode");
    expect(signed.map.size).toBe(1);
    expect(signed.failures).toHaveLength(1);
    expect(signed.failures[0].path).toBe("bad.txt");
  });
});

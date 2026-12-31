import { beforeAll, describe, expect, it } from "vitest";
import { zipSync, strToU8 } from "fflate";
import { toZippable } from "../src/core/embed/utils.js";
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
    const signed = await MajikSignature.signBatchDetachedV2(files, key, {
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

    const verification = await MajikSignature.verifyFilesFromMjksMapV2(
      signed.map,
      files,
      {
        expectedSigners: [MajikSignature.v2.expectedSignerFromKey(key)],
        allowEmbeddedSigners: false,
      },
    );
    expect(verification.map((entry) => entry.status)).toEqual(["verified", "verified"]);
    expect(verification.every((entry) =>
      entry.verification?.valid === true &&
      entry.verification.cryptographicallyValid === true &&
      entry.verification.trusted === true,
    )).toBe(true);

    const embeddedOnly = await MajikSignature.verifyFilesFromMjksMapV2(
      signed.map,
      files,
      { requireTrustedSigners: true },
    );
    expect(embeddedOnly.map((entry) => entry.status)).toEqual(["invalid", "invalid"]);
    expect(embeddedOnly.every((entry) =>
      entry.verification?.valid === false &&
      entry.verification.cryptographicallyValid === true &&
      entry.verification.trusted === false,
    )).toBe(true);

    expect(MajikSignature.summarizeBatchVerificationV2(verification)).toEqual({
      total: 2,
      verified: 2,
      invalid: 0,
      tampered: 0,
      notInMap: 0,
      allValid: true,
    });
  });

  it("applies issuer-committed required-signer and quorum rules to MJKSMAP verification", async () => {
    const file = new Blob(["batch policy quorum"], { type: "text/plain" });
    const allowedSigners = [
      MajikSignature.v2.expectedSignerFromKey(key),
      MajikSignature.v2.expectedSignerFromKey(secondKey),
    ];
    const signed = await MajikSignature.signBatchDetachedV2(
      [{ path: "policy/required.txt", blob: file }],
      key,
      {
        policy: {
          signers: { mode: "allowlist", allowedSigners },
          algorithms: { mode: "issuer" },
          requiredSigners: [secondKey.fingerprint],
          quorum: { minimumSigners: 2 },
        },
      },
    );
    if (signed.mode !== "map") throw new Error("Expected MJKSMAP mode");

    const verification = await MajikSignature.verifyFilesFromMjksMapV2(
      signed.map,
      [{ path: "policy/required.txt", blob: file }],
      { expectedSigners: allowedSigners, allowEmbeddedSigners: false },
    );

    expect(verification[0]?.status).toBe("invalid");
    expect(verification[0]?.verification?.cryptographicallyValid).toBe(true);
    expect(verification[0]?.verification?.policyIntegrity.valid).toBe(true);
    expect(verification[0]?.verification?.policyEvaluation.satisfied).toBe(false);
    expect(verification[0]?.verification?.policyEvaluation.missingRequiredSigners)
      .toEqual([secondKey.fingerprint]);
    expect(verification[0]?.verification?.policyEvaluation.quorumSatisfied).toBe(false);
  });

  it("keeps buffered and streaming ODT batch hashes compatible with raw-byte detached signing", async () => {
    const mimeType = "application/vnd.oasis.opendocument.text";
    const odtBytes = zipSync(
      toZippable({
        mimetype: strToU8(mimeType),
        "content.xml": strToU8("<office:document-content/>"),
        "META-INF/manifest.xml": strToU8("<manifest:manifest/>"),
      }),
      { level: 0 },
    );
    const file = new Blob([odtBytes], { type: mimeType });
    const path = "documents/Signed_report.odt";

    const buffered = await MajikSignature.signBatchDetachedV2(
      [{ path, blob: file }],
      key,
    );
    if (buffered.mode !== "map") throw new Error("Expected buffered map mode");
    const bufferedVerified = await MajikSignature.verifyFilesFromMjksMapV2(
      buffered.map,
      [{ path, blob: file }],
      { expectedSigners: [MajikSignature.v2.expectedSignerFromKey(key)] },
    );
    expect(bufferedVerified[0].status).toBe("verified");

    const makeSource = () => (async function* () {
      yield odtBytes;
    })();
    const streamed = await MajikSignature.signBatchDetachedStreamV2(
      [{ path, source: makeSource(), totalBytes: odtBytes.byteLength, mimeType }],
      key,
    );
    if (streamed.mode !== "map") throw new Error("Expected streaming map mode");
    expect(streamed.map.entries[0].contentHash.hash).toBe(
      buffered.map.entries[0].contentHash.hash,
    );

    const streamedVerified = await MajikSignature.verifyFilesFromMjksMapStreamV2(
      streamed.map,
      [{ path, source: makeSource(), totalBytes: odtBytes.byteLength }],
      { expectedSigners: [MajikSignature.v2.expectedSignerFromKey(key)] },
    );
    expect(streamedVerified[0].status).toBe("verified");
  });

  it("supports separate MJKSIG outputs and trusted detached verification", async () => {
    const file = new Blob(["separate mode"], { type: "text/plain" });
    const signed = await MajikSignature.signBatchDetachedV2(
      [{ path: "separate.txt", blob: file }],
      key,
      { mode: "separate" },
    );
    expect(signed.mode).toBe("separate");
    if (signed.mode !== "separate") throw new Error("Expected separate mode");
    expect(signed.signatures).toHaveLength(1);
    expect(signed.signatures[0].blob.type).toBe("application/vnd.majikah.mjksig");

    const verification = await MajikSignature.v2.verifyFileDetached(
      file,
      signed.signatures[0].blob,
      { expectedSigners: [MajikSignature.v2.expectedSignerFromKey(key)] },
    );
    expect(verification.valid).toBe(true);
  });

  it("exposes detached file and buffered/streaming batch operations through the package root facade", async () => {
    expect(MajikSignaturePublic.currentProtocolVersion).toBe(3);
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
    const signed = await MajikSignaturePublic.signBatchDetachedV2(files, key);
    expect(signed.mode).toBe("map");
    if (signed.mode !== "map") throw new Error("Expected map mode");
    const verified = await MajikSignaturePublic.verifyFilesFromMjksMapV2(signed.map, files, {
      expectedSigners: [MajikSignaturePublic.expectedSignerFromKey(key)],
    });
    expect(verified.map((entry) => entry.status)).toEqual(["verified"]);

    const streamBytes = new TextEncoder().encode("root facade streaming batch");
    const makeSource = () => (async function* () {
      yield streamBytes;
    })();
    const streamed = await MajikSignaturePublic.signBatchDetachedStreamV2(
      [{
        path: "root/streamed.txt",
        source: makeSource(),
        totalBytes: streamBytes.byteLength,
      }],
      key,
    );
    expect(streamed.mode).toBe("map");
    if (streamed.mode !== "map") throw new Error("Expected map mode");
    const streamVerified = await MajikSignaturePublic.verifyFilesFromMjksMapStreamV2(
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
    const signed = await MajikSignature.signBatchDetachedV2(
      [{ path: "original/name.txt", blob: original }],
      key,
    );
    if (signed.mode !== "map") throw new Error("Expected map mode");

    const relocated = await MajikSignature.verifyFilesFromMjksMapV2(
      signed.map,
      [{ path: "moved/renamed.txt", blob: original }],
      {
        expectedSigners: [MajikSignature.v2.expectedSignerFromKey(key)],
        requireAllPresent: true,
      },
    );
    expect(relocated[0].status).toBe("verified");
    expect(relocated[0].relocatedFrom).toBe("original/name.txt");

    const tampered = await MajikSignature.verifyFilesFromMjksMapV2(
      signed.map,
      [{ path: "original/name.txt", blob: new Blob(["changed content"], { type: "text/plain" }) }],
      { expectedSigners: [MajikSignature.v2.expectedSignerFromKey(key)] },
    );
    expect(tampered[0].status).toBe("tampered");
    await expect(
      MajikSignature.verifyFilesFromMjksMapV2(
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
    const signed = await MajikSignature.signBatchDetachedStreamV2(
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
    const verified = await MajikSignature.verifyFilesFromMjksMapStreamV2(
      signed.map,
      [{ path: "streamed/source.txt", source: makeSource(), totalBytes: bytes.byteLength }],
      {
        expectedSigners: [MajikSignature.v2.expectedSignerFromKey(key)],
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
    const first = await MajikSignature.v2.signFileDetached(file, key, {
      policy: {
        signers: { mode: "open" },
        algorithms: { mode: "open" },
      },
      hashAlgorithm: HASH_ALGORITHM_ID.SHA_256,
    });
    const second = await MajikSignature.v2.signFileDetached(first.blob, secondKey, {
      existingEnvelope: first.envelope,
      algorithms: [KeyId.ML_DSA_87],
      hashAlgorithm: HASH_ALGORITHM_ID.SHA3_512,
    });
    const map = MajikSignature.MapV2.empty().withEntry({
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

    const results = await MajikSignature.verifyFilesFromMjksMapStreamV2(
      map,
      [{ path: "multi/signer.txt", source: makeSource(), totalBytes: bytes.byteLength }],
      {
        expectedSigners: [
          MajikSignature.v2.expectedSignerFromKey(key),
          MajikSignature.v2.expectedSignerFromKey(secondKey, [KeyId.ML_DSA_87]),
        ],
        allowEmbeddedSigners: false,
      },
    );
    expect(results[0].status).toBe("verified");
    expect(results[0].verification?.results).toHaveLength(2);
  });

  it("collects per-file streaming failures when continueOnError is enabled", async () => {
    const good = new TextEncoder().encode("valid stream");
    const signed = await MajikSignature.signBatchDetachedStreamV2(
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

  it("handles empty V2 manifests without consuming streamed files", async () => {
    const empty = MajikSignature.MapV2.empty();
    const file = new Blob(["not present in the manifest"], { type: "text/plain" });

    const buffered = await MajikSignature.verifyFilesFromMjksMapV2(
      empty,
      [{ path: "orphan.txt", blob: file }],
    );
    expect(buffered[0]?.status).toBe("not_in_map");
    expect(MajikSignature.summarizeBatchVerificationV2(buffered)).toEqual({
      total: 1,
      verified: 0,
      invalid: 0,
      tampered: 0,
      notInMap: 1,
      allValid: false,
    });
    await expect(
      MajikSignature.verifyFilesFromMjksMapV2(
        empty,
        [{ path: "orphan.txt", blob: file }],
        { requireAllPresent: true },
      ),
    ).rejects.toThrow(/not found/i);

    let sourceConsumed = false;
    const makeSource = () => (async function* () {
      sourceConsumed = true;
      yield new TextEncoder().encode("not present in the manifest");
    })();
    const streamed = await MajikSignature.verifyFilesFromMjksMapStreamV2(
      empty,
      [{ path: "orphan.txt", source: makeSource() }],
    );
    expect(streamed[0]?.status).toBe("not_in_map");
    expect(sourceConsumed).toBe(false);
    await expect(
      MajikSignature.verifyFilesFromMjksMapStreamV2(
        empty,
        [{ path: "orphan.txt", source: makeSource() }],
        { requireAllPresent: true },
      ),
    ).rejects.toThrow(/not found/i);
    expect(sourceConsumed).toBe(false);
  });

  it("rejects empty batches and duplicate paths after path normalization", async () => {
    await expect(MajikSignature.signBatchDetachedV2([], key)).rejects.toThrow(
      /at least one file/i,
    );

    const duplicateFiles = [
      { path: "docs/shared.txt", blob: new Blob(["first"]) },
      { path: "docs\\shared.txt", blob: new Blob(["second"]) },
    ];
    await expect(
      MajikSignature.signBatchDetachedV2(duplicateFiles, key),
    ).rejects.toThrow(/duplicate normalized path/i);
    await expect(
      MajikSignature.signBatchDetachedStreamV2(
        [
          { path: "docs/shared.txt", source: new Uint8Array([1]) },
          { path: "docs\\shared.txt", source: new Uint8Array([2]) },
        ],
        key,
      ),
    ).rejects.toThrow(/duplicate normalized path/i);

    const valid = await MajikSignature.signBatchDetachedV2(
      [{ path: "docs/shared.txt", blob: new Blob(["valid content"]) }],
      key,
    );
    if (valid.mode !== "map") throw new Error("Expected map mode");
    await expect(
      MajikSignature.verifyFilesFromMjksMapV2(valid.map, [
        { path: "docs/shared.txt", blob: new Blob(["valid content"]) },
        { path: "docs\\shared.txt", blob: new Blob(["valid content"]) },
      ]),
    ).rejects.toThrow(/duplicate normalized path/i);
    await expect(
      MajikSignature.verifyFilesFromMjksMapStreamV2(valid.map, [
        { path: "docs/shared.txt", source: new Uint8Array([1]) },
        { path: "docs\\shared.txt", source: new Uint8Array([1]) },
      ]),
    ).rejects.toThrow(/duplicate normalized path/i);
  });

  it("rejects malformed V2 manifests before batch verification", async () => {
    const signed = await MajikSignature.signBatchDetachedV2(
      [{ path: "safe/file.txt", blob: new Blob(["manifest validation"]) }],
      key,
    );
    if (signed.mode !== "map") throw new Error("Expected map mode");

    const unsafePath = signed.map.toJSON();
    unsafePath.entries[0]!.path = "../outside-root.txt";
    expect(() => MajikSignature.MapV2.fromJSON(unsafePath)).toThrow(
      /safe.*relative path/i,
    );

    const invalidVersion = {
      ...signed.map.toJSON(),
      version: 99,
    };
    expect(() => MajikSignature.MapV2.fromJSON(JSON.stringify(invalidVersion))).toThrow(
      /invalid MJKSMAP v2 JSON model/i,
    );

    const invalidCommitment = signed.map.toJSON();
    invalidCommitment.hash.hash = "0".repeat(128);
    expect(() => MajikSignature.MapV2.fromJSON(invalidCommitment)).toThrow(
      /hash does not match/i,
    );
  });

  it("does not consume a streaming batch source when cancellation is already requested", async () => {
    const controller = new AbortController();
    controller.abort();
    let sourceConsumed = false;
    const source = (async function* () {
      sourceConsumed = true;
      yield new Uint8Array([1, 2, 3]);
    })();

    await expect(
      MajikSignature.signBatchDetachedStreamV2(
        [{ path: "cancelled.txt", source }],
        key,
        { streaming: { signal: controller.signal } },
      ),
    ).rejects.toThrow(/aborted/i);
    expect(sourceConsumed).toBe(false);
  });

  it("stops a streaming batch when cancellation occurs between files", async () => {
    const controller = new AbortController();
    const firstBytes = new TextEncoder().encode("first file triggers cancellation");
    let secondSourceConsumed = false;
    const secondSource = (async function* () {
      secondSourceConsumed = true;
      yield new Uint8Array([4, 5, 6]);
    })();

    await expect(
      MajikSignature.signBatchDetachedStreamV2(
        [
          { path: "first.txt", source: (async function* () { yield firstBytes; })() },
          { path: "second.txt", source: secondSource },
        ],
        key,
        {
          streaming: { signal: controller.signal },
          onProgress: (event) => {
            if (event.index === 0) controller.abort();
          },
        },
      ),
    ).rejects.toThrow(/aborted/i);
    expect(secondSourceConsumed).toBe(false);
  });

  it("enforces streaming byte limits for both signing and verification", async () => {
    const bytes = new TextEncoder().encode("bounded batch source");
    const signed = await MajikSignature.signBatchDetachedStreamV2(
      [{ path: "bounded.txt", source: bytes, totalBytes: bytes.byteLength }],
      key,
    );
    if (signed.mode !== "map") throw new Error("Expected map mode");

    await expect(
      MajikSignature.signBatchDetachedStreamV2(
        [{ path: "too-large.txt", source: bytes, totalBytes: bytes.byteLength }],
        key,
        { streaming: { maxBytes: bytes.byteLength - 1 } },
      ),
    ).rejects.toThrow(/maximum/i);

    await expect(
      MajikSignature.verifyFilesFromMjksMapStreamV2(
        signed.map,
        [{ path: "bounded.txt", source: bytes, totalBytes: bytes.byteLength }],
        {
          expectedSigners: [MajikSignature.v2.expectedSignerFromKey(key)],
          streaming: { maxBytes: bytes.byteLength - 1 },
        },
      ),
    ).rejects.toThrow(/maximum/i);

    const unknownLengthSource = (async function* () {
      yield bytes.subarray(0, 3);
      yield bytes.subarray(3);
    })();
    await expect(
      MajikSignature.signBatchDetachedStreamV2(
        [{ path: "unknown-length.txt", source: unknownLengthSource }],
        key,
        { streaming: { maxBytes: bytes.byteLength - 1 } },
      ),
    ).rejects.toThrow(/maximum/i);
  });

  it("rejects a corrupted detached MJKSIG sidecar", async () => {
    const file = new Blob(["detached sidecar integrity"], { type: "text/plain" });
    const signed = await MajikSignature.signBatchDetachedV2(
      [{ path: "detached.txt", blob: file }],
      key,
      { mode: "separate" },
    );
    if (signed.mode !== "separate") throw new Error("Expected separate mode");

    const sidecarBytes = new Uint8Array(
      await signed.signatures[0]!.blob.arrayBuffer(),
    );
    sidecarBytes[0] = sidecarBytes[0]! ^ 0xff;
    const corruptedSidecar = new Blob([sidecarBytes], {
      type: "application/vnd.majikah.mjksig",
    });

    await expect(
      MajikSignature.v2.verifyFileDetached(file, corruptedSidecar, {
        expectedSigners: [MajikSignature.v2.expectedSignerFromKey(key)],
      }),
    ).rejects.toThrow(/malformed mjksig/i);
  });
});

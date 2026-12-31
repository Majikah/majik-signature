import { beforeAll, describe, expect, it } from "vitest";
import { KeyId, type MajikKey } from "@majikah/majik-key";
import { HASH_ALGORITHM_ID, MajikHash } from "../src/core/hash/index.js";
import { MajikSignatureBatchV3 } from "../src/protocol/v3/batch.js";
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
});

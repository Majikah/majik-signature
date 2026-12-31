import { beforeAll, describe, expect, it } from "vitest";
import type { MajikKey } from "@majikah/majik-key";
import { KeyId } from "@majikah/majik-key";
import { getTestKey } from "./helpers/crypto.js";
import { MajikSignature } from "../src/majik-signature.js";
import { HASH_ALGORITHM_ID } from "../src/core/hash/index.js";
import type { ExpectedSignerV2 } from "../src/protocol/v2/types.js";
import type { MajikSignerPublicKeys } from "../src/protocol/v1/types.js";

describe("Majik Signature V2 signing order and archive-assisted revisions", () => {
  let key: MajikKey;
  let secondKey: MajikKey;
  let thirdKey: MajikKey;

  beforeAll(async () => {
    [key, secondKey, thirdKey] = await Promise.all([
      getTestKey(),
      getTestKey(),
      getTestKey(),
    ]);
  }, 120000);

  function expectedSigner(
    signerKey: MajikKey,
    algorithms: readonly KeyId[] = [KeyId.ED25519, KeyId.ML_DSA_87],
  ): ExpectedSignerV2 {
    return MajikSignature.v2.expectedSignerFromKey(signerKey, algorithms);
  }

  it("verifies V2 chronological order across distinct historical revisions", async () => {
    const t1 = "2026-08-01T10:00:00.000Z";
    const t2 = "2026-08-01T10:05:00.000Z";
    const draft = new Blob(["initial V2 revision"], { type: "text/plain" });
    const revised = new Blob(["updated V2 revision"], { type: "text/plain" });

    const first = await MajikSignature.v2.signFile(draft, key, {
      timestamp: t1,
      hashAlgorithm: HASH_ALGORITHM_ID.SHA3_512,
      contentType: "text/plain",
    });
    const second = await MajikSignature.v2.signFile(revised, secondKey, {
      existingEnvelope: first.envelope,
      timestamp: t2,
      contentType: "text/plain",
    });

    const result = await MajikSignature.verifyFileOrder(second.blob, [
      expectedSigner(key),
      expectedSigner(secondKey),
    ]);

    expect(result.valid).toBe(true);
    expect(result.allExpectedSigned).toBe(true);
    expect(result.allValid).toBe(true);
    expect(result.orderRespected).toBe(true);
    expect(result.fileContentValid).toBe(true);
    expect(result.integrityValid).toBe(true);
    expect(result.usesUnattestedTimestamp).toBe(true);
    expect(result.violations).toHaveLength(0);
    expect(result.policyEvaluation.satisfied).toBe(true);

    const incompleteQuorum = await MajikSignature.verifyFileOrder(
      second.blob,
      [expectedSigner(key), expectedSigner(secondKey)],
      { quorum: { minimumSigners: 3 } },
    );
    expect(incompleteQuorum.valid).toBe(false);
    expect(incompleteQuorum.policyEvaluation.quorumSatisfied).toBe(false);

    const reversed = await MajikSignature.verifyFileOrder(second.blob, [
      expectedSigner(secondKey),
      expectedSigner(key),
    ]);
    expect(reversed.valid).toBe(false);
    expect(reversed.allValid).toBe(true);
    expect(reversed.orderRespected).toBe(false);
    expect(reversed.violations).toHaveLength(1);
    expect(reversed.violations[0].earlier).toBe(secondKey.fingerprint);
    expect(reversed.violations[0].later).toBe(key.fingerprint);
  });

  it("supports strict unexpected-signer checks and pending signers", async () => {
    const source = new Blob(["strict order checks"], { type: "text/plain" });
    const first = await MajikSignature.v2.signFile(source, key, {
      timestamp: "2026-08-01T10:00:00.000Z",
      contentType: "text/plain",
    });
    const second = await MajikSignature.v2.signFile(first.blob, secondKey, {
      timestamp: "2026-08-01T10:05:00.000Z",
      contentType: "text/plain",
    });
    const third = await MajikSignature.v2.signFile(second.blob, thirdKey, {
      timestamp: "2026-08-01T10:10:00.000Z",
      contentType: "text/plain",
    });

    const strict = await MajikSignature.verifyFileOrder(
      third.blob,
      [expectedSigner(key), expectedSigner(secondKey)],
      { strict: true },
    );
    expect(strict.valid).toBe(false);
    expect(strict.unexpectedSigners).toEqual([thirdKey.fingerprint]);

    const pending = await MajikSignature.verifyFileOrder(
      first.blob,
      [expectedSigner(key), expectedSigner(secondKey)],
    );
    expect(pending.allExpectedSigned).toBe(false);
    expect(pending.pendingSigners).toEqual([secondKey.fingerprint]);
  });

  it("verifies signing order against a detached V2 envelope", async () => {
    const t1 = "2026-08-01T11:00:00.000Z";
    const t2 = "2026-08-01T11:05:00.000Z";
    const first = await MajikSignature.v2.signFileDetached(
      new Blob(["detached first revision"], { type: "text/plain" }),
      key,
      { timestamp: t1, contentType: "text/plain" },
    );
    const second = await MajikSignature.v2.signFileDetached(
      new Blob(["detached final revision"], { type: "text/plain" }),
      secondKey,
      {
        existingEnvelope: first.envelope,
        timestamp: t2,
        contentType: "text/plain",
      },
    );

    const result = await MajikSignature.verifyFileDetachedOrder(
      second.blob,
      second.envelope,
      [expectedSigner(key), expectedSigner(secondKey)],
    );
    expect(result.valid).toBe(true);
    expect(result.fileContentValid).toBe(true);
    expect(result.integrityValid).toBe(true);
  });

  it("verifies actual bytes for every supplied embedded historical revision", async () => {
    const first = await MajikSignature.v2.signFile(
      new Blob(["archive revision one"], { type: "text/plain" }),
      key,
      {
        timestamp: "2026-08-01T12:00:00.000Z",
        hashAlgorithm: HASH_ALGORITHM_ID.SHA3_512,
        contentType: "text/plain",
      },
    );
    const second = await MajikSignature.v2.signFile(
      new Blob(["archive revision two"], { type: "text/plain" }),
      secondKey,
      {
        existingEnvelope: first.envelope,
        timestamp: "2026-08-01T12:05:00.000Z",
        contentType: "text/plain",
      },
    );

    const result = await MajikSignature.verifyFileRevisions(second.blob, [first.blob], {
      expectedSigners: [expectedSigner(key), expectedSigner(secondKey)],
    });
    expect(result.version).toBe(2);
    expect(result.allValid).toBe(true);
    expect(result.isCompleteSet).toBe(true);
    expect(result.results.map((entry) => entry.status)).toEqual([
      "verified",
      "verified",
    ]);
    expect(result.results[0].contentHash?.alg).toBe(HASH_ALGORITHM_ID.SHA3_512);
    expect(result.results.every((entry) => entry.keySource === "caller")).toBe(true);
    const unmetPolicy = await MajikSignature.verifyFileRevisions(second.blob, [first.blob], {
      expectedSigners: [expectedSigner(key), expectedSigner(secondKey)],
      quorum: { minimumSigners: 3 },
    });
    expect(unmetPolicy.allValid).toBe(false);
    expect(unmetPolicy.policyEvaluation.satisfied).toBe(false);
    expect(unmetPolicy.policyEvaluation.quorumSatisfied).toBe(false);
  });

  it("does not treat a revision-chain commitment as proof of historical bytes", async () => {
    const first = await MajikSignature.v2.signFile(
      new Blob(["original archived bytes"], { type: "text/plain" }),
      key,
      { timestamp: "2026-08-01T13:00:00.000Z", contentType: "text/plain" },
    );
    const second = await MajikSignature.v2.signFile(
      new Blob(["current file bytes"], { type: "text/plain" }),
      secondKey,
      {
        existingEnvelope: first.envelope,
        timestamp: "2026-08-01T13:05:00.000Z",
        contentType: "text/plain",
      },
    );

    const tamperedHistoricalBytes = new Blob(
      ["tampered archived bytes"],
      { type: "text/plain" },
    );
    const result = await MajikSignature.verifyFileRevisions(
      second.blob,
      [tamperedHistoricalBytes],
      { expectedSigners: [expectedSigner(key), expectedSigner(secondKey)] },
    );

    expect(result.allValid).toBe(false);
    expect(result.isCompleteSet).toBe(false);
    expect(result.results[0].status).toBe("unmatched");
    expect(result.results[1].status).toBe("verified");
  });

  it("verifies actual bytes for every supplied detached historical revision", async () => {
    const first = await MajikSignature.v2.signFileDetached(
      new Blob(["detached archive revision one"], { type: "text/plain" }),
      key,
      { timestamp: "2026-08-01T14:00:00.000Z", contentType: "text/plain" },
    );
    const second = await MajikSignature.v2.signFileDetached(
      new Blob(["detached archive revision two"], { type: "text/plain" }),
      secondKey,
      {
        existingEnvelope: first.envelope,
        timestamp: "2026-08-01T14:05:00.000Z",
        contentType: "text/plain",
      },
    );

    const result = await MajikSignature.verifyFileRevisionsDetached(
      second.blob,
      [first.blob],
      second.mjksig,
      { expectedSigners: [expectedSigner(key), expectedSigner(secondKey)] },
    );
    expect(result.allValid).toBe(true);
    expect(result.isCompleteSet).toBe(true);
    expect(result.results.map((entry) => entry.status)).toEqual([
      "verified",
      "verified",
    ]);
  });

  it("accepts the client's legacy public-key resolver shape for standard V2 algorithms", async () => {
    const first = await MajikSignature.v2.signFile(
      new Blob(["legacy key resolver revision one"], { type: "text/plain" }),
      key,
      { timestamp: "2026-08-01T15:00:00.000Z", contentType: "text/plain" },
    );
    const second = await MajikSignature.v2.signFile(
      new Blob(["legacy key resolver revision two"], { type: "text/plain" }),
      secondKey,
      {
        existingEnvelope: first.envelope,
        timestamp: "2026-08-01T15:05:00.000Z",
        contentType: "text/plain",
      },
    );

    const legacyKeys = new Map<string, MajikSignerPublicKeys>([
      [
        key.fingerprint,
        {
          signerId: key.fingerprint,
          edPublicKey: key.getPublicKey(KeyId.ED25519),
          mlDsaPublicKey: key.getPublicKey(KeyId.ML_DSA_87),
        },
      ],
      [
        secondKey.fingerprint,
        {
          signerId: secondKey.fingerprint,
          edPublicKey: secondKey.getPublicKey(KeyId.ED25519),
          mlDsaPublicKey: secondKey.getPublicKey(KeyId.ML_DSA_87),
        },
      ],
    ]);

    const result = await MajikSignature.verifyFileRevisions(
      second.blob,
      [first.blob],
      {
        resolvePublicKeys: (signerId) => {
          const resolved = legacyKeys.get(signerId);
          if (!resolved) throw new Error("Unknown signer");
          return resolved;
        },
      },
    );

    expect(result.allValid).toBe(true);
    expect(result.results.every((entry) => entry.keySource === "caller")).toBe(true);
  });

  it("strips a valid embedded envelope before detached revision verification", async () => {
    const first = await MajikSignature.v2.signFile(
      new Blob(["signed embedded document"], { type: "text/plain" }),
      key,
      { contentType: "text/plain" },
    );
    const result = await MajikSignature.verifyFileRevisionsDetached(
      first.blob,
      [],
      first.envelope,
    );
    expect(result.allValid).toBe(true);
    expect(result.isCompleteSet).toBe(true);
    expect(result.results).toHaveLength(1);
    expect(result.results[0].status).toBe("verified");
  });
});

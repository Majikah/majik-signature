import { beforeAll, describe, expect, it } from "vitest";
import { KeyId, type MajikKey } from "@majikah/majik-key";
import { HASH_ALGORITHM_ID, MajikHash } from "../src/core/hash/index.js";
import { MajikSignature } from "../src/majik-signature.js";
import { MajikSignatureRecordV3 } from "../src/protocol/v3/signature.js";
import { MajikSignatureMapV3 } from "../src/protocol/v3/mjksmap.js";
import type { ExpectedSignerV3, MjksMapEntryV3 } from "../src/protocol/v3/types.js";
import { getTestKey } from "./helpers/crypto.js";

const STAMP = "2026-12-31T12:00:00.000Z";
const ALGORITHMS = [KeyId.ED25519, KeyId.ML_DSA_87] as const;

function expectedSigner(key: MajikKey): ExpectedSignerV3 {
  return MajikSignatureRecordV3.expectedSignerFromKey(key, ALGORITHMS);
}

describe("MJKSMAP V3", () => {
  let issuer: MajikKey;
  let expected: ExpectedSignerV3;
  let bytes: Uint8Array;
  let entry: MjksMapEntryV3;

  beforeAll(async () => {
    issuer = await getTestKey();
    expected = expectedSigner(issuer);
    bytes = new TextEncoder().encode("MJKSMAP V3 authenticated file content");
    const envelope = await MajikSignature.v3.createEnvelope(bytes, issuer, {
      signers: { mode: "open" },
      algorithms: { mode: "issuer" },
      hashAlgorithm: HASH_ALGORITHM_ID.SHA3_256,
      timestamp: STAMP,
    });
    entry = {
      path: "contracts/example.txt",
      contentHash: envelope.signatures[0]!.contentHash.toJSON(),
      size: bytes.byteLength,
      mimeType: "text/plain",
      envelope: envelope.toJSON(),
    };
  }, 120000);

  it("creates a manifest with issuer-authenticated path/digest root and validates files", async () => {
    const manifest = await MajikSignatureMapV3.create([entry], issuer, {
      createdAt: STAMP,
      timestamp: STAMP,
    });
    expect(manifest.version).toBe(3);
    expect(manifest.size).toBe(1);
    expect(manifest.rootHash.alg).toBe(HASH_ALGORITHM_ID.SHA3_512);

    const root = await manifest.verifyRoot({
      expectedSigners: [expected],
      requireTrustedSigners: true,
      now: new Date(STAMP),
    });
    expect(root.valid).toBe(true);
    expect(root.cryptographicallyValid).toBe(true);

    const checked = await manifest.verifyEntry("contracts/example.txt", bytes, {
      expectedSigners: [expected],
      requireTrustedSigners: true,
      now: new Date(STAMP),
    });
    expect(checked.valid).toBe(true);
    expect(checked.status).toBe("path_match");
    expect(checked.entryVerification?.valid).toBe(true);
  });

  it("round-trips JSON, deterministic CBOR, and the MJKSMAP container", async () => {
    const manifest = await MajikSignatureMapV3.create([entry], issuer, {
      createdAt: STAMP,
      timestamp: STAMP,
    });
    const json = MajikSignatureMapV3.fromJSON(manifest.toJSON());
    expect(json.toJSON()).toEqual(manifest.toJSON());

    const cbor = MajikSignatureMapV3.fromCBOR(manifest.toCBOR());
    expect(cbor.toJSON()).toEqual(manifest.toJSON());

    const binary = await MajikSignatureMapV3.fromMJKSMAP(manifest.toMJKSMAPBytes());
    expect(binary.toJSON()).toEqual(manifest.toJSON());
  });

  it("rejects changes to paths and digests without re-authenticating the root", async () => {
    const manifest = await MajikSignatureMapV3.create([entry], issuer, {
      createdAt: STAMP,
      timestamp: STAMP,
    });
    const tampered = {
      ...manifest.toJSON(),
      entries: manifest.toJSON().entries.map((current) => ({
        ...current,
        path: "contracts/attacker.txt",
      })),
    };
    expect(() => MajikSignatureMapV3.fromJSON(tampered)).toThrow(/root hash/i);
  });

  it("distinguishes path tampering from relocation", async () => {
    const manifest = await MajikSignatureMapV3.create([entry], issuer, {
      createdAt: STAMP,
      timestamp: STAMP,
    });
    const changedBytes = new TextEncoder().encode("changed contents");
    const tampered = await manifest.resolveEntry("contracts/example.txt", changedBytes);
    expect(tampered.status).toBe("path_tampered");

    const relocated = await manifest.resolveEntry("archive/renamed.txt", bytes);
    expect(relocated.status).toBe("relocated");
    expect(relocated.originalPath).toBe("contracts/example.txt");
  });

  it("requires unique safe relative paths", async () => {
    const duplicate = { ...entry, path: "contracts\\example.txt" };
    await expect(MajikSignatureMapV3.create([entry, duplicate], issuer, {
      createdAt: STAMP,
      timestamp: STAMP,
    })).rejects.toThrow(/unique/i);
    await expect(MajikSignatureMapV3.create([{ ...entry, path: "../outside.txt" }], issuer, {
      createdAt: STAMP,
      timestamp: STAMP,
    })).rejects.toThrow(/relative path/i);
  });
});

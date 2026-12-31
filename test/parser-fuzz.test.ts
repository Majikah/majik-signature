import { beforeAll, describe, expect, it } from "vitest";
import { getTestKey } from "./helpers/crypto.js";
import type { MajikKey } from "@majikah/majik-key";
import { MajikHash } from "../src/core/hash/index.js";
import {
  decodeDeterministicCBOR,
  encodeDeterministicCBOR,
} from "../src/core/cbor/deterministic.js";
import { MajikSignature } from "../src/majik-signature.js";
import { MajikSignatureRecordV3 } from "../src/protocol/v3/signature.js";
import { MajikSignatureEnvelopeV3 } from "../src/protocol/v3/envelope.js";
import { MajikSignatureMapV2 } from "../src/protocol/v2/mjksmap.js";

const MESSAGE = "Majik Signature deterministic parser fuzz fixture";
const STAMP = "2026-12-31T12:00:00.000Z";
const SEEDS = [0x00010073, 0x20261231, 0x53494733, 0x4d4a4b53] as const;

function createRandom(seed: number): () => number {
  let state = seed >>> 0;
  return () => {
    state ^= state << 13;
    state ^= state >>> 17;
    state ^= state << 5;
    return state >>> 0;
  };
}

function randomValue(random: () => number, depth = 0): unknown {
  switch (random() % (depth > 3 ? 6 : 8)) {
    case 0:
      return null;
    case 1:
      return (random() & 1) === 0;
    case 2:
      return random() % 1_000_000;
    case 3:
      return -1 - (random() % 1_000_000);
    case 4:
      return `seeded-${random().toString(16)}`;
    case 5: {
      const length = random() % 24;
      return Uint8Array.from({ length }, () => random() & 0xff);
    }
    case 6: {
      const length = random() % 5;
      return Array.from({ length }, () => randomValue(random, depth + 1));
    }
    default: {
      const length = random() % 5;
      const value: Record<string, unknown> = {};
      for (let index = 0; index < length; index += 1) {
        value[`k${index}`] = randomValue(random, depth + 1);
      }
      return value;
    }
  }
}

/**
 * Return only bounded, small-argument CBOR initial bytes. Random payloads can
 * still be malformed, nested, truncated, or contain trailing data, but cannot
 * encode attacker-controlled uint64 collection lengths in this fuzz loop.
 */
function randomSmallCborByte(random: () => number): number {
  switch (random() % 6) {
    case 0:
      return random() % 24;
    case 1:
      return 0x20 + (random() % 24);
    case 2:
      return 0x40 + (random() % 24);
    case 3:
      return 0x60 + (random() % 24);
    case 4:
      return 0x80 + (random() % 16);
    default:
      return 0xa0 + (random() % 16);
  }
}

function randomCborBytes(seed: number, maximumLength = 96): Uint8Array {
  const random = createRandom(seed);
  const length = random() % (maximumLength + 1);
  return Uint8Array.from(
    { length },
    () => randomSmallCborByte(random),
  );
}

interface MutationCase {
  label: string;
  bytes: Uint8Array;
}

function makeMutationCases(input: Uint8Array, seed: number, count = 12): MutationCase[] {
  const random = createRandom(seed);
  const output: MutationCase[] = [];

  for (let index = 0; index < count; index += 1) {
    const kind = index % 3;
    if (kind === 0) {
      const end = input.byteLength === 0 ? 0 : random() % input.byteLength;
      output.push({ label: `seed=${seed} truncation=${index} end=${end}`, bytes: input.slice(0, end) });
      continue;
    }

    if (kind === 1) {
      const mutated = Uint8Array.from(input);
      if (mutated.byteLength > 0) {
        const offset = random() % mutated.byteLength;
        mutated[offset] = (mutated[offset] ?? 0) ^ (1 << (random() % 8));
      }
      output.push({ label: `seed=${seed} bit-flip=${index}`, bytes: mutated });
      continue;
    }

    const appended = new Uint8Array(input.byteLength + 1);
    appended.set(input);
    appended[appended.byteLength - 1] = random() & 0xff;
    output.push({ label: `seed=${seed} trailing-byte=${index}`, bytes: appended });
  }

  return output;
}

describe("deterministic parser/property fuzzing", () => {
  let key: MajikKey;
  let record: MajikSignatureRecordV3;
  let envelope: MajikSignatureEnvelopeV3;
  let map: MajikSignatureMapV2;
  let trustedSigner: ReturnType<typeof MajikSignatureRecordV3.expectedSignerFromKey>;

  beforeAll(async () => {
    key = await getTestKey();
    const policyHash = MajikHash.digest("deterministic parser fuzz policy");
    record = await MajikSignatureRecordV3.sign(MESSAGE, key, {
      policyHash,
      timestamp: STAMP,
    });
    trustedSigner = MajikSignatureRecordV3.expectedSignerFromKey(key);
    envelope = await MajikSignature.v3.createEnvelope(MESSAGE, key, {
      signers: { mode: "open" },
      algorithms: { mode: "open" },
      timestamp: STAMP,
    });
    map = MajikSignatureMapV2.empty(STAMP);
  }, 120000);

  it("round-trips seeded safe values through the deterministic CBOR codec", () => {
    for (const seed of SEEDS) {
      const random = createRandom(seed);
      for (let sample = 0; sample < 24; sample += 1) {
        const value = randomValue(random);
        const encoded = encodeDeterministicCBOR(value);
        const decoded = decodeDeterministicCBOR(encoded);
        const context = `seed=0x${seed.toString(16)} sample=${sample}`;
        expect(decoded, context).toEqual(value);
        expect(encodeDeterministicCBOR(decoded), context).toEqual(encoded);
      }
    }
  });

  it("safely rejects malformed and non-canonical bounded CBOR byte sequences", () => {
    let attempts = 0;
    for (const seed of SEEDS) {
      for (let sample = 0; sample < 32; sample += 1) {
        const sampleSeed = (seed ^ Math.imul(sample + 1, 0x9e3779b1)) >>> 0;
        const bytes = randomCborBytes(sampleSeed);
        const context = `seed=0x${sampleSeed.toString(16)} sample=${sample}`;
        try {
          const decoded = decodeDeterministicCBOR(bytes);
          expect(encodeDeterministicCBOR(decoded), context).toEqual(bytes);
        } catch (error) {
          expect(error, context).toBeInstanceOf(Error);
        }
        attempts += 1;
      }
    }
    expect(attempts).toBe(SEEDS.length * 32);
  });

  it("keeps V3 record parsing and verification safe under seeded mutations", async () => {
    const original = record.toCBOR();
    let attempts = 0;

    for (const seed of SEEDS) {
      for (const mutation of makeMutationCases(original, seed)) {
        let parsed: MajikSignatureRecordV3 | undefined;
        try {
          parsed = MajikSignatureRecordV3.fromCBOR(mutation.bytes);
        } catch (error) {
          expect(error, mutation.label).toBeInstanceOf(Error);
        }

        if (parsed) {
          let valid = false;
          try {
            valid = (await MajikSignature.verify(
              MESSAGE,
              parsed,
              trustedSigner,
            )).valid;
          } catch {
            // A syntactically accepted but cryptographically unusable mutation is rejected.
            valid = false;
          }
          expect(valid, mutation.label).toBe(false);
        }
        attempts += 1;
      }
    }

    expect(attempts).toBe(SEEDS.length * 12);
  });

  it("keeps V3 envelope parsing and content verification safe under seeded mutations", async () => {
    const original = envelope.toMJKSIGBytes();
    let attempts = 0;

    for (const seed of SEEDS) {
      for (const mutation of makeMutationCases(original, seed ^ 0x56454e56)) {
        let parsed: MajikSignatureEnvelopeV3 | undefined;
        try {
          parsed = await MajikSignatureEnvelopeV3.fromMJKSIG(mutation.bytes);
        } catch (error) {
          expect(error, mutation.label).toBeInstanceOf(Error);
        }

        if (parsed) {
          let valid = false;
          try {
            valid = (await parsed.verify({
              content: MESSAGE,
              expectedSigners: [trustedSigner],
              requireTrustedSigners: true,
              now: new Date(STAMP),
            })).valid;
          } catch {
            // A syntactically accepted but cryptographically unusable mutation is rejected.
            valid = false;
          }
          expect(valid, mutation.label).toBe(false);
        }
        attempts += 1;
      }
    }

    expect(attempts).toBe(SEEDS.length * 12);
  });

  it("keeps V2 MJKSMAP container parsing bounded under seeded mutations", async () => {
    const original = map.toMJKSMAPBytes();
    const expected = map.toJSON();
    let attempts = 0;

    for (const seed of SEEDS) {
      for (const mutation of makeMutationCases(original, seed ^ 0x4d415050)) {
        let parsed: MajikSignatureMapV2 | undefined;
        try {
          parsed = await MajikSignatureMapV2.fromMJKSMAP(mutation.bytes);
        } catch (error) {
          expect(error, mutation.label).toBeInstanceOf(Error);
        }

        if (parsed) {
          expect(parsed.toJSON(), mutation.label).toEqual(expected);
        }
        attempts += 1;
      }
    }

    expect(attempts).toBe(SEEDS.length * 12);
  });

  it("rejects mutated V3 record JSON schemas before verification", () => {
    const source = record.toJSON();
    const mutations: Array<{ label: string; update: (value: Record<string, unknown>) => void }> = [
      { label: "record version", update: (value) => { value.version = 2; } },
      { label: "payload version", update: (value) => { value.payloadVersion = 2; } },
      { label: "signer encoding", update: (value) => { value.signerId = "not-base64"; } },
      { label: "keys type", update: (value) => { value.keys = null; } },
      { label: "signatures type", update: (value) => { value.signatures = "signature"; } },
      { label: "content hash", update: (value) => { value.contentHash = {}; } },
      { label: "policy hash", update: (value) => { value.policyHash = {}; } },
      { label: "timestamp size", update: (value) => { value.timestamp = "x".repeat(10_000); } },
      { label: "unexpected field", update: (value) => { value.injected = true; } },
    ];

    for (const mutation of mutations) {
      const value = JSON.parse(JSON.stringify(source)) as Record<string, unknown>;
      mutation.update(value);
      expect(() => MajikSignatureRecordV3.fromJSON(value), mutation.label).toThrow();
    }
  });
});

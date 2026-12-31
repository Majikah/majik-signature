import { beforeAll, describe, expect, it } from "vitest";
import type { MajikKey } from "@majikah/majik-key";
import { KeyId } from "@majikah/majik-key";

import { getTestKey } from "./helpers/crypto.js";
import { MajikSignature } from "../src/majik-signature.js";
import {
  MajikSignatureProtocolImplementations,
} from "../src/core/implementations/index.js";
import { MajikSignatureRecordV1 } from "../src/protocol/v1/signature.js";
import { MajikSignatureRecordV2 } from "../src/protocol/v2/signature.js";
import { MajikSignatureRecordV3 } from "../src/protocol/v3/signature.js";
import { MajikSignatureEnvelope } from "../src/protocol/v1/envelope.js";
import { MajikSignatureEnvelopeV2 } from "../src/protocol/v2/envelope.js";
import { MajikSignatureEnvelopeV3 } from "../src/protocol/v3/envelope.js";
import { MajikSignatureMap } from "../src/protocol/v1/mjksmap.js";
import { MajikSignatureMapV2 } from "../src/protocol/v2/mjksmap.js";
import { MajikSignatureMapV3 } from "../src/protocol/v3/mjksmap.js";

type JsonModel = {
  readonly version: number;
  toJSON(): unknown;
};

type CborModel = JsonModel & {
  toCBOR(): Uint8Array;
};

function assertJsonRoundTrip<T extends JsonModel>(
  model: T,
  parse: (input: unknown) => T,
  version: 1 | 2 | 3,
): void {
  const json = model.toJSON();
  const parsed = parse(json);

  expect(model.version).toBe(version);
  expect(parsed).toBeInstanceOf(model.constructor as abstract new (...args: never[]) => T);
  expect(parsed.version).toBe(version);
  expect(parsed.toJSON()).toEqual(json);
}

function assertCborRoundTrip<T extends CborModel>(
  model: T,
  parse: (input: Uint8Array | ArrayBuffer) => T,
  version: 1 | 2 | 3,
): void {
  const cbor = model.toCBOR();
  expect(cbor).toBeInstanceOf(Uint8Array);
  expect(cbor.byteLength).toBeGreaterThan(0);

  const parsed = parse(cbor);
  expect(parsed).toBeInstanceOf(model.constructor as abstract new (...args: never[]) => T);
  expect(parsed.version).toBe(version);
  expect(parsed.toJSON()).toEqual(model.toJSON());
}

describe("shared versioned model contract conformance", () => {
  let key: MajikKey;

  beforeAll(async () => {
    key = await getTestKey();
  }, 120000);

  it("round-trips signature records through each version's JSON and CBOR factories", async () => {
    const content = new TextEncoder().encode("shared versioned record conformance");
    const [v1, v2, v3] = await Promise.all([
      MajikSignatureRecordV1.sign(content, key),
      MajikSignatureRecordV2.sign(content, key),
      MajikSignature.sign(content, key),
    ]);

    expect(v1).toBeInstanceOf(MajikSignatureRecordV1);
    expect(v2).toBeInstanceOf(MajikSignatureRecordV2);
    expect(v3).toBeInstanceOf(MajikSignatureRecordV3);

    assertJsonRoundTrip(v1, (input) => MajikSignatureProtocolImplementations.v1.factories.Signature.fromJSON(input), 1);
    assertCborRoundTrip(v1, (input) => MajikSignatureProtocolImplementations.v1.factories.Signature.fromCBOR(input), 1);
    assertJsonRoundTrip(v2, (input) => MajikSignatureProtocolImplementations.v2.factories.Signature.fromJSON(input), 2);
    assertCborRoundTrip(v2, (input) => MajikSignatureProtocolImplementations.v2.factories.Signature.fromCBOR(input), 2);
    assertJsonRoundTrip(v3, (input) => MajikSignatureProtocolImplementations.v3.factories.Signature.fromJSON(input), 3);
    assertCborRoundTrip(v3, (input) => MajikSignatureProtocolImplementations.v3.factories.Signature.fromCBOR(input), 3);
  });

  it("round-trips envelopes through versioned JSON factories and native CBOR parsers", () => {
    const v1 = MajikSignatureEnvelope.empty();
    const v2 = MajikSignatureEnvelopeV2.empty();
    const v3 = MajikSignatureEnvelopeV3.empty(
      { signers: { mode: "open" }, algorithms: { mode: "issuer" } },
      key.fingerprint,
      [KeyId.ED25519, KeyId.ML_DSA_87],
    );

    assertJsonRoundTrip(v1, (input) => MajikSignatureProtocolImplementations.v1.factories.Envelope.fromJSON(input), 1);
    assertCborRoundTrip(v1, (input) => MajikSignatureEnvelope.fromCBOR(input), 1);
    assertJsonRoundTrip(v2, (input) => MajikSignatureProtocolImplementations.v2.factories.Envelope.fromJSON(input), 2);
    assertCborRoundTrip(v2, (input) => MajikSignatureEnvelopeV2.fromCBOR(input), 2);
    assertJsonRoundTrip(v3, (input) => MajikSignatureProtocolImplementations.v3.factories.Envelope.fromJSON(input), 3);
    assertCborRoundTrip(v3, (input) => MajikSignatureEnvelopeV3.fromCBOR(input), 3);
  });

  it("round-trips empty and authenticated manifests through versioned JSON factories", async () => {
    const v1 = MajikSignatureMap.empty();
    const v2 = MajikSignatureMapV2.empty("2027-01-01T00:00:00.000Z");
    const v3 = await MajikSignatureMapV3.create([], key, {
      createdAt: "2027-01-01T00:00:00.000Z",
    });

    assertJsonRoundTrip(v1, (input) => MajikSignatureProtocolImplementations.v1.factories.Map.fromJSON(input), 1);
    assertJsonRoundTrip(v2, (input) => MajikSignatureProtocolImplementations.v2.factories.Map.fromJSON(input), 2);
    assertJsonRoundTrip(v3, (input) => MajikSignatureProtocolImplementations.v3.factories.Map.fromJSON(input), 3);

    expect(v1.size).toBe(0);
    expect(v2.size).toBe(0);
    expect(v3.size).toBe(0);
  });
});

import { beforeAll, describe, expect, it } from "vitest";
import type { MajikKey } from "@majikah/majik-key";
import { KeyId } from "@majikah/majik-key";
import {
  DEFAULT_SIGNATURE_ALGORITHMS,
  SIGNATURE_HANDLER_REGISTRY,
} from "../src/core/signature/index.js";
import { MajikSignatureEnvelope } from "../src/protocol/v1/envelope.js";
import { MajikSignatureEnvelopeV2 } from "../src/protocol/v2/envelope.js";
import { MajikSignatureRecordV2 } from "../src/protocol/v2/signature.js";
import type { EnvelopeHandler } from "../src/protocol/envelope-handler.js";
import type { MajikSignatureJSON } from "../src/protocol/v1/types.js";
import { getTestKey } from "./helpers/crypto.js";

describe("EnvelopeHandler", () => {
  let key: MajikKey;

  beforeAll(async () => {
    key = await getTestKey();
  }, 120000);

  it("is implemented by the legacy V1 envelope and exposes its fixed hybrid profile", () => {
    const envelope: EnvelopeHandler<1, MajikSignatureJSON> =
      MajikSignatureEnvelope.empty();

    expect(envelope.version).toBe(1);
    expect(envelope.signatures).toEqual([]);
    expect(envelope.allowedSigningAlgorithms).toEqual(
      DEFAULT_SIGNATURE_ALGORITHMS,
    );
    expect(envelope.allowedSigningAlgorithms).toEqual([
      KeyId.ED25519,
      KeyId.ML_DSA_87,
    ]);
  });

  it("derives V2 signing algorithms from the effective envelope policy", async () => {
    const registered = SIGNATURE_HANDLER_REGISTRY.list().map(
      (handler) => handler.keyId,
    );
    const openEnvelope: EnvelopeHandler<2, MajikSignatureRecordV2> =
      MajikSignatureEnvelopeV2.empty();

    expect(openEnvelope.version).toBe(2);
    expect(openEnvelope.allowedSigningAlgorithms).toEqual(registered);

    const configured = MajikSignatureEnvelopeV2.empty().withPolicy(
      {
        signers: { mode: "open" },
        algorithms: {
          mode: "allowlist",
          allowedAlgorithms: [KeyId.ED25519, KeyId.ML_DSA_87],
        },
      },
      key.fingerprint,
    );

    expect(configured.allowedSigningAlgorithms).toEqual([
      KeyId.ED25519,
      KeyId.ML_DSA_87,
    ]);

    const selected = [KeyId.ED25519];
    const policyHash = configured.createPolicyHash(selected);
    const issuer = await MajikSignatureRecordV2.sign(
      "envelope algorithm policy",
      key,
      { algorithms: selected, policyHash },
    );
    const committed = configured.withSignature(issuer);

    expect(committed.allowedSigningAlgorithms).toEqual(selected);
    expect(committed.allowedSigningAlgorithms).not.toContain(KeyId.ML_DSA_87);
  });

  it("uses the issuer's committed algorithm set for issuer mode", async () => {
    const configured = MajikSignatureEnvelopeV2.empty().withPolicy(
      {
        signers: { mode: "open" },
        algorithms: { mode: "issuer" },
      },
      key.fingerprint,
    );
    const selected = [KeyId.ML_DSA_87];
    const issuer = await MajikSignatureRecordV2.sign(
      "issuer-selected algorithm profile",
      key,
      {
        algorithms: selected,
        policyHash: configured.createPolicyHash(selected),
      },
    );

    expect(configured.allowedSigningAlgorithms).toEqual(
      SIGNATURE_HANDLER_REGISTRY.list().map((handler) => handler.keyId),
    );
    expect(
      configured.withSignature(issuer).allowedSigningAlgorithms,
    ).toEqual(selected);
  });
});

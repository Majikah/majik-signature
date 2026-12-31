import { beforeAll, describe, expect, it } from "vitest";
import type { MajikKey } from "@majikah/majik-key";
import { getTestKey } from "./helpers/crypto.js";
import { MajikSignature } from "../src/majik-signature.js";
import { MajikSignatureEnvelopeV3 } from "../src/protocol/v3/envelope.js";
import { MajikSignatureRecordV3 } from "../src/protocol/v3/signature.js";
import type { ExpectedSignerV3 } from "../src/protocol/v3/types.js";

const STAMP = "2026-12-31T13:00:00.000Z";

describe("Majik Signature V3 file workflows", () => {
  let issuer: MajikKey;
  let coSigner: MajikKey;

  beforeAll(async () => {
    [issuer, coSigner] = await Promise.all([getTestKey(), getTestKey()]);
  }, 120000);

  function expectedSigner(key: MajikKey): ExpectedSignerV3 {
    return MajikSignatureRecordV3.expectedSignerFromKey(key);
  }

  it("signs, co-signs, verifies, seals, and re-verifies an embedded file", async () => {
    const source = new Blob(["Majik Signature V3 file payload"], { type: "text/plain" });
    const allowed = [expectedSigner(issuer), expectedSigner(coSigner)];
    const first = await MajikSignature.v3.signFile(source, issuer, {
      policy: {
        signers: { mode: "allowlist", allowedSigners: allowed },
        algorithms: { mode: "issuer" },
        requiredSigners: [issuer.fingerprint, coSigner.fingerprint],
        quorum: { minimumSigners: 2 },
      },
      timestamp: STAMP,
    });
    const partial = await MajikSignature.v3.verifyFile(first.blob, {
      expectedSigners: allowed,
      requireTrustedSigners: true,
      now: new Date(STAMP),
    });
    expect(partial.cryptographicallyValid).toBe(true);
    expect(partial.contentVerified).toBe(true);
    expect(partial.verificationMode).toBe("content");
    expect(partial.valid).toBe(false);
    expect(partial.policyEvaluation.missingRequiredSigners).toEqual([coSigner.fingerprint]);

    const completed = await MajikSignature.v3.signFile(first.blob, coSigner, {
      timestamp: STAMP,
    });
    const verified = await MajikSignature.v3.verifyFile(completed.blob, {
      expectedSigners: allowed,
      requireTrustedSigners: true,
      now: new Date(STAMP),
    });
    expect(verified.valid).toBe(true);
    expect(verified.cryptographicallyValid).toBe(true);
    expect(verified.contentVerified).toBe(true);
    expect(verified.verificationMode).toBe("content");

    const sealed = await MajikSignature.v3.sealFile(completed.blob, issuer, { timestamp: STAMP });
    const seal = await MajikSignature.v3.verifySealFile(sealed.blob, {
      expectedSealer: expectedSigner(issuer),
    });
    expect(seal.valid).toBe(true);
    expect(seal.cryptographicallyValid).toBe(true);
    const afterSeal = await MajikSignature.v3.verifyFile(sealed.blob, {
      expectedSigners: allowed,
      expectedSealer: expectedSigner(issuer),
      requireTrustedSigners: true,
      requireTrustedSealer: true,
      now: new Date(STAMP),
    });
    expect(afterSeal.valid).toBe(true);
    expect(afterSeal.contentVerified).toBe(true);
    expect(afterSeal.verificationMode).toBe("content");
    expect(afterSeal.sealIntegrity.valid).toBe(true);
  });

  it("supports detached V3 sidecars and the shared CBOR MJKSIG container", async () => {
    const source = new Blob(["detached V3 content"], { type: "text/plain" });
    const detached = await MajikSignature.v3.signFileDetached(source, issuer, {
      policy: {
        signers: { mode: "open" },
        algorithms: { mode: "issuer" },
      },
      timestamp: STAMP,
    });
    const sidecar = await MajikSignatureEnvelopeV3.fromMJKSIG(detached.mjksig);
    expect(sidecar.toJSON()).toEqual(detached.envelope.toJSON());
    const verified = await MajikSignature.v3.verifyFileDetached(
      detached.blob,
      sidecar,
      { expectedSigners: [expectedSigner(issuer)], requireTrustedSigners: true, now: new Date(STAMP) },
    );
    expect(verified.valid).toBe(true);
  });
});

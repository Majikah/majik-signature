import { describe, expect, it } from "vitest";

import {
  MajikSignatureProtocolImplementations,
  MajikSignatureProtocolImplementationV1,
  MajikSignatureProtocolImplementationV2,
  MajikSignatureProtocolImplementationV3,
} from "../src/core/implementations/index.js";

describe("versioned implementation registry", () => {
  it("registers the three protocol versions with required core implementations", () => {
    expect(MajikSignatureProtocolImplementations.v1).toBe(MajikSignatureProtocolImplementationV1);
    expect(MajikSignatureProtocolImplementations.v2).toBe(MajikSignatureProtocolImplementationV2);
    expect(MajikSignatureProtocolImplementations.v3).toBe(MajikSignatureProtocolImplementationV3);

    for (const [version, implementation] of [
      [1, MajikSignatureProtocolImplementationV1],
      [2, MajikSignatureProtocolImplementationV2],
      [3, MajikSignatureProtocolImplementationV3],
    ] as const) {
      expect(implementation.version).toBe(version);
      expect(implementation.Signature).toBeDefined();
      expect(implementation.Envelope).toBeDefined();
      expect(implementation.Map).toBeDefined();
      expect(implementation.Embed).toBeDefined();
      expect(implementation.Handler).toBeDefined();
      expect(implementation.factories.Signature.fromJSON).toBeTypeOf("function");
      expect(implementation.factories.Signature.fromCBOR).toBeTypeOf("function");
      expect(implementation.factories.Envelope.fromJSON).toBeTypeOf("function");
      expect(implementation.factories.Map.fromJSON).toBeTypeOf("function");
      expect(Object.isFrozen(implementation)).toBe(true);
      expect(Object.isFrozen(implementation.capabilities)).toBe(true);
    }
  });

  it("registers V1's legacy injected-crypto Embed capability without inventing V2/V3 workflows", () => {
    const embed = MajikSignatureProtocolImplementationV1.capabilities.Embed;
    expect(embed.embed).toBeTypeOf("function");
    expect(embed.signAndEmbed).toBeTypeOf("function");
    expect(embed.verify).toBeTypeOf("function");
    expect(embed.verifyDetached).toBeTypeOf("function");
    expect("Batch" in MajikSignatureProtocolImplementationV1.capabilities).toBe(false);
    expect("Session" in MajikSignatureProtocolImplementationV1.capabilities).toBe(false);
    expect("Batch" in MajikSignatureProtocolImplementationV1).toBe(false);
    expect("Session" in MajikSignatureProtocolImplementationV1).toBe(false);
  });

  it("exposes normalized V2 Embed, Batch, streaming, Session and SigningOrder capabilities", () => {
    const capabilities = MajikSignatureProtocolImplementationV2.capabilities;
    expect(capabilities.Embed.signFile).toBeTypeOf("function");
    expect(capabilities.Embed.signFileDetached).toBeTypeOf("function");
    expect(capabilities.Embed.verifyFile).toBeTypeOf("function");
    expect(capabilities.Embed.verifyFileDetached).toBeTypeOf("function");
    expect(capabilities.Batch.sign).toBeTypeOf("function");
    expect(capabilities.Batch.signStream).toBeTypeOf("function");
    expect(capabilities.Batch.verify).toBeTypeOf("function");
    expect(capabilities.Batch.verifyStream).toBeTypeOf("function");
    expect(capabilities.Batch.verifyWithKey).toBeTypeOf("function");
    expect(capabilities.Batch.summarize).toBeTypeOf("function");
    expect(capabilities.Session.signFile).toBeTypeOf("function");
    expect(capabilities.Session.verifyFile).toBeTypeOf("function");
    expect(capabilities.SigningOrder.verify).toBeTypeOf("function");
    expect(MajikSignatureProtocolImplementationV2.Batch).toBeTypeOf("function");
    expect(MajikSignatureProtocolImplementationV2.Session).toBeTypeOf("function");
    expect(MajikSignatureProtocolImplementationV2.Batch).not.toBe(capabilities.Batch);
  });

  it("exposes normalized V3 workflows and V3-only revision/anchor capabilities", () => {
    const capabilities = MajikSignatureProtocolImplementationV3.capabilities;
    expect(capabilities.Embed.signFile).toBeTypeOf("function");
    expect(capabilities.Embed.signFileDetached).toBeTypeOf("function");
    expect(capabilities.Embed.verifyFile).toBeTypeOf("function");
    expect(capabilities.Embed.verifyFileDetached).toBeTypeOf("function");
    expect(capabilities.Batch.sign).toBeTypeOf("function");
    expect(capabilities.Batch.signStream).toBeTypeOf("function");
    expect(capabilities.Batch.verify).toBeTypeOf("function");
    expect(capabilities.Batch.verifyStream).toBeTypeOf("function");
    expect(capabilities.Batch.verifyWithKey).toBeTypeOf("function");
    expect(capabilities.Batch.summarize).toBeTypeOf("function");
    expect(capabilities.Session.signFile).toBeTypeOf("function");
    expect(capabilities.Session.verifyFile).toBeTypeOf("function");
    expect(capabilities.SigningOrder.verify).toBeTypeOf("function");
    expect(capabilities.RevisionChain.build).toBeTypeOf("function");
    expect(capabilities.RevisionChain.verify).toBeTypeOf("function");
    expect(capabilities.ChainAnchor.createRequest).toBeTypeOf("function");
    expect(capabilities.ChainAnchor.verify).toBeTypeOf("function");
    expect(MajikSignatureProtocolImplementationV3.Batch).toBeTypeOf("function");
    expect(MajikSignatureProtocolImplementationV3.Session).toBeTypeOf("function");
    expect(MajikSignatureProtocolImplementationV3.Batch).not.toBe(capabilities.Batch);
  });
});

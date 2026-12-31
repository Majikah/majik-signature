import { MajikSignatureRecordV3 } from "../../../protocol/v3/signature.js";
import { MajikSignatureEnvelopeV3 } from "../../../protocol/v3/envelope.js";
import { MajikSignatureMapV3 } from "../../../protocol/v3/mjksmap.js";
import { MajikSignatureEmbedV3 } from "../../../protocol/v3/embed.js";
import { MajikSignatureBatchV3 } from "../../../protocol/v3/batch.js";
import { MajikSignatureSessionV3 } from "../../../protocol/v3/session.js";
import { MajikSignatureOrderV3 } from "../../../protocol/v3/order.js";
import { buildRevisionChainHashV3, verifyRevisionChainV3 } from "../../../protocol/v3/revisions.js";
import { createChainAnchorRequestV3, verifyChainAnchorV3 } from "../../../protocol/v3/anchor.js";
import { MajikSignatureV3 } from "../../../protocol/v3/handler.js";
import type {
  MajikSignatureEmbedImplementationContract,
  MajikSignatureBatchImplementationContract,
  MajikSignatureStreamingBatchContract,
  MajikSignatureSessionImplementationContract,
  MajikSignatureSessionEmbeddedFileContract,
  MajikSignatureSigningOrderContract,
  MajikSignatureRevisionChainContract,
  MajikSignatureChainAnchorContract,
} from "../contracts/index.js";
import type {
  MajikSignatureProtocolImplementationContract,
  MajikSignatureRecordFactoryContract,
  MajikSignatureEnvelopeFactoryContract,
  MajikSignatureMapFactoryContract,
} from "../contracts/index.js";

const signatureFactory = {
  fromJSON(input: unknown) {
    return MajikSignatureRecordV3.fromJSON(input);
  },
  fromCBOR(input: Uint8Array | ArrayBuffer) {
    return MajikSignatureRecordV3.fromCBOR(input);
  },
} satisfies MajikSignatureRecordFactoryContract<unknown, MajikSignatureRecordV3>;

const envelopeFactory = {
  fromJSON(input: unknown) {
    return MajikSignatureEnvelopeV3.fromJSON(input as Parameters<typeof MajikSignatureEnvelopeV3.fromJSON>[0]);
  },
  fromCBOR(input: Uint8Array | ArrayBuffer) {
    return MajikSignatureEnvelopeV3.fromCBOR(input);
  },
} satisfies MajikSignatureEnvelopeFactoryContract<unknown, MajikSignatureEnvelopeV3>;

const mapFactory = {
  fromJSON(input: unknown) {
    return MajikSignatureMapV3.fromJSON(input as Parameters<typeof MajikSignatureMapV3.fromJSON>[0]);
  },
} satisfies MajikSignatureMapFactoryContract<unknown, MajikSignatureMapV3>;

const factories = Object.freeze({
  Signature: signatureFactory,
  Envelope: envelopeFactory,
  Map: mapFactory,
});

type V3EmbedSignInput = {
  file: Parameters<typeof MajikSignatureEmbedV3.signFile>[0];
  key: Parameters<typeof MajikSignatureEmbedV3.signFile>[1];
  options?: Parameters<typeof MajikSignatureEmbedV3.signFile>[2];
};
type V3EmbedDetachedSignInput = {
  file: Parameters<typeof MajikSignatureEmbedV3.signFileDetached>[0];
  key: Parameters<typeof MajikSignatureEmbedV3.signFileDetached>[1];
  options?: Parameters<typeof MajikSignatureEmbedV3.signFileDetached>[2];
};
type V3EmbedVerifyInput = {
  file: Parameters<typeof MajikSignatureEmbedV3.verifyFile>[0];
  options?: Parameters<typeof MajikSignatureEmbedV3.verifyFile>[1];
};
type V3EmbedDetachedVerifyInput = {
  file: Parameters<typeof MajikSignatureEmbedV3.verifyFileDetached>[0];
  envelope: Parameters<typeof MajikSignatureEmbedV3.verifyFileDetached>[1];
  options?: Parameters<typeof MajikSignatureEmbedV3.verifyFileDetached>[2];
};

const v3EmbedCapabilities = {
  signFile: (input: V3EmbedSignInput) =>
    MajikSignatureEmbedV3.signFile(input.file, input.key, input.options),
  signFileDetached: (input: V3EmbedDetachedSignInput) =>
    MajikSignatureEmbedV3.signFileDetached(input.file, input.key, input.options),
  verifyFile: (input: V3EmbedVerifyInput) =>
    MajikSignatureEmbedV3.verifyFile(input.file, input.options),
  verifyFileDetached: (input: V3EmbedDetachedVerifyInput) =>
    MajikSignatureEmbedV3.verifyFileDetached(input.file, input.envelope, input.options),
} satisfies MajikSignatureEmbedImplementationContract<
  V3EmbedSignInput,
  V3EmbedDetachedSignInput,
  V3EmbedVerifyInput,
  V3EmbedDetachedVerifyInput,
  Awaited<ReturnType<typeof MajikSignatureEmbedV3.signFile>>,
  Awaited<ReturnType<typeof MajikSignatureEmbedV3.signFileDetached>>,
  Awaited<ReturnType<typeof MajikSignatureEmbedV3.verifyFile>>
>;

type V3BatchSignInput = {
  files: Parameters<typeof MajikSignatureBatchV3.signMap>[0];
  signer: Parameters<typeof MajikSignatureBatchV3.signMap>[1];
  options?: Parameters<typeof MajikSignatureBatchV3.signMap>[2];
};
type V3BatchStreamSignInput = {
  files: Parameters<typeof MajikSignatureBatchV3.signMapStream>[0];
  signer: Parameters<typeof MajikSignatureBatchV3.signMapStream>[1];
  options?: Parameters<typeof MajikSignatureBatchV3.signMapStream>[2];
};
type V3BatchVerifyInput = {
  manifest: Parameters<typeof MajikSignatureBatchV3.verifyMap>[0];
  files: Parameters<typeof MajikSignatureBatchV3.verifyMap>[1];
  options?: Parameters<typeof MajikSignatureBatchV3.verifyMap>[2];
};
type V3BatchStreamVerifyInput = {
  manifest: Parameters<typeof MajikSignatureBatchV3.verifyMapStream>[0];
  files: Parameters<typeof MajikSignatureBatchV3.verifyMapStream>[1];
  options?: Parameters<typeof MajikSignatureBatchV3.verifyMapStream>[2];
};
type V3BatchVerifyWithKeyInput = {
  manifest: Parameters<typeof MajikSignatureBatchV3.verifyMapWithKey>[0];
  files: Parameters<typeof MajikSignatureBatchV3.verifyMapWithKey>[1];
  key: Parameters<typeof MajikSignatureBatchV3.verifyMapWithKey>[2];
  options?: Parameters<typeof MajikSignatureBatchV3.verifyMapWithKey>[3];
};
type V3BatchSummaryInput = Parameters<typeof MajikSignatureBatchV3.summarizeBatchVerification>[0];

const v3BatchCapabilities = {
  sign: (input: V3BatchSignInput) =>
    MajikSignatureBatchV3.signMap(input.files, input.signer, input.options),
  signStream: (input: V3BatchStreamSignInput) =>
    MajikSignatureBatchV3.signMapStream(input.files, input.signer, input.options),
  verify: (input: V3BatchVerifyInput) =>
    MajikSignatureBatchV3.verifyMap(input.manifest, input.files, input.options),
  verifyStream: (input: V3BatchStreamVerifyInput) =>
    MajikSignatureBatchV3.verifyMapStream(input.manifest, input.files, input.options),
  verifyWithKey: (input: V3BatchVerifyWithKeyInput) =>
    MajikSignatureBatchV3.verifyMapWithKey(input.manifest, input.files, input.key, input.options),
  summarize: (results: V3BatchSummaryInput) =>
    MajikSignatureBatchV3.summarizeBatchVerification(results),
} satisfies MajikSignatureBatchImplementationContract<
  V3BatchSignInput,
  Awaited<ReturnType<typeof MajikSignatureBatchV3.signMap>>,
  V3BatchVerifyInput,
  Awaited<ReturnType<typeof MajikSignatureBatchV3.verifyMap>>,
  V3BatchVerifyWithKeyInput,
  V3BatchSummaryInput,
  ReturnType<typeof MajikSignatureBatchV3.summarizeBatchVerification>
> & MajikSignatureStreamingBatchContract<
  V3BatchStreamSignInput,
  Awaited<ReturnType<typeof MajikSignatureBatchV3.signMapStream>>,
  V3BatchStreamVerifyInput,
  Awaited<ReturnType<typeof MajikSignatureBatchV3.verifyMapStream>>
>;

type V3SessionSignInput = {
  file: Parameters<typeof MajikSignatureSessionV3.signFileDetached>[0];
  key: Parameters<typeof MajikSignatureSessionV3.signFileDetached>[1];
  options: Parameters<typeof MajikSignatureSessionV3.signFileDetached>[2];
};
type V3SessionEmbeddedSignInput = {
  file: Parameters<typeof MajikSignatureSessionV3.signFile>[0];
  key: Parameters<typeof MajikSignatureSessionV3.signFile>[1];
  options: Parameters<typeof MajikSignatureSessionV3.signFile>[2];
};
type V3SessionVerifyInput = {
  file: Parameters<typeof MajikSignatureSessionV3.verifyFileDetached>[0];
  envelope: Parameters<typeof MajikSignatureSessionV3.verifyFileDetached>[1];
  options: Parameters<typeof MajikSignatureSessionV3.verifyFileDetached>[2];
};
const v3SessionCapabilities = {
  signFile: (input: V3SessionSignInput) =>
    MajikSignatureSessionV3.signFileDetached(input.file, input.key, input.options),
  signFileEmbedded: (input: V3SessionEmbeddedSignInput) =>
    MajikSignatureSessionV3.signFile(input.file, input.key, input.options),
  verifyFile: (input: V3SessionVerifyInput) =>
    MajikSignatureSessionV3.verifyFileDetached(input.file, input.envelope, input.options),
} satisfies MajikSignatureSessionImplementationContract<
  V3SessionSignInput,
  Awaited<ReturnType<typeof MajikSignatureSessionV3.signFileDetached>>,
  V3SessionVerifyInput,
  Awaited<ReturnType<typeof MajikSignatureSessionV3.verifyFileDetached>>
> & MajikSignatureSessionEmbeddedFileContract<
  V3SessionEmbeddedSignInput,
  Awaited<ReturnType<typeof MajikSignatureSessionV3.signFile>>
>;

type V3SigningOrderVerifyInput = {
  order: MajikSignatureOrderV3;
  envelope: Parameters<MajikSignatureOrderV3["verify"]>[0];
  expectedIssuer: Parameters<MajikSignatureOrderV3["verify"]>[1];
  options?: Parameters<MajikSignatureOrderV3["verify"]>[2];
};
const v3SigningOrderCapabilities = {
  verify: (input: V3SigningOrderVerifyInput) =>
    input.order.verify(input.envelope, input.expectedIssuer, input.options),
} satisfies MajikSignatureSigningOrderContract<
  V3SigningOrderVerifyInput,
  Awaited<ReturnType<MajikSignatureOrderV3["verify"]>>
>;

type V3RevisionBuildInput = Parameters<typeof buildRevisionChainHashV3>[0];
type V3RevisionVerifyInput = {
  entries: Parameters<typeof verifyRevisionChainV3>[0];
  expectedSigners: Parameters<typeof verifyRevisionChainV3>[1];
  options?: Parameters<typeof verifyRevisionChainV3>[2];
};
const v3RevisionChainCapabilities = {
  build: (input: V3RevisionBuildInput) => buildRevisionChainHashV3(input),
  verify: (input: V3RevisionVerifyInput) =>
    verifyRevisionChainV3(input.entries, input.expectedSigners, input.options),
} satisfies MajikSignatureRevisionChainContract<
  V3RevisionBuildInput,
  ReturnType<typeof buildRevisionChainHashV3>,
  V3RevisionVerifyInput,
  Awaited<ReturnType<typeof verifyRevisionChainV3>>
>;

type V3AnchorCreateInput = {
  envelope: Parameters<typeof createChainAnchorRequestV3>[0];
  chain: Parameters<typeof createChainAnchorRequestV3>[1];
  network: Parameters<typeof createChainAnchorRequestV3>[2];
  options?: Parameters<typeof createChainAnchorRequestV3>[3];
};
type V3AnchorVerifyInput = {
  envelope: Parameters<typeof verifyChainAnchorV3>[0];
  request: Parameters<typeof verifyChainAnchorV3>[1];
  evidence: Parameters<typeof verifyChainAnchorV3>[2];
  provider: Parameters<typeof verifyChainAnchorV3>[3];
  options?: Parameters<typeof verifyChainAnchorV3>[4];
};
const v3ChainAnchorCapabilities = {
  createRequest: (input: V3AnchorCreateInput) =>
    createChainAnchorRequestV3(input.envelope, input.chain, input.network, input.options),
  verify: (input: V3AnchorVerifyInput) =>
    verifyChainAnchorV3(input.envelope, input.request, input.evidence, input.provider, input.options),
} satisfies MajikSignatureChainAnchorContract<
  V3AnchorCreateInput,
  ReturnType<typeof createChainAnchorRequestV3>,
  V3AnchorVerifyInput,
  Awaited<ReturnType<typeof verifyChainAnchorV3>>
>;

/** V3 descriptor registers all current authenticated workflow capabilities. */
export const MajikSignatureProtocolImplementationV3 = Object.freeze({
  version: 3 as const,
  Signature: MajikSignatureRecordV3,
  Envelope: MajikSignatureEnvelopeV3,
  Map: MajikSignatureMapV3,
  Embed: MajikSignatureEmbedV3,
  Handler: MajikSignatureV3,
  Batch: MajikSignatureBatchV3,
  Session: MajikSignatureSessionV3,
  factories,
  capabilities: Object.freeze({
    Embed: v3EmbedCapabilities,
    Batch: v3BatchCapabilities,
    Session: v3SessionCapabilities,
    SigningOrder: v3SigningOrderCapabilities,
    RevisionChain: v3RevisionChainCapabilities,
    ChainAnchor: v3ChainAnchorCapabilities,
  }),
}) satisfies MajikSignatureProtocolImplementationContract<
  3,
  typeof MajikSignatureRecordV3,
  typeof MajikSignatureEnvelopeV3,
  typeof MajikSignatureMapV3,
  typeof MajikSignatureEmbedV3,
  typeof MajikSignatureV3,
  typeof factories,
  {
    readonly Embed: typeof v3EmbedCapabilities;
    readonly Batch: typeof v3BatchCapabilities;
    readonly Session: typeof v3SessionCapabilities;
    readonly SigningOrder: typeof v3SigningOrderCapabilities;
    readonly RevisionChain: typeof v3RevisionChainCapabilities;
    readonly ChainAnchor: typeof v3ChainAnchorCapabilities;
  },
  typeof MajikSignatureBatchV3,
  typeof MajikSignatureSessionV3
>;

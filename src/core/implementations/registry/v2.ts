import { MajikSignatureRecordV2 } from "../../../protocol/v2/signature.js";
import { MajikSignatureEnvelopeV2 } from "../../../protocol/v2/envelope.js";
import { MajikSignatureMapV2 } from "../../../protocol/v2/mjksmap.js";
import { MajikSignatureEmbedV2 } from "../../../protocol/v2/embed.js";
import { MajikSignatureBatchV2 } from "../../../protocol/v2/batch.js";
import { MajikSignatureSessionV2 } from "../../../protocol/v2/session.js";
import { MajikSignatureV2 } from "../../../protocol/v2/handler.js";
import { verifySignatureOrderV2 } from "../../../protocol/v2/order.js";
import type {
  MajikSignatureEmbedImplementationContract,
  MajikSignatureBatchImplementationContract,
  MajikSignatureStreamingBatchContract,
  MajikSignatureSessionImplementationContract,
  MajikSignatureSigningOrderContract,
} from "../contracts/index.js";
import type {
  MajikSignatureProtocolImplementationContract,
  MajikSignatureRecordFactoryContract,
  MajikSignatureEnvelopeFactoryContract,
  MajikSignatureMapFactoryContract,
} from "../contracts/index.js";

const signatureFactory = {
  fromJSON(input: unknown) {
    return MajikSignatureRecordV2.fromJSON(input);
  },
  fromCBOR(input: Uint8Array | ArrayBuffer) {
    return MajikSignatureRecordV2.fromCBOR(input);
  },
} satisfies MajikSignatureRecordFactoryContract<unknown, MajikSignatureRecordV2>;

const envelopeFactory = {
  fromJSON(input: unknown) {
    return MajikSignatureEnvelopeV2.fromJSON(input as Parameters<typeof MajikSignatureEnvelopeV2.fromJSON>[0]);
  },
  fromCBOR(input: Uint8Array | ArrayBuffer) {
    return MajikSignatureEnvelopeV2.fromCBOR(input);
  },
} satisfies MajikSignatureEnvelopeFactoryContract<unknown, MajikSignatureEnvelopeV2>;

const mapFactory = {
  fromJSON(input: unknown) {
    return MajikSignatureMapV2.fromJSON(input as Parameters<typeof MajikSignatureMapV2.fromJSON>[0]);
  },
} satisfies MajikSignatureMapFactoryContract<unknown, MajikSignatureMapV2>;

const factories = Object.freeze({
  Signature: signatureFactory,
  Envelope: envelopeFactory,
  Map: mapFactory,
});

type V2EmbedSignInput = {
  file: Parameters<typeof MajikSignatureEmbedV2.signFile>[0];
  key: Parameters<typeof MajikSignatureEmbedV2.signFile>[1];
  options?: Parameters<typeof MajikSignatureEmbedV2.signFile>[2];
};
type V2EmbedDetachedSignInput = {
  file: Parameters<typeof MajikSignatureEmbedV2.signFileDetached>[0];
  key: Parameters<typeof MajikSignatureEmbedV2.signFileDetached>[1];
  options?: Parameters<typeof MajikSignatureEmbedV2.signFileDetached>[2];
};
type V2EmbedVerifyInput = {
  file: Parameters<typeof MajikSignatureEmbedV2.verifyFile>[0];
  options?: Parameters<typeof MajikSignatureEmbedV2.verifyFile>[1];
};
type V2EmbedDetachedVerifyInput = {
  file: Parameters<typeof MajikSignatureEmbedV2.verifyFileDetached>[0];
  envelope: Parameters<typeof MajikSignatureEmbedV2.verifyFileDetached>[1];
  options?: Parameters<typeof MajikSignatureEmbedV2.verifyFileDetached>[2];
};

const v2EmbedCapabilities = {
  signFile: (input: V2EmbedSignInput) =>
    MajikSignatureEmbedV2.signFile(input.file, input.key, input.options),
  signFileDetached: (input: V2EmbedDetachedSignInput) =>
    MajikSignatureEmbedV2.signFileDetached(input.file, input.key, input.options),
  verifyFile: (input: V2EmbedVerifyInput) =>
    MajikSignatureEmbedV2.verifyFile(input.file, input.options),
  verifyFileDetached: (input: V2EmbedDetachedVerifyInput) =>
    MajikSignatureEmbedV2.verifyFileDetached(input.file, input.envelope, input.options),
} satisfies MajikSignatureEmbedImplementationContract<
  V2EmbedSignInput,
  V2EmbedDetachedSignInput,
  V2EmbedVerifyInput,
  V2EmbedDetachedVerifyInput,
  Awaited<ReturnType<typeof MajikSignatureEmbedV2.signFile>>,
  Awaited<ReturnType<typeof MajikSignatureEmbedV2.signFileDetached>>,
  Awaited<ReturnType<typeof MajikSignatureEmbedV2.verifyFile>>
>;

type V2BatchSignInput = {
  files: Parameters<typeof MajikSignatureBatchV2.signBatchDetached>[0];
  key: Parameters<typeof MajikSignatureBatchV2.signBatchDetached>[1];
  options?: Parameters<typeof MajikSignatureBatchV2.signBatchDetached>[2];
};
type V2BatchStreamSignInput = {
  files: Parameters<typeof MajikSignatureBatchV2.signBatchDetachedStream>[0];
  key: Parameters<typeof MajikSignatureBatchV2.signBatchDetachedStream>[1];
  options?: Parameters<typeof MajikSignatureBatchV2.signBatchDetachedStream>[2];
};
type V2BatchVerifyInput = {
  map: Parameters<typeof MajikSignatureBatchV2.verifyFilesFromMjksMap>[0];
  files: Parameters<typeof MajikSignatureBatchV2.verifyFilesFromMjksMap>[1];
  options?: Parameters<typeof MajikSignatureBatchV2.verifyFilesFromMjksMap>[2];
};
type V2BatchStreamVerifyInput = {
  map: Parameters<typeof MajikSignatureBatchV2.verifyFilesFromMjksMapStream>[0];
  files: Parameters<typeof MajikSignatureBatchV2.verifyFilesFromMjksMapStream>[1];
  options?: Parameters<typeof MajikSignatureBatchV2.verifyFilesFromMjksMapStream>[2];
};
type V2BatchVerifyWithKeyInput = {
  map: Parameters<typeof MajikSignatureBatchV2.verifyFilesFromMjksMapWithKey>[0];
  files: Parameters<typeof MajikSignatureBatchV2.verifyFilesFromMjksMapWithKey>[1];
  key: Parameters<typeof MajikSignatureBatchV2.verifyFilesFromMjksMapWithKey>[2];
  options?: Parameters<typeof MajikSignatureBatchV2.verifyFilesFromMjksMapWithKey>[3];
};
type V2BatchSummaryInput = Parameters<typeof MajikSignatureBatchV2.summarizeBatchVerification>[0];

const v2BatchCapabilities = {
  sign: (input: V2BatchSignInput) =>
    MajikSignatureBatchV2.signBatchDetached(input.files, input.key, input.options),
  signStream: (input: V2BatchStreamSignInput) =>
    MajikSignatureBatchV2.signBatchDetachedStream(input.files, input.key, input.options),
  verify: (input: V2BatchVerifyInput) =>
    MajikSignatureBatchV2.verifyFilesFromMjksMap(input.map, input.files, input.options),
  verifyStream: (input: V2BatchStreamVerifyInput) =>
    MajikSignatureBatchV2.verifyFilesFromMjksMapStream(input.map, input.files, input.options),
  verifyWithKey: (input: V2BatchVerifyWithKeyInput) =>
    MajikSignatureBatchV2.verifyFilesFromMjksMapWithKey(input.map, input.files, input.key, input.options),
  summarize: (results: V2BatchSummaryInput) =>
    MajikSignatureBatchV2.summarizeBatchVerification(results),
} satisfies MajikSignatureBatchImplementationContract<
  V2BatchSignInput,
  Awaited<ReturnType<typeof MajikSignatureBatchV2.signBatchDetached>>,
  V2BatchVerifyInput,
  Awaited<ReturnType<typeof MajikSignatureBatchV2.verifyFilesFromMjksMap>>,
  V2BatchVerifyWithKeyInput,
  V2BatchSummaryInput,
  ReturnType<typeof MajikSignatureBatchV2.summarizeBatchVerification>
> & MajikSignatureStreamingBatchContract<
  V2BatchStreamSignInput,
  Awaited<ReturnType<typeof MajikSignatureBatchV2.signBatchDetachedStream>>,
  V2BatchStreamVerifyInput,
  Awaited<ReturnType<typeof MajikSignatureBatchV2.verifyFilesFromMjksMapStream>>
>;

type V2SessionSignInput = {
  file: Parameters<typeof MajikSignatureSessionV2.signFile>[0];
  key: Parameters<typeof MajikSignatureSessionV2.signFile>[1];
  options: Parameters<typeof MajikSignatureSessionV2.signFile>[2];
};
type V2SessionVerifyInput = {
  file: Parameters<typeof MajikSignatureSessionV2.verifyFile>[0];
  envelope: Parameters<typeof MajikSignatureSessionV2.verifyFile>[1];
  options: Parameters<typeof MajikSignatureSessionV2.verifyFile>[2];
};

const v2SessionCapabilities = {
  signFile: (input: V2SessionSignInput) =>
    MajikSignatureSessionV2.signFile(input.file, input.key, input.options),
  verifyFile: (input: V2SessionVerifyInput) =>
    MajikSignatureSessionV2.verifyFile(input.file, input.envelope, input.options),
} satisfies MajikSignatureSessionImplementationContract<
  V2SessionSignInput,
  Awaited<ReturnType<typeof MajikSignatureSessionV2.signFile>>,
  V2SessionVerifyInput,
  Awaited<ReturnType<typeof MajikSignatureSessionV2.verifyFile>>
>;

type V2OrderInput = {
  envelope: Parameters<typeof verifySignatureOrderV2>[0];
  originalBytes: Parameters<typeof verifySignatureOrderV2>[1];
  expectedOrder: Parameters<typeof verifySignatureOrderV2>[2];
  options?: Parameters<typeof verifySignatureOrderV2>[3];
};
const v2SigningOrderCapabilities = {
  verify: (input: V2OrderInput) =>
    verifySignatureOrderV2(input.envelope, input.originalBytes, input.expectedOrder, input.options),
} satisfies MajikSignatureSigningOrderContract<
  V2OrderInput,
  Awaited<ReturnType<typeof verifySignatureOrderV2>>
>;

/** V2 descriptor preserves its native MJKSMAP, batch, session and order APIs. */
export const MajikSignatureProtocolImplementationV2 = Object.freeze({
  version: 2 as const,
  Signature: MajikSignatureRecordV2,
  Envelope: MajikSignatureEnvelopeV2,
  Map: MajikSignatureMapV2,
  Embed: MajikSignatureEmbedV2,
  Handler: MajikSignatureV2,
  Batch: MajikSignatureBatchV2,
  Session: MajikSignatureSessionV2,
  factories,
  capabilities: Object.freeze({
    Embed: v2EmbedCapabilities,
    Batch: v2BatchCapabilities,
    Session: v2SessionCapabilities,
    SigningOrder: v2SigningOrderCapabilities,
  }),
}) satisfies MajikSignatureProtocolImplementationContract<
  2,
  typeof MajikSignatureRecordV2,
  typeof MajikSignatureEnvelopeV2,
  typeof MajikSignatureMapV2,
  typeof MajikSignatureEmbedV2,
  typeof MajikSignatureV2,
  typeof factories,
  {
    readonly Embed: typeof v2EmbedCapabilities;
    readonly Batch: typeof v2BatchCapabilities;
    readonly Session: typeof v2SessionCapabilities;
    readonly SigningOrder: typeof v2SigningOrderCapabilities;
  },
  typeof MajikSignatureBatchV2,
  typeof MajikSignatureSessionV2
>;

import { MajikSignatureRecordV1 } from "../../../protocol/v1/signature.js";
import { MajikSignatureEnvelope } from "../../../protocol/v1/envelope.js";
import { MajikSignatureMap } from "../../../protocol/v1/mjksmap.js";
import { MajikSignatureEmbedV1 } from "../../../protocol/v1/embed.js";
import { MajikSignatureV1 } from "../../../protocol/v1/handler.js";
import type { MajikSignatureJSON } from "../../../protocol/v1/types.js";
import type { MajikSignatureLegacyEmbedImplementationContract } from "../contracts/embed.contract.js";
import type {
  MajikSignatureProtocolImplementationContract,
  MajikSignatureRecordFactoryContract,
  MajikSignatureEnvelopeFactoryContract,
  MajikSignatureMapFactoryContract,
} from "../contracts/index.js";

const signatureFactory = {
  fromJSON(input: unknown) {
    return MajikSignatureRecordV1.fromJSON(input as MajikSignatureJSON | string);
  },
  fromCBOR(input: Uint8Array | ArrayBuffer) {
    return MajikSignatureRecordV1.fromCBOR(input);
  },
} satisfies MajikSignatureRecordFactoryContract<unknown, MajikSignatureRecordV1>;

const envelopeFactory = {
  fromJSON(input: unknown) {
    return MajikSignatureEnvelope.fromJSON(
      input as Parameters<typeof MajikSignatureEnvelope.fromJSON>[0],
    );
  },
} satisfies MajikSignatureEnvelopeFactoryContract<unknown, MajikSignatureEnvelope>;

const mapFactory = {
  fromJSON(input: unknown) {
    return MajikSignatureMap.fromJSON(input as Parameters<typeof MajikSignatureMap.fromJSON>[0]);
  },
} satisfies MajikSignatureMapFactoryContract<unknown, MajikSignatureMap>;

const factories = Object.freeze({
  Signature: signatureFactory,
  Envelope: envelopeFactory,
  Map: mapFactory,
});

type V1EmbedMethod = typeof MajikSignatureEmbedV1;
type V1EmbedInput = {
  file: Parameters<V1EmbedMethod["embed"]>[0];
  signature: Parameters<V1EmbedMethod["embed"]>[1];
  options?: Parameters<V1EmbedMethod["embed"]>[2];
};
type V1SignAndEmbedInput = {
  file: Parameters<V1EmbedMethod["signAndEmbed"]>[0];
  key: Parameters<V1EmbedMethod["signAndEmbed"]>[1];
  cryptoAdapter: Parameters<V1EmbedMethod["signAndEmbed"]>[2];
  options?: Parameters<V1EmbedMethod["signAndEmbed"]>[3];
  debug?: Parameters<V1EmbedMethod["signAndEmbed"]>[4];
};
type V1VerifyInput = {
  file: Parameters<V1EmbedMethod["verify"]>[0];
  publicKeys: Parameters<V1EmbedMethod["verify"]>[1];
  cryptoAdapter: Parameters<V1EmbedMethod["verify"]>[2];
  options?: Parameters<V1EmbedMethod["verify"]>[3];
  debug?: Parameters<V1EmbedMethod["verify"]>[4];
};
type V1VerifyDetachedInput = {
  file: Parameters<V1EmbedMethod["verifyDetached"]>[0];
  envelope: Parameters<V1EmbedMethod["verifyDetached"]>[1];
  publicKeys: Parameters<V1EmbedMethod["verifyDetached"]>[2];
  cryptoAdapter: Parameters<V1EmbedMethod["verifyDetached"]>[3];
  options?: Parameters<V1EmbedMethod["verifyDetached"]>[4];
  debug?: Parameters<V1EmbedMethod["verifyDetached"]>[5];
};

const v1EmbedCapabilities = {
  embed: (input: V1EmbedInput) =>
    MajikSignatureEmbedV1.embed(input.file, input.signature, input.options),
  signAndEmbed: (input: V1SignAndEmbedInput) =>
    MajikSignatureEmbedV1.signAndEmbed(
      input.file,
      input.key,
      input.cryptoAdapter,
      input.options,
      input.debug,
    ),
  verify: (input: V1VerifyInput) =>
    MajikSignatureEmbedV1.verify(
      input.file,
      input.publicKeys,
      input.cryptoAdapter,
      input.options,
      input.debug,
    ),
  verifyDetached: (input: V1VerifyDetachedInput) =>
    MajikSignatureEmbedV1.verifyDetached(
      input.file,
      input.envelope,
      input.publicKeys,
      input.cryptoAdapter,
      input.options,
      input.debug,
    ),
} satisfies MajikSignatureLegacyEmbedImplementationContract<
  V1EmbedInput,
  V1SignAndEmbedInput,
  V1VerifyInput,
  V1VerifyDetachedInput,
  Awaited<ReturnType<V1EmbedMethod["embed"]>>,
  Awaited<ReturnType<V1EmbedMethod["signAndEmbed"]>>,
  Awaited<ReturnType<V1EmbedMethod["verify"]>>
>;

/**
 * V1 implementation descriptor.
 *
 * V1 has file/session behavior integrated into its legacy record/embed surface;
 * it does not advertise standalone V2/V3 batch or session modules.
 */
export const MajikSignatureProtocolImplementationV1 = Object.freeze({
  version: 1 as const,
  Signature: MajikSignatureRecordV1,
  Envelope: MajikSignatureEnvelope,
  Map: MajikSignatureMap,
  Embed: MajikSignatureEmbedV1,
  Handler: MajikSignatureV1,
  factories,
  capabilities: Object.freeze({ Embed: v1EmbedCapabilities }),
}) satisfies MajikSignatureProtocolImplementationContract<
  1,
  typeof MajikSignatureRecordV1,
  typeof MajikSignatureEnvelope,
  typeof MajikSignatureMap,
  typeof MajikSignatureEmbedV1,
  typeof MajikSignatureV1,
  typeof factories,
  {
    readonly Embed: typeof v1EmbedCapabilities;
  }
>;

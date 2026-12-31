import { MajikSignatureRecordV1 } from "../../../protocol/v1/signature.js";
import { MajikSignatureEnvelope } from "../../../protocol/v1/envelope.js";
import { MajikSignatureMap } from "../../../protocol/v1/mjksmap.js";
import { MajikSignatureEmbedV1 } from "../../../protocol/v1/embed.js";
import { MajikSignatureV1 } from "../../../protocol/v1/handler.js";
import type { MajikSignatureJSON } from "../../../protocol/v1/types.js";
import type { MjksMapJSON } from "../../../protocol/v1/mjksmap.js";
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
    return MajikSignatureMap.fromJSON(input as MjksMapJSON | string);
  },
} satisfies MajikSignatureMapFactoryContract<unknown, MajikSignatureMap>;

const factories = Object.freeze({
  Signature: signatureFactory,
  Envelope: envelopeFactory,
  Map: mapFactory,
});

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
  capabilities: Object.freeze({}),
}) satisfies MajikSignatureProtocolImplementationContract<
  1,
  typeof MajikSignatureRecordV1,
  typeof MajikSignatureEnvelope,
  typeof MajikSignatureMap,
  typeof MajikSignatureEmbedV1,
  typeof MajikSignatureV1,
  typeof factories,
  Record<string, never>
>;

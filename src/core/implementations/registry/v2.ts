import { MajikSignatureRecordV2 } from "../../../protocol/v2/signature.js";
import { MajikSignatureEnvelopeV2 } from "../../../protocol/v2/envelope.js";
import { MajikSignatureMapV2 } from "../../../protocol/v2/mjksmap.js";
import { MajikSignatureEmbedV2 } from "../../../protocol/v2/embed.js";
import { MajikSignatureBatchV2 } from "../../../protocol/v2/batch.js";
import { MajikSignatureSessionV2 } from "../../../protocol/v2/session.js";
import { MajikSignatureV2 } from "../../../protocol/v2/handler.js";
import { verifySignatureOrderV2 } from "../../../protocol/v2/order.js";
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

/** V2 descriptor preserves its native MJKSMAP, batch, session and order APIs. */
export const MajikSignatureProtocolImplementationV2 = Object.freeze({
  version: 2 as const,
  Signature: MajikSignatureRecordV2,
  Envelope: MajikSignatureEnvelopeV2,
  Map: MajikSignatureMapV2,
  Embed: MajikSignatureEmbedV2,
  Handler: MajikSignatureV2,
  factories,
  capabilities: Object.freeze({
    Batch: MajikSignatureBatchV2,
    Session: MajikSignatureSessionV2,
    SigningOrder: Object.freeze({ verify: verifySignatureOrderV2 }),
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
    readonly Batch: typeof MajikSignatureBatchV2;
    readonly Session: typeof MajikSignatureSessionV2;
    readonly SigningOrder: { readonly verify: typeof verifySignatureOrderV2 };
  }
>;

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

/** V3 descriptor registers all current authenticated workflow capabilities. */
export const MajikSignatureProtocolImplementationV3 = Object.freeze({
  version: 3 as const,
  Signature: MajikSignatureRecordV3,
  Envelope: MajikSignatureEnvelopeV3,
  Map: MajikSignatureMapV3,
  Embed: MajikSignatureEmbedV3,
  Handler: MajikSignatureV3,
  factories,
  capabilities: Object.freeze({
    Batch: MajikSignatureBatchV3,
    Session: MajikSignatureSessionV3,
    SigningOrder: MajikSignatureOrderV3,
    RevisionChain: Object.freeze({
      buildHash: buildRevisionChainHashV3,
      verify: verifyRevisionChainV3,
    }),
    ChainAnchor: Object.freeze({
      createRequest: createChainAnchorRequestV3,
      verify: verifyChainAnchorV3,
    }),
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
    readonly Batch: typeof MajikSignatureBatchV3;
    readonly Session: typeof MajikSignatureSessionV3;
    readonly SigningOrder: typeof MajikSignatureOrderV3;
    readonly RevisionChain: {
      readonly buildHash: typeof buildRevisionChainHashV3;
      readonly verify: typeof verifyRevisionChainV3;
    };
    readonly ChainAnchor: {
      readonly createRequest: typeof createChainAnchorRequestV3;
      readonly verify: typeof verifyChainAnchorV3;
    };
  }
>;

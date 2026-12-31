import { MajikSignatureProtocolImplementationV1 } from "./v1.js";
import { MajikSignatureProtocolImplementationV2 } from "./v2.js";
import { MajikSignatureProtocolImplementationV3 } from "./v3.js";

/** Canonical registry of supported versioned protocol implementations. */
export const MajikSignatureProtocolImplementations = Object.freeze({
  v1: MajikSignatureProtocolImplementationV1,
  v2: MajikSignatureProtocolImplementationV2,
  v3: MajikSignatureProtocolImplementationV3,
});

export {
  MajikSignatureProtocolImplementationV1,
  MajikSignatureProtocolImplementationV2,
  MajikSignatureProtocolImplementationV3,
};

/**
 * Backwards-compatible import path for envelope contracts.
 * Canonical definitions live under src/core/implementations/contracts.
 */
import type {
  MajikSignatureEnvelopeContract,
  EnvelopeSigningAlgorithmContract,
} from "../core/implementations/contracts/envelope.contract.js";

/** Historical V1/V2 envelope contract including the algorithm-policy view. */
export interface EnvelopeHandler<
  TVersion extends 1 | 2 | 3,
  TSignature,
> extends
  MajikSignatureEnvelopeContract<TVersion, TSignature, unknown>,
  EnvelopeSigningAlgorithmContract<string | import("@majikah/majik-key").KeyId> {}

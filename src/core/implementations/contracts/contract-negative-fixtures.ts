/**
 * Compile-time negative fixtures for the shared implementation contracts.
 *
 * These aliases intentionally model incomplete implementations. If a required
 * member is removed from a contract, the corresponding Reject assertion fails
 * during the normal TypeScript build.
 */
import type {
  MajikSignatureRecordContract,
  MajikSignatureEnvelopeContract,
  MajikSignatureMapContract,
  MajikSignatureRecordFactoryContract,
  MajikSignatureProtocolFactoriesContract,
  MajikSignatureProtocolImplementationContract,
} from "./index.js";

type Reject<T extends false> = T;

type IncompleteRecord = {
  readonly version: 3;
  readonly signerId: string;
  readonly contentHash: unknown;
  toJSON(): unknown;
  serialize(): string;
};
export type RecordRequiresBinarySerialization =
  Reject<IncompleteRecord extends MajikSignatureRecordContract<3, string, unknown, unknown> ? true : false>;

type IncompleteEnvelope = {
  readonly signatures: readonly [];
  toJSON(): unknown;
};
export type EnvelopeRequiresVersion =
  Reject<IncompleteEnvelope extends MajikSignatureEnvelopeContract<3, unknown, unknown> ? true : false>;

type IncompleteMap = {
  readonly version: 3;
  readonly createdAt: string;
  readonly entries: readonly [];
  toJSON(): unknown;
};
export type MapRequiresSize =
  Reject<IncompleteMap extends MajikSignatureMapContract<3, unknown, unknown> ? true : false>;

type IncompleteRecordFactory = {
  fromJSON(input: unknown): unknown;
};
export type RecordFactoryRequiresCBOR =
  Reject<IncompleteRecordFactory extends MajikSignatureRecordFactoryContract<unknown, unknown> ? true : false>;

type WorkflowFactories = MajikSignatureProtocolFactoriesContract<
  unknown,
  unknown,
  unknown
>;
type WorkflowCapabilities = {
  readonly Batch: unknown;
  readonly Session: unknown;
};
type V2WorkflowDescriptor = MajikSignatureProtocolImplementationContract<
  2,
  unknown,
  unknown,
  unknown,
  unknown,
  unknown,
  WorkflowFactories,
  WorkflowCapabilities,
  unknown,
  unknown
>;
type DescriptorMissingBatch = Omit<V2WorkflowDescriptor, "Batch">;
type DescriptorMissingSession = Omit<V2WorkflowDescriptor, "Session">;
export type DescriptorRequiresBatchClass =
  Reject<DescriptorMissingBatch extends V2WorkflowDescriptor ? true : false>;
export type DescriptorRequiresSessionClass =
  Reject<DescriptorMissingSession extends V2WorkflowDescriptor ? true : false>;

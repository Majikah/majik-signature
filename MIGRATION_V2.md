# Historical migration to Majik Signature 2.0

> **Historical guide for the 2.0.0 release.** This document describes the transition from the V1-default API to the V2-default API as it existed in Majik Signature 2.0. It is retained for applications migrating older V1 integrations. In 3.0.0, the package root and CLI default to V3 for new raw records and supported single-file workflows. Use [MIGRATION_V3.md](./MIGRATION_V3.md) for current migration guidance, and select `MajikSignature.v2` / `--v2` explicitly for V2-only capabilities and legacy V2 operations.

The examples and CLI defaults below describe the 2.0.0 release; they are not instructions for the 3.0.0 default protocol route.

Majik Signature 2.0 made the algorithm-agile V2 protocol the default for new
signatures at that release. The root API then had one unsuffixed method surface;
V1 operations were available under the explicit `MajikSignature.v1` handler.

## Default API changes

The following root calls now create and process v2 records:

~~~ts
const record = await MajikSignature.sign(content, key);
const signer = MajikSignature.expectedSignerFromKey(key);
const result = await MajikSignature.verify(content, record, signer);

const signedFile = await MajikSignature.signFile(file, key);
const fileResult = await MajikSignature.verifyFile(signedFile.blob, {
  expectedSigners: [signer],
});
~~~

The root facade uses two distinct behavior groups:

- **Version-aware record operations:** `fromJSON`, `deserialize`, `fromCBOR`, `fromCompact`, `verify`, `verifyStream`, `verifyCommitment`, `verifyDigest`, and `verifyWithKey` inspect the declared record version and dispatch to the matching parser or verifier. Unsupported or missing versions are rejected; a failed V2 verification is never retried as V1.
- **V2-default creation and workflow operations:** signing, streaming signing, file embedding/detachment, envelopes, sessions, timestamps, and batch workflows use V2. They do not become V1 operations merely because a legacy record is supplied elsewhere in an application.

The root methods are `sign`, `signStream`, `verify`, `verifyStream`,
`verifyCommitment`, `verifyDigest`, `verifyWithKey`, `fromJSON`,
`deserialize`, `fromCBOR`, `fromCompact`, `getProtocolVersion`,
`expectedSignerFromKey`, `signFile`, `signFileDetached`,
`verifyFile`, `verifyFileDetached`, `signBatchDetached`,
`signBatchDetachedStream`, `verifyFilesFromMjksMap`,
`verifyFilesFromMjksMapStream`, `verifyFilesFromMjksMapWithKey`,
`summarizeBatchVerification`, `extractEnvelope`, `sealFile`,
`signSessionFile`, `verifySessionFile`, and `signTSA`. There are no
root-level `*V2` method suffixes.

## Batch workflow parity

The V2-default root facade now includes detached batch workflows equivalent
to the established V1 batch operations:

- `signBatchDetached(files, key, options?)` creates one V2 MJKSMAP or
  separate MJKSIG sidecars.
- `signBatchDetachedStream(files, key, options?)` signs exact one-shot byte
  sources sequentially with bounded-memory hashing.
- `verifyFilesFromMjksMap(map, files, options?)` and
  `verifyFilesFromMjksMapStream(map, files, options?)` report per-file
  verified, invalid, tampered, and not-in-map outcomes, including
  content-hash relocation.
- `verifyFilesFromMjksMapWithKey()` and
  `summarizeBatchVerification()` provide the key convenience and aggregate
  result helpers.

The V2 methods write and verify V2 envelopes and schema-v2 MJKSMAP manifests;
they do not create V1 wire records. Streaming signing inputs must be the exact
canonical unsigned bytes because a one-shot source cannot be inspected and
stripped after it has been consumed.

## Explicit V1 compatibility

Use the V1 handler for existing integrations that must continue to write the
legacy v1 schema:

~~~ts
const legacy = await MajikSignature.v1.sign(content, key);
const publicKeys = MajikSignature.v1.publicKeysFromMajikKey(key);
const verified = MajikSignature.v1.verify(content, legacy, publicKeys);

const legacyFile = await MajikSignature.v1.signFile(file, key);
const legacyFileVerification = await MajikSignature.v1.verifyFile(
  legacyFile.blob,
  key,
);
~~~

The dedicated versioned entry points are also available:

~~~ts
import {
  MajikSignatureV1,
  MajikSignatureRecordV1,
} from "@majikah/majik-signature/v1";

import {
  MajikSignatureV2,
  MajikSignatureRecordV2,
} from "@majikah/majik-signature/v2";
~~~

`MajikSignatureV1` and `MajikSignatureV2` are handler classes. Instantiate
them directly only when you need an independent protocol handler; the root
facade already exposes singleton handler instances as `MajikSignature.v1`
and `MajikSignature.v2`. The `MajikSignatureRecordV1` and
`MajikSignatureRecordV2` classes represent immutable wire records, not
orchestrators.

## ProtocolHandler

Both handlers implement the generic `ProtocolHandler` contract. Operations
accept named input objects so each operation has a dedicated, extensible input
shape and future fields do not require positional argument changes. For
example:

~~~ts
const signature = await MajikSignature.v2.sign({
  content,
  key,
  options: { algorithms: [KeyId.ML_DSA_87] },
});

const verified = await MajikSignature.v2.verify({
  content,
  signature,
  signer: MajikSignature.v2.expectedSignerFromKey({
    key,
    algorithms: [KeyId.ML_DSA_87],
  }),
});
~~~

File operations follow the same pattern:

~~~ts
const signed = await MajikSignature.v2.signFile({
  file,
  key,
  options: {
    algorithms: [KeyId.ML_DSA_87],
    policy: {
      signers: { mode: "open" },
      algorithms: { mode: "issuer" },
    },
  },
});
~~~

Deprecated positional overloads remain available on the concrete handlers
for source compatibility. The contract keeps each protocol's trusted-signer
shape, record, options, verification result, and TSA model strongly typed.
The common method names do not imply that v1 and v2 records or policies are
interchangeable.

## Unified V2 envelope policy

V2 groups envelope-level authorization and algorithm rules in one
issuer-controlled object. The policy schema has its own version, separate
from the signature protocol version:

~~~ts
policy: {
  version: 1,
  issuerSignerId: issuer.fingerprint,
  signers: { mode: "allowlist", allowedSigners },
  algorithms: { mode: "issuer" },
}
~~~

When creating a new envelope through file or SignRoom signing, configure the
rules through `options.policy`. The SDK sets `version: 1` and binds the
issuer identity from the first signing key.

- `policy.signers` controls signer admission. Choose `open` or an
  `allowlist` containing `ExpectedSignerV2` entries with exact public keys.
- `policy.algorithms` controls signature profiles. The default
  `{ mode: "issuer" }` requires every later signer to use the exact algorithm
  set selected by the issuer. `allowlist` permits any non-empty subset of
  `allowedAlgorithms`; `open` allows any registered algorithm set.
- `options.algorithms` selects the issuer's own profile. Undefined means
  Ed25519 + ML-DSA-87; an array with one identifier selects only that
  algorithm.

Only the first signer can establish the policy. The issuer's V2 record
contains one `policyHash` committing to all policy sections and the issuer's
algorithm set. Editing the policy after issuance invalidates
`policyIntegrity`. JSON, CBOR, and envelope seals all retain the same policy
object.

The older `expectedSigners` option remains as a deprecated alias for
`policy.signers` when creating a new envelope. Prefer `policy` for new
integrations. For file verification, `expectedSigners` remains the caller's
trusted public-key input.

Older V2 envelopes with the previous standalone signer allowlist are read as
policy schema version 0. Their original `allowlistHash` commitment is still
verified. New envelopes write the unified schema version 1.

## Compact V2 signatures

V2 records retain compact transport helpers:

- `record.toCompact()` creates a keyless compact representation.
- `MajikSignatureRecordV2.fromCompact(compact, expectedSigner)` restores the
  full record after resolving its exact public-key set from a trusted source.
- `MajikSignatureRecordV2.verifyCompact(content, compact, expectedSigner)`
  verifies without accepting public keys from the compact payload.
- `MajikSignature.fromCompact()` and `MajikSignature.verifyCompact()`
  dispatch by the explicit compact version, preserving V1 compatibility.

The compact record preserves the algorithm list, hash descriptors, and signed
commitments, including `policyHash`; it does not embed public keys.

## Version-aware verification and migration

The root facade parses the declared signature schema and dispatches only to
that version. Missing or unsupported schema versions are rejected. A v2
verification failure is never retried as v1.

Use `MajikSignature.migrateV1ToV2(record)` to normalize a validated v1
signature into the v2 runtime representation. Migration preserves
`payloadVersion: 1` and the original signed payload semantics. It does not
re-sign historical data. New writes made by the v2 handler use the v2 payload.

V1 and V2 serializers remain separate. Applications should not manually
rewrite a v1 record's version field to make it appear to be a v2 record.

## CLI migration

The CLI defaults to V2 for signing, verification, and sealing. Use `--v1`
when deliberately writing a legacy V1 artifact or selecting the V1-only
verification path; `--v2` remains accepted as an explicit alias for the
default. The V2 `sign` command accepts repeatable `--algorithm <keyId>` and
`--hash-algorithm <hashId>` options. The V2 `seal` command accepts
`--hash-algorithm <hashId>`; V2 content hashes default to SHA-256 and V2 seal
commitments default to SHA3-512. These selectors are not V1 options.

The CLI reads `--tsa-token` from a JSON file containing a pre-issued Majik
Timestamp object. A V2 token is digest-bound and may only be attached to one
detached file; it cannot be reused across files or supplied to folder/map
creation. The legacy V1 path accepts a TSA token for detached signing or
MJKSMAP co-signing, but not initial map creation. For multi-file workflows,
issue a separate token for each digest using the SDK APIs.

## Experimental image stamp

Image-stamp steganography is exported through
`@majikah/majik-signature/experimental` and
`@majikah/majik-signature/experimental/stamp`. The image wire format remains
the existing experimental v1 design and is not part of the stable v2
protocol contract.


## V3 and the 3.0.0 release

This section records the migration target that became the 3.0.0 package default. New raw-record and single-file operations now use V3 through the package root; `MajikSignature.v2` and `MajikSignature.v1` remain explicit compatibility handlers.

V3 signs deterministic-CBOR payloads, requires every co-signer to include the same issuer-authenticated policy hash, and represents a seal as a separate V3 signature. It does not modify historical V1/V2 signature bytes. See [MIGRATION_V3.md](./MIGRATION_V3.md) and [V3_PROTOCOL_SPEC.md](./V3_PROTOCOL_SPEC.md).

V3 adds separate, versioned SDK protocols for authenticated MJKSMAP/batch, SignRoom, timestamp attestations, revision chains, signing-order attestations, and seal-bound chain-anchor requests. These are not wire-compatible upgrades of their V1/V2 counterparts: legacy artifacts and implementations remain available through the explicit versioned handlers. The 3.0.0 CLI exposes only part of the V3 SDK surface; folder/MJKSMAP/batch, SignRoom, and signing-order commands continue to use `--v2`. See [V3_COMPATIBILITY_MATRIX.md](./V3_COMPATIBILITY_MATRIX.md) for exact routing.

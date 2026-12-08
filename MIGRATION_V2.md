# Migrating to Majik Signature 2.0

Majik Signature 2.0 makes the algorithm-agile v2 protocol the default for new
signatures. The root API has one unsuffixed method surface. Existing v1
operations remain available under the explicit `MajikSignature.v1` handler.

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

The root methods are `sign`, `signStream`, `verify`, `verifyStream`,
`fromJSON`, `expectedSignerFromKey`, `signFile`, `signFileDetached`,
`verifyFile`, `verifyFileDetached`, `extractEnvelope`, `sealFile`,
`signSessionFile`, `verifySessionFile`, and `signTSA`. There are no
root-level `*V2` method suffixes.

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

Both handlers implement the generic `ProtocolHandler` contract. It defines
the common operation names and requires each protocol implementation to
provide signing, streamed signing, verification, streamed verification,
JSON parsing, expected-signer construction, embedded and detached file
signing, embedded and detached file verification, sealing, and TSA issuance.

The contract keeps each protocol's trusted-signer shape, record, options,
verification result, and TSA model strongly typed. The common method names do
not imply that v1 and v2 records or policies are interchangeable.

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

The CLI now defaults to v2. Use `--v1` when deliberately creating or
verifying a legacy v1 workflow. `--v2` remains accepted as an explicit alias
for the default. Algorithm and hash options apply to v2.

A pre-issued TSA token is bound to its digest and may only be attached to one
detached file in the CLI. For multiple files, issue an individual TSA token
for each signature using the SDK API.

## Experimental image stamp

Image-stamp steganography is exported through
`@majikah/majik-signature/experimental` and
`@majikah/majik-signature/experimental/stamp`. The image wire format remains
the existing experimental v1 design and is not part of the stable v2
protocol contract.

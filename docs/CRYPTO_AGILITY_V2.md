# Majik Signature v2: Hash and Wire-Format Design

This document records the v2 digest, signature, envelope, file-workflow, and
batch-manifest conventions implemented on the crypto-agility branch. The
remaining integration boundaries are listed at the end.

## Canonical digest model

Every protocol digest is represented by a `MajikHash` value object at runtime.
A serialized digest is a pair:

```json
{
  "alg": "hash:sha-256",
  "hash": "lowercase hexadecimal digest"
}
```

The algorithm ID is namespaced and immutable. The digest is lowercase hex with
no `0x` prefix, whitespace, separators, or omitted leading zeroes. Algorithm
identity is never inferred from a digest's byte length.

Current registry entries:

| Algorithm ID | Algorithm | Digest bytes |
| --- | --- | ---: |
| `hash:sha-256` | SHA-256 | 32 |
| `hash:sha-384` | SHA-384 | 48 |
| `hash:sha-512` | SHA-512 | 64 |
| `hash:sha3-256` | SHA3-256 | 32 |
| `hash:sha3-512` | SHA3-512 | 64 |

CBOR keeps the algorithm ID as text and serializes the digest as a native byte
string. It does not encode hex text inside CBOR.

## Runtime value object

`MajikHash` owns a defensive copy of digest bytes and exposes:

- `digest()` and `createWriter()` for one-shot and incremental hashing
- `fromBytes()`, `fromHex()`, `fromJSON()`, and `fromCBOR()`
- `toBytes()`, `toHex()`, `toJSON()`, and `toCBOR()`
- explicit `toJSONBase64()` / `fromBase64()` interoperability methods
- `fromLegacy()`, `fromLegacyBase64()`, and `fromLegacyHex()`

The normal `toJSON()` path is always lowercase hex. Base64 is a compatibility
format, not a second canonical encoding.

## Legacy migration

Legacy formats are accepted only through explicit, algorithm-aware conversion.
The caller must identify both the digest algorithm and source encoding:

```ts
const migrated = MajikHash.fromLegacyBase64(
  oldBase64ContentHash,
  HASH_ALGORITHM_ID.SHA_256,
);
const migratedSeal = MajikHash.fromLegacyHex(
  oldSealHash,
  HASH_ALGORITHM_ID.SHA3_512,
);
```

The migration layer does not guess based on string length, alphabet, field
name, or the digest length. This prevents ambiguous encodings and algorithm
substitution. Existing v1 signature payload bytes remain exactly as originally
signed; normalization must preserve a separate `payloadVersion: 1` marker.

## Hash agility requirements for v2

All digest-bearing fields use `HashEntry`, including content hashes,
allowlist commitments, revision-chain commitments, session-context
commitments, TSA digests, file-version links, envelope seals, and external
anchor digests. Each field carries its own algorithm identifier.

New signature and envelope schema versions are independent from the MJKSIG
container version. The MJKSIG v2 container remains CBOR; its payload schema may
advance independently.

An envelope's aggregate signature-algorithm list is derived from the distinct
algorithms present in its signature entries, sorted deterministically, and
validated on input. It is never an unchecked caller override.

## Signature-handler architecture

Majik Key remains the authority for permanent `KeyId` names, key derivation,
availability, and lifecycle. Majik Signature adds one stateless
`SignatureHandler` per supported signature-purpose `KeyId`.

A handler exposes `keyId`, metadata, key/signature size constraints,
`sign({ message, privateKey })`, and
`verify({ message, signature, publicKey })`. Its implementation receives
key bytes for each operation and must not retain private material. The
`MajikSignatureHandler` adapter wraps Noble or other primitive implementations
behind that shared contract. `SignatureHandlerRegistry` rejects duplicate
handlers and cross-checks each handler against Majik Key's registry metadata.

The default signing profile remains Ed25519 + ML-DSA-87. An explicit algorithm
selection is used exactly as supplied (after canonical sorting); the SDK never
silently adds or drops an algorithm. Verification evaluates every declared
signature entry and may additionally enforce a caller-supplied
`requiredAlgorithms` policy.

Falcon entries retain Majik Key's experimental Falcon Round 3 IDs. They are
not aliases for the reserved FN-DSA identifiers. LMS remains unsupported due
to its stateful one-time signing requirements.

## V2 signature and envelope runtime

`MajikSignatureV2` owns every digest-bearing field as a `MajikHash` instance.
V2 verification binds the sorted algorithm IDs, matching public keys, and
hash descriptors into a distinct `majik-signature-v2:` signing payload.

`MajikSignatureEnvelopeV2` derives its aggregate `alg` property from the
signatures it contains. A supplied JSON/CBOR algorithm list that differs from
that derived union is rejected. The v2 seal uses a separate
`majik-seal-v2:` domain and commits to complete signature records, their
content-hash descriptors, the algorithm union, allowlist, and revision history.
Anchors may be appended after sealing and are checked against the sealed hash.

V2 writes use the existing MJKSIG container version 2 (CBOR) and its existing
12-byte framing. The container version selects serialization encoding; it is
not the same thing as the application-level signature/envelope schema version.

## Legacy verification invariants

- Migrated v1 signatures are v2 schema records with `payloadVersion: 1`.
  Their Ed25519 + ML-DSA-87 payload is reconstructed using the original
  `majik-signature-v1:` builder and legacy Base64 hash values.
- Migrated v1 seals retain `payloadVersion: 1` and are recomputed using the
  original `majik-seal-v1:` preimage and SHA3-512 output.
- Migrated v1 revision records carry `hashVersion: 1` internally so the
  revision-link payload is reconstructed with the original Base64 JSON field
  layout. New revisions use `hashVersion: 2` and algorithm-tagged hash entries.
- Legacy TSA digest strings are converted to typed `MajikHash` values without
  changing the original signed TSA payload used by the legacy TSA signature.



## V2 file workflows

`MajikSignatureEmbedV2` reuses the existing format handlers for embedded and
detached files while keeping the v1 and v2 envelope models separate. The
the unsuffixed root `MajikSignature` facade delegates to V2. Use
`MajikSignature.v1` or `MajikSignature.v2` for explicit version-specific
handler calls; the root does not expose suffixes such as `signFileV2()`.

The embedded transport uses the existing `MJKSIG:CBOR:2:` marker and
version-2 CBOR payload. Parsing normalizes older unprefixed JSON and
version-1-schema CBOR envelopes into the v2 runtime. New v2 writes do not
serialize back into the fixed-field v1 schema.

When no expected signer keys are supplied, file verification checks the
embedded public keys and reports `keySource: "embedded"`. This verifies
cryptographic consistency but does not establish an externally trusted signer
identity. Applications that require identity authentication must supply
`expectedSigners` or another trusted key source.

## V2 envelope policy

New V2 envelopes carry one versioned `policy` object. Its schema version is
independent of the signature protocol version and groups related rules under
one issuer-controlled commitment:

```ts
policy: {
  version: 1,
  issuerSignerId: issuer.fingerprint,
  signers: { mode: "open" },
  algorithms: { mode: "issuer" },
}
```

`signers` controls who may append signatures. Use `mode: "open"` when signer
admission is governed by the application's trust model, or `mode: "allowlist"`
with `allowedSigners` to pin signer fingerprints and their public-key sets.

`algorithms` controls the cryptographic profile. The default is
`mode: "issuer"`, which requires every succeeding signer to use the exact
algorithm set selected by the issuer. Use `mode: "allowlist"` with
`allowedAlgorithms` to permit any non-empty subset of registered algorithms,
or `mode: "open"` when later signers may select any registered profile.

The issuer selects its own algorithm set through `SignFileV2Options.algorithms`.
Leaving it undefined uses Ed25519 + ML-DSA-87. Passing one algorithm, such as
`[KeyId.ML_DSA_87]`, signs with only that algorithm.

The first signature carries one `policyHash` over the complete policy and the
issuer's selected algorithm set. The policy cannot be replaced after the first
signature. JSON, CBOR, envelope seals, file verification, and SignRoom
verification all process the same policy object and expose one
`policyIntegrity` result.

Older V2 envelopes that contained a standalone signer allowlist are normalized
as read-only policy schema version 0. Their original `allowlistHash` payloads
are still verified. New V2 envelopes write schema version 1 and the unified
`policy` property.
## V2 batch manifests

`MajikSignatureMapV2` introduces logical MJKSMAP schema version 2. Each entry
stores a `HashEntry` for the file bytes and a v2 multi-signature envelope.
Path normalization and path-based replacement/lookup remain the primary
index; the algorithm-tagged content digest is a secondary index.

The outer MJKSMAP container version still selects the payload encoding:
version 1 is legacy JSON and version 2 is CBOR. The inner manifest schema
version is independent. Thus the new CBOR writer emits a container-v2 payload
whose logical manifest is schema v2. Readers also normalize older schema-v1
JSON and CBOR manifests, including their embedded v1 signature envelopes, into
the v2 runtime representation.

The map is structural only. Resolving a path and matching its digest does not
verify nested signature records or establish signer identity.

## V2 Trusted Timestamp Authority

The v2 TSA path uses a separate canonical domain and the same algorithm-tagged
hash descriptors as the rest of the v2 record model.

- `MajikSignatureV2.buildTSARequestPayload()` creates either a content-scope
  digest request or a signature-scope attestation digest request.
- `MajikSignature.signTSAV2()` (or `MajikSignature.v2.signTSA()`) issues a
  version-2 TSA token. The token has its own `payloadVersion` so the
  application schema version remains independent from the signed TSA payload.
- `withTSA()` returns a new immutable signature record and verifies the token
  before attachment.
- `verifyTSA()` verifies the tagged digest, canonical TSA payload, and TSA
  signature. It distinguishes cryptographic consistency from external trust:
  without a caller-pinned TSA key set, `valid` may be true while `trusted` is
  false.
- Migrated v1 TSA records retain `payloadVersion: 1` and reconstruct the
  original v1 TSA and signature-attestation bytes. They are not re-signed.

The TSA token's digest scope (`content` or `signature`) is carried with its
HashEntry. This is a semantic property of the digest request and is included in
the v2 TSA canonical payload.

## V2 SignRoom/session workflows

The session-aware file APIs have v2 counterparts:

- `buildSessionContextHashV2(context, hashAlgorithm?)` returns a typed
  `MajikHash` under the separate `majik-signature-session-context-v2:`
  domain. SHA-256 is the default; callers may select another registered
  algorithm, and the chosen algorithm is carried in the digest descriptor.
- `MajikSignature.signSessionFileV2()` (or `MajikSignature.v2.signSessionFile()`) binds the session ID, one-time
  participant challenge, and immutable policy hash into each v2 signature.
  Each participant appends an explicit v2 FileVersion checkpoint, even when
  the underlying document bytes have not changed.
- `MajikSignature.verifySessionFileV2()` (or `MajikSignature.v2.verifySessionFile()`) requires caller-supplied,
  signer-keyed session contexts and public keys. It enforces a common session
  ID and policy hash, distinct one-time challenges, matching signer keys,
  allowlist integrity, per-signer revision-chain commitments, and the latest
  file bytes.
- Historical revisions are verified as signed commitments when their original
  bytes are not supplied. The current file bytes must match the latest
  FileVersion and that revision must have a matching signer record.
- V2 session verification can require TSA attestations and a caller-pinned TSA
  identity; cryptographic validity and TSA trust remain separate results.

The original v1 SignRoom/session methods remain available for compatibility.
The v2 session APIs are additive and use the v2 envelope, hash, and TSA models.

## ProtocolHandler contract

Each version implements the same instance-level `ProtocolHandler` operation names:
`sign`, `signStream`, `verify`, `verifyStream`, `fromJSON`,
`expectedSignerFromKey`, `signFile`, `signFileDetached`, `verifyFile`,
`verifyFileDetached`, `sealFile`, and `signTSA`. Operations use named input
objects (for example, `sign({ content, key, options })`) so new fields can be
added without changing positional argument order. Deprecated positional
overloads remain available on concrete handlers for existing callers.

The contract is generic over each protocol's file type, record and input types,
signer identity, options, verification result, and timestamp model. This keeps
the call surface consistent without pretending that v1 and v2 wire records or
trust models are interchangeable.

The V2 record also provides `toCompact()`, `fromCompact()`, and
`verifyCompact()`. Compact records preserve algorithm and digest descriptors,
plus all signed commitments, but omit public keys. Resolve the exact public-key
set from a trusted source before rehydrating or verifying compact data.

`MajikSignature.v1` and `MajikSignature.v2` are handler instances. Root
`MajikSignature` methods are unsuffixed and delegate to `v2`; explicit
version-specific calls use the handler namespace. Immutable wire records are
separate classes named `MajikSignatureRecordV1` and
`MajikSignatureRecordV2`.

## Historical V2 migration boundary

This section records the implementation state at the V2 2.0.2 release. In Majik Signature 3.0.0, the root facade defaults to V3 for new raw records and single-file workflows; V2 remains available through `MajikSignature.v2` for historical artifacts and V2-only capabilities.

At the stable 2.0.2 release, the root API wrote V2 by default, using the shared `ProtocolHandler` instance contract. The implementation is separated
into `protocol/v1` and `protocol/v2`; the root `MajikSignature` facade routes
new writes to v2, and readers dispatch only from an explicit schema marker.
An unsupported version or failed v2 verification is never retried as v1.
The v1 handler remains available through `MajikSignature.v1` and the `/v1` package subpath; its immutable wire record is `MajikSignatureRecordV1`.

The existing image-stamp DCT/pixel-row implementation has been moved intact
under `src/experimental/stamp` and is exported only through
`@majikah/majik-signature/experimental` and
`@majikah/majik-signature/experimental/stamp`. Its experimental v1 on-image
wire contract and compact Ed25519 DCT proof are intentionally unchanged; image
stamps are explicitly outside the stable v2 protocol contract.

At the V2 2.0.2 release, the CLI wrote and verified V2 by default. In 3.0.0,
select `--v2` explicitly for these V2 CLI workflows; V3 is the default for
single-file signing, verification, detached signatures, and authenticated seals.
V2 CLI signing includes embedded and detached files, recursive folder
operations, MJKSMAP creation and co-signing, registered signature-algorithm
selection, content-hash selection, and sealing. V2 verification includes file
and map workflows, optional trusted-key pinning, and signing-order checks.

The CLI reads `--tsa-token` from a JSON file containing a pre-issued Majik
Timestamp object. A V2 digest-bound token can be attached to one detached file
only; folder and map signing reject token reuse. The legacy V1 path accepts a
token for detached signing or MJKSMAP co-signing, but not initial map creation.

The legacy SignRoom/session methods remain v1 for compatibility, but
v2-specific SignRoom signing and verification APIs are now implemented. CLI
TSA-token ingestion, SignRoom orchestration outside this SDK, and any external
session service integration still need v2 adoption and compatibility testing.

The V2 package migration and its compatibility boundaries are documented in
[MIGRATION_V2.md](./MIGRATION_GUIDE.md) and
[V2_COMPATIBILITY_MATRIX.md](./COMPATIBILITY_MATRIX.md). External SignRoom
service orchestration remains an application-level integration task, not a
wire-protocol capability of this SDK.


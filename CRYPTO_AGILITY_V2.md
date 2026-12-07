# Majik Signature v2: Hash and Wire-Format Design

This document records the v2 digest conventions introduced by the crypto-agility
work. It is a design contract, not a claim that every v2 parser/writer has
already shipped.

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


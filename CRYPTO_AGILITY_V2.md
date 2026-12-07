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

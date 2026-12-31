# Majik Signature Map V3

**Status:** Implemented V3 SDK protocol specification  
**Logical schema:** 3  
**Container:** Existing MJKSMAP CBOR transport header  
**Canonical root domain:** `majikah-mjksmap-manifest-v3:`

## 1. Scope

MJKSMAP V3 is a deterministic-CBOR batch manifest for per-file V3 signature envelopes. It is not a renamed V2 map. It uses V3 content hashes, V3 envelopes, a V3 domain-separated root payload, and a separate V3 issuer envelope authenticating the path-to-digest index.

The outer binary header retains the existing MJKSMAP CBOR container identifier. The inner CBOR payload carries `version: 3`; container encoding version and logical manifest version are separate values. V2 readers must not reinterpret a V3 manifest as a V2 map.

## 2. Data model

A V3 manifest contains:

- `version: 3`
- canonical UTC `createdAt`
- a path-sorted array of entries
- an algorithm-tagged `rootHash`
- a V3 `rootEnvelope` authenticating the complete manifest payload

Each entry contains a normalized relative `path`, the algorithm-tagged `contentHash`, optional byte `size` and `mimeType`, and a complete V3 multi-signature envelope for that file.

All signatures in one entry envelope must commit to the same content digest represented by the entry. Duplicate paths, unsafe path segments, missing/extra envelope keys, empty signature envelopes, and malformed hash descriptors are rejected.

## 3. Canonical root commitment

Entries are sorted by canonical normalized path using ordinal text comparison. Equivalent path spellings are normalized before duplicate detection. Empty path segments and dot/dot-dot segments are rejected.

The signed manifest payload is the UTF-8 domain separator `majikah-mjksmap-manifest-v3:` followed by deterministic-CBOR encoding of:

- `version: 3`
- `createdAt`
- `count`
- `entries`

The entry CBOR model contains the normalized path, a CBOR-native MajikHash descriptor, optional size/MIME type, and the deterministic-CBOR V3 envelope object. The manifest root digest uses SHA3-512 and is stored as an algorithm-tagged MajikHash.

The root envelope signs the exact domain-separated manifest bytes. The root envelope also has its own issuer-authenticated V3 policy commitment and may require a caller-selected signer allowlist, required signers, or quorum. The root hash by itself is not proof of who authorized the manifest.

## 4. Verification

A verifier must perform both layers:

1. Rebuild the canonical manifest payload and compare its SHA3-512 digest with `rootHash`.
2. Verify the root envelope against those exact manifest bytes and apply caller-supplied signer trust/policy requirements.
3. Resolve the requested entry by its normalized path.
4. Recompute/verify the supplied file content against the entry envelope's signed content digest.
5. Verify the nested V3 envelope signatures and any required signer/sealer/TSA policy.

A file at an expected path whose bytes do not match is reported as path tampering. Content matching an entry under a different path can be reported as relocation by the manifest resolver. Applications must not treat relocation as path authorization; only the authenticated manifest root commits the original path.

The SDK's `verifyEntry(path, content)` consumes the exact content bytes covered by the entry signatures. Format-specific batch integrations should first use the corresponding format-aware stripping/verification handler when an input container embeds previous signature metadata.

## 5. Batch API

`MajikSignatureBatchV3.signMap()` signs each input with an individual detached V3 file envelope, builds entries from those exact signature content commitments, then creates the issuer-authenticated manifest. It returns the manifest and per-file detached outputs.

`MajikSignatureBatchV3.verifyMap()` verifies the manifest root and every supplied file. A successful batch verification requires every manifest path exactly once, with no duplicates or missing files.

The V3 batch SDK provides both buffered and streaming workflows. Buffered signing/verification accepts format-aware file inputs and applies the shared detached-content stripping rules before hashing. Streaming signing/verification consumes each source once, uses bounded-memory hashing, supports declared-length and maximum-size checks, and reports per-file progress. Streaming sources must contain the exact canonical unsigned bytes; the stream path does not parse or strip embedded file metadata. The SDK does not claim server-side job persistence or transaction semantics across storage providers.

## 6. Resource and security requirements

- JSON/CBOR parsing is bounded by the repository MJKSMAP size and entry-count limits.
- Canonical CBOR decoding rejects non-deterministic encodings.
- Root and entry signatures are verified under V3 only; a failure does not trigger V2 fallback.
- Embedded keys alone do not establish signer identity trust. Use explicit expected signers or a caller-supplied trust provider.
- The manifest root protects path/digest association; each entry envelope protects the file signature. Neither layer substitutes for the other.
- V1/V2 map structures and canonicalization remain unchanged.

## 7. Structural schema

See [schemas/mjksmap-v3.schema.json](./schemas/mjksmap-v3.schema.json). JSON Schema is structural only; deterministic-CBOR canonicalization, MajikHash lengths, cryptographic validity, trust, and path safety are enforced at runtime.

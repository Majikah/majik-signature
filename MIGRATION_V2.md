# Majik Signature 2.0.0 migration guide

Majik Signature 2.0.0 makes the algorithm-agile v2 protocol the default for new SDK and CLI signing operations. Version 1 remains available for reading, verifying, and intentionally creating legacy records.

## Choose the protocol explicitly

The package root now exposes a stable V2-default facade:

```ts
import { MajikSignature } from "@majikah/majik-signature";

const signature = await MajikSignature.sign(content, key);
const expectedSigner = MajikSignature.expectedSignerFromKey(key);
const verification = await MajikSignature.verify(
  content,
  signature,
  expectedSigner,
);
```

The root `verify` and `verifyStream` methods inspect the record's declared schema version. They route v1 records to the preserved v1 verifier and v2 records to the v2 verifier. Unsupported explicit versions are rejected. A v2 parse or cryptographic verification failure is never retried against v1.

Use the explicit v1 entry point when you need to keep producing legacy records or depend on v1-specific return types and methods:

```ts
import { MajikSignatureV1 } from "@majikah/majik-signature/v1";

const legacy = await MajikSignatureV1.sign(content, key);
const legacyVerification = MajikSignatureV1.verify(
  content,
  legacy,
  MajikSignatureV1.publicKeysFromMajikKey(key),
);
```

The root facade also provides `MajikSignature.v1` and `MajikSignature.v2` namespaces. The `/v2` entry point exposes the versioned signature, envelope, file, and map primitives. V2-named root aliases such as `signFileV2` remain available to ease staged migrations, but new code should use the un-suffixed V2-default methods.

## Package entry points

| Import | Purpose |
| --- | --- |
| `@majikah/majik-signature` | Stable V2-default facade and shared primitives |
| `@majikah/majik-signature/v1` | Explicit legacy V1 implementation and types |
| `@majikah/majik-signature/v2` | V2 protocol primitives and types |
| `@majikah/majik-signature/experimental` | Experimental features |
| `@majikah/majik-signature/experimental/stamp` | Existing image-stamp steganography API |
| `@majikah/majik-signature/cli` | CLI programmatic entry point |

The old source paths under `core/` for V2 implementation files are retained as deprecated re-exports. Import from `protocol/v1` or `protocol/v2` in new code.

## Wire-format and compatibility matrix

| Producer / consumer | V1 record | V2 record |
| --- | --- | --- |
| Majik Signature 2.x V1 reader | Read and verify | Not supported |
| Majik Signature 2.x V2 reader | Read via migration/normalization and verify original v1 payload | Read and verify |
| Majik Signature 1.x reader | Read and verify | Not supported |
| Majik Signature 2.x V1 writer | Writes V1 when explicitly selected | — |
| Majik Signature 2.x V2 writer | — | Writes V2 by default |

V2 files are not backward-readable by old v1-only library releases. Compatibility is intentionally one-way: the 2.x V2 runtime can normalize and verify eligible V1 data while V1 readers do not interpret V2 records.

V1-to-V2 migration is normalization, not re-signing. Migrated records carry `payloadVersion: 1` and are verified using their original V1 canonical payload, seal preimage, revision-link encoding, and TSA canonical payload. V1 data is not silently upgraded to a new signature or timestamp.

## Hash and signature algorithm agility

V2 digest values are represented as `MajikHash` and serialized with their algorithm identifier. Content hashes, allowlist commitments, revision-entry and revision-chain commitments, session-context commitments, TSA digests, and envelope seals can select a registered hash algorithm. The selected algorithm is included in the digest descriptor and is used by the verifier.

The default content hash remains SHA-256. Envelope seals default to SHA3-512 unless an algorithm is supplied. V2 revision and allowlist APIs derive their default from the corresponding content/commitment context; callers may pass an explicit algorithm to the commitment helpers. Session-context hashing defaults to SHA-256 and accepts an explicit `HashAlgorithmId`.

V1 commitments are protocol-frozen. Migrated V1 signatures, seals, revision links, and legacy TSA payloads retain the original algorithm/domain/encoding rules so historical signatures remain verifiable. Do not rewrite their digest algorithms during migration.

Signature implementations are selected through the uniform `SignatureHandler` contract and registry. Majik Key remains the authority for key algorithm identity and availability. The default profile is Ed25519 + ML-DSA-87. Explicit algorithm selections are honored as supplied; the library does not silently add a fallback or downgrade algorithm.

## CLI migration

The CLI is V2 by default:

```bash
mjksig sign ./document.pdf --key ./signer.mjkkey
mjksig sign ./document.pdf --key ./signer.mjkkey --detached
mjksig sign ./documents --key ./signer.mjkkey --map --bundle
mjksig sign ./documents --key ./cosigner.mjkkey --cosign-map ./documents.mjksmap
mjksig verify ./document.pdf --key ./trusted-signer.mjkkey
mjksig verify ./documents --map ./documents.mjksmap --order <fingerprints>
```

Use `--v1` for a legacy-only operation. `--v2` remains accepted as an explicit alias for the default protocol. Algorithm and hash options are available on V2; they are rejected when `--v1` is selected.

A pre-issued TSA token is digest-bound. The CLI supports attaching one to a single detached file only. It rejects using the same token for a folder or map, because a token for one file digest cannot attest different file bytes. For multi-file workflows, issue and attach a distinct TSA token for each digest through the SDK. A migrated V1 TSA token can be attached only when it uses the legacy SHA-256 content-scope digest; incompatible legacy signature-scope or other-algorithm tokens are rejected.

CLI verification separates cryptographic validity from identity trust. Verification against embedded public keys can establish internal signature consistency, but it does not authenticate the signer. Supply a trusted key to pin signer identity.

## Experimental image stamps

The image-stamp pixel-row and DCT steganography implementation was moved under `src/experimental/stamp`. Its existing behavior and image wire contract are intentionally unchanged. It remains an experimental V1 format and is not advertised as V2-crypto-agile.

Import it explicitly:

```ts
import { MajikImageSignature } from "@majikah/majik-signature/experimental/stamp";
```

The old source-level `core/stamp` files are deprecated re-export shims. The stable root API does not expose image-stamp methods.

## API migration checklist

1. Replace root V1-only static calls with `MajikSignature.v1` or import `MajikSignatureV1` from `/v1`.
2. Use `MajikSignature.sign` and `MajikSignature.verify` for the V2-default content-signing API.
3. Move V2 file operations from `signFileV2` / `verifyFileV2` to `signFile` / `verifyFile`; V2-named aliases remain for staged migration.
4. Update trusted signer inputs to the V2 `ExpectedSignerV2` structure, with a signer ID and algorithm-specific public keys.
5. Review serialized data consumers for the V2 schema marker and tagged digest objects.
6. Keep legacy verification and historical fixtures in place; do not re-sign legacy signatures merely to normalize them.
7. Update CLI automation to use V2 defaults or add `--v1` explicitly to preserve legacy output.


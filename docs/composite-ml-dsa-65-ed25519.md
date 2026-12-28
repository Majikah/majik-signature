# RFC 10073 composite ML-DSA signature handlers

Majik Signature provides dedicated `SignatureHandler` implementations for the three RFC 10073 composite algorithms registered by Majik Key 1.5.0. Each composite is one key identifier, one keypair, one public key, and one signature value. Verification requires every component to verify.

## Registered profiles

| Majik Key ID | RFC 10073 algorithm | OID | Public key | Signature |
| --- | --- | --- | ---: | ---: |
| `pq:composite-ml-dsa-44-ed25519` | `id-MLDSA44-Ed25519-SHA512` | `1.3.6.1.5.5.7.6.39` | 1,344 bytes | 2,484 bytes |
| `pq:composite-ml-dsa-65-ecdsa-p256` | `id-MLDSA65-ECDSA-P256-SHA512` | `1.3.6.1.5.5.7.6.45` | 2,017 bytes | 3,317–3,381 bytes |
| `pq:composite-ml-dsa-65-ed25519` | `id-MLDSA65-Ed25519-SHA512` | `1.3.6.1.5.5.7.6.48` | 1,984 bytes | 3,373 bytes |

## RFC 10073 message representative and contexts

All three handlers construct the RFC 10073 representative:

`M′ = Prefix || Label || len(ctx) || ctx || SHA-512(M)`

- Prefix is the ASCII string `CompositeAlgorithmSignatures2025`.
- `len(ctx)` is one unsigned octet. The application context may contain 0–255 bytes; an omitted context means the empty context.
- The application context is distinct from the inner ML-DSA FIPS 204 context. ML-DSA receives the fixed composite label as its FIPS 204 context.
- The classical component (Ed25519 or ECDSA P-256) signs the same message representative.
- Public-key and signature serialization order is always ML-DSA first, then the classical component.

The public `buildRFC10073MessageRepresentative(message, keyId, applicationContext?)` helper provides the canonical message construction for protocol integrations and golden tests. It validates the registered composite key identifier and the 255-byte context limit. It does not perform signing, key derivation, CMS encoding, or certificate policy.

## Key and signature layouts

### ML-DSA-44 + Ed25519 (.39)

- Public key: ML-DSA-44 (1,312 bytes) || Ed25519 (32 bytes).
- Signature: ML-DSA-44 (2,420 bytes) || Ed25519 (64 bytes).
- Private input: ML-DSA-44 seed (32 bytes) || Ed25519 seed (32 bytes).

### ML-DSA-65 + ECDSA P-256 (.45)

- Public key: ML-DSA-65 (1,952 bytes) || uncompressed SEC 1 P-256 point (65 bytes).
- Signature: ML-DSA-65 (3,309 bytes) || DER `Ecdsa-Sig-Value`.
- Private input: ML-DSA-65 seed (32 bytes) || P-256 private scalar (32 bytes).
- Local ECDSA signing emits low-S values; verification accepts any otherwise valid `r,s` pair, as RFC 10073 does not impose a low-S requirement on received values.
- DER parsing rejects trailing bytes, non-minimal or negative INTEGER encodings, zero values, and malformed sequences.

### ML-DSA-65 + Ed25519 (.48)

- Public key: ML-DSA-65 (1,952 bytes) || Ed25519 (32 bytes).
- Signature: ML-DSA-65 (3,309 bytes) || Ed25519 (64 bytes).
- Private input: ML-DSA-65 seed (32 bytes) || Ed25519 seed (32 bytes).

Every handler requires both component signatures to verify. There is no single-component fallback, relabelling, or implicit combination of standalone key slots.

## Direct Majik Key custody and PAdES integration

Import `MajikKeySignatureAdapter` from Majik Signature to adapt a lockable Majik Key account to the `reference`, `getPublicKey`, and `withPrivateKey` custody contract consumed by MajikPAdES. The adapter scopes references to one account fingerprint and gives each operation a temporary private-key copy that is wiped in `finally`.

```ts
import { KeyId } from "@majikah/majik-key";
import { MajikKeySignatureAdapter } from "@majikah/majik-signature";

const keys = new MajikKeySignatureAdapter(account);
const keyReference = keys.reference(KeyId.COMPOSITE_ML_DSA_65_ECDSA_P256);
const publicKey = await keys.getPublicKey(keyReference);

// A direct handler operation (for example, over DER CMS signed attributes):
const signature = await keys.sign(
  KeyId.COMPOSITE_ML_DSA_65_ECDSA_P256,
  cmsSignedAttributesDer,
);
```

MajikPAdES can supply the same `keys` instance as its `KeyProvider` to its existing `MajikSignatureAdapter`; this removes the need for a separate Majik Key custody adapter in MajikPAdES. MajikPAdES remains responsible for RFC 10082 CMS AlgorithmIdentifier/SubjectPublicKeyInfo encoding, certificate binding, signer policy, PDF byte ranges, PAdES profile conformance, and ETSI algorithm eligibility. The `.39` and `.48` composites are general-purpose algorithms and are not automatically approved PAdES signing profiles; PAdES policy currently permits `.45`.

## Independent RFC verification

The test suite includes:

- RFC 10073 Appendix D message-representative golden values for empty and non-empty application contexts.
- RFC 10073 Appendix E composite public-key and signature vectors for all three profiles, including both empty and non-empty application contexts.
- Component-level verification of ML-DSA, Ed25519, and ECDSA P-256 portions.
- Cross-label, component-order, component-tampering, truncation, oversized-value, and malformed-DER rejection tests.

The Appendix E fixture is drawn from the [RFC companion repository test vectors](https://github.com/lamps-wg/draft-composite-sigs/blob/main/src/testvectors.json) and generated by its independent Python reference implementation (ML-DSA via `dilithium-py`, classical signatures via Python `cryptography`). The fixture omits private keys and certificates. It provides a cross-implementation verification baseline rather than only testing this SDK against itself; it is not a claim of third-party product certification.

## Version and compatibility

This branch requires `@majikah/majik-key@^1.5.0`. Earlier 1.4.x versions do not register the composite key identifiers and are not supported by this release.

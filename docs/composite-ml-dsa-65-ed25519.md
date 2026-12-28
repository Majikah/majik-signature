# Composite ML-DSA-65 + Ed25519 signature handler

This handler implements the RFC 10073 `id-MLDSA65-Ed25519-SHA512` composite
as a single `SignatureHandler` registered under
`pq:composite-ml-dsa-65-ed25519` when the installed Majik Key version
provides the matching implemented key definition.

## RFC 10073 message and value layout

- Message representative: `Prefix || Label || len(ctx) || ctx || SHA-512(M)`.
- Prefix: ASCII `CompositeAlgorithmSignatures2025`.
- Label: ASCII `COMPSIG-MLDSA65-Ed25519-SHA512`.
- Application context: empty (one zero length octet).
- ML-DSA-65 receives the composite label as its FIPS 204 context.
- Ed25519 signs the same message representative without a separate context.
- Public key: ML-DSA-65 (1,952 bytes) || Ed25519 (32 bytes).
- Signature: ML-DSA-65 (3,309 bytes) || Ed25519 (64 bytes).
- Private input: ML-DSA-65 seed (32 bytes) || Ed25519 seed (32 bytes).

Verification evaluates both component signatures; validity is true only
when both succeed. A missing handler is an error, not a single-algorithm
fallback. The normal registry resolves this composite as one algorithm ID.

## Coordinated rollout

The handler depends on the dedicated composite key ID and seed storage added
by Majik Key 1.5.0 (the coordinated prerequisite PR). While an older 1.4.x
Majik Key release is installed, the handler is not registered and the
composite-specific test is skipped. Update the installed dependency to
Majik Key 1.5.0 before accepting the implementation as enabled.

CMS and PAdES identifier semantics are implemented separately in
MajikPAdES against RFC 10082. This handler does not claim independent
interoperability certification.


## PAdES-recommended ECDSA P-256 composite

The preferred PAdES profile for the ETSI TS 119 312 V2.2.1 hybrid suite is
RFC 10073 `id-MLDSA65-ECDSA-P256-SHA512` (OID
`1.3.6.1.5.5.7.6.45`). It uses the same RFC 10073 composite message
representative construction with the label
`COMPSIG-MLDSA65-ECDSA-P256-SHA512`, an empty application context, and
SHA-512 pre-hashing. ML-DSA-65 signs with the composite label as its FIPS 204
context; ECDSA uses secp256r1 with SHA-256 as specified for the traditional
component.

The public key is ML-DSA-65 (1,952 bytes) followed by the uncompressed SEC 1
P-256 point (65 bytes). The signature is the 3,309-byte ML-DSA-65 signature
followed by DER `Ecdsa-Sig-Value`. The handler strictly parses canonical DER,
rejects trailing bytes and malformed INTEGER encodings, and accepts a result
only when both component verifications succeed.

The Ed25519 composite remains a distinct general-purpose RFC 10073 profile and
is not the PAdES-recommended profile in ETSI TS 119 312 V2.2.1 Table 3.3.

## ML-DSA-44 + Ed25519 general-purpose composite

The RFC 10073 `id-MLDSA44-Ed25519-SHA512` profile uses OID
`1.3.6.1.5.5.7.6.39`, label `COMPSIG-MLDSA44-Ed25519-SHA512`, and SHA-512
pre-hashing. Majik Signature registers it as the distinct
`pq:composite-ml-dsa-44-ed25519` handler when the matching Majik Key
definition is installed.

- Message representative: `CompositeAlgorithmSignatures2025 || Label || 0x00 || SHA-512(M)`.
- ML-DSA-44 receives the composite label as its FIPS 204 context.
- Public key: ML-DSA-44 (1,312 bytes) || Ed25519 (32 bytes), total 1,344 bytes.
- Signature: ML-DSA-44 (2,420 bytes) || Ed25519 (64 bytes), total 2,484 bytes.
- Private input: independent ML-DSA-44 seed (32 bytes) || Ed25519 seed (32 bytes).

Verification requires both components to succeed. RFC 10073 Section 10.4
recommends this pairing for performance- and bandwidth-sensitive use cases.
It is a general-purpose hybrid, not the PAdES-recommended algorithm in the
current ETSI profile policy; MajikPAdES recognizes OID .39 without permitting
it as a PAdES signing profile.

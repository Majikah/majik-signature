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

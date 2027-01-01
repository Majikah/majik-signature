# MJKSIG Envelope Internet-Draft Workspace

This directory contains the technical review documents supporting the proposed Internet-Draft:

**The Majik Signature Envelope Format (MJKSIG): An Algorithm-Agile, Self-Contained Digital Signature Envelope**

Authoritative XML source:

- [draft-fabian-majik-signature-01.xml](../../../ietf/draft-fabian-majik-signature-01.xml)

The prior unpublished author revision is retained at [archive/draft-fabian-majik-signature-00.xml](../../../ietf/archive/draft-fabian-majik-signature-00.xml).

## Document map

| Document | Responsibility |
| --- | --- |
| [PROTOCOL_OVERVIEW.md](./PROTOCOL_OVERVIEW.md) | Protocol intent, scope, terminology, and architecture. |
| [IMPLEMENTATION_MAPPING.md](./IMPLEMENTATION_MAPPING.md) | Mapping between the RFC proposal and the current V3 implementation. |
| [CBOR_EXAMPLES.md](./CBOR_EXAMPLES.md) | Diagnostic examples and deterministic-CBOR rules. |
| [SECURITY_CONSIDERATIONS.md](./SECURITY_CONSIDERATIONS.md) | Threat model, trust boundaries, downgrade risks, parser safety, and operational limits. |
| [INTEROPERABILITY.md](./INTEROPERABILITY.md) | Comparisons with X.509/PKIX, CMS, COSE, RFC 9995, and RFC 10073. |
| [composite-ml-dsa-65-ed25519.md](./composite-ml-dsa-65-ed25519.md) | RFC 10073 composite algorithm implementation notes and independent vectors. |
| [SUBMISSION_CHECKLIST.md](./SUBMISSION_CHECKLIST.md) | Technical, editorial, IPR, interoperability, and publication readiness gates. |
| [ISE-SUBMISSION-COVER-LETTER.md](./ISE-SUBMISSION-COVER-LETTER.md) | Draft-specific Independent Submission email template. |

## Scope

The Internet-Draft specifies the MJKSIG V3 envelope, including the 12-octet binary header, deterministic CBOR, per-signer namespaced algorithm sets, embedded public keys, an issuer-authenticated policy commitment, signer admission and trusted-identity quorum rules, authenticated predecessor links for co-signing order, authenticated envelope sealing, and verification and trust semantics. The implementation mapping reflects the Majik Signature 3.0.1 reference release.

It does not define a certificate authority, X.509 certificate profile, PKIX path-validation system, revocation protocol, trust-directory protocol, key-distribution service, or timestamp transport protocol. MJKSMAP and MajikTimestamp are companion formats with separate specifications.

## Status

**Preparation only.** The XML in the repository's ietf directory is an authoring source, not a posted Internet-Draft. The draft has not been submitted to the ISE or approved by the IETF. Independent technical and interoperability review remain necessary.

## Source of implementation truth

- [V3_PROTOCOL_SPEC.md](../../V3_PROTOCOL_SPEC.md)
- [MJKSIG_SPEC.md](../../../MJKSIG_SPEC.md)
- [MJKSMAP_SPEC.md](../../../MJKSMAP_SPEC.md)
- [Majik Key algorithm identifiers](https://github.com/Majikah/majik-key/blob/main/src/core/keys/key-id.ts)
- [Majik Signature implementation](https://github.com/Majikah/majik-signature)

The RFCXML must contain all normative field definitions, encodings, canonicalization, and verification requirements needed by an independent implementation. Repository links are supporting references only.

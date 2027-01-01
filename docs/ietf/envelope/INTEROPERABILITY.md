# MJKSIG Interoperability and Standards Comparison

## 1. Positioning

MJKSIG is a signature-envelope format. It is not a certificate profile, public-key infrastructure, or identity authority.

The closest comparisons are other message-signature and envelope systems, especially CMS and COSE. X.509 is relevant because it is commonly used to bind public keys to identities and establish certificate-path trust, but X.509 certificates and signature envelopes solve different primary problems.

## 2. X.509 and PKIX

X.509 certificate profiles bind subject and issuer information to a public key and are validated through a PKIX trust model. Certificate-path processing, name constraints, validity periods, certificate policies, and revocation are not functions of a detached signature envelope.

MJKSIG instead carries raw public-key material in each signer record and provides the cryptographic data needed to verify signatures over content and policy commitments. It does not define a CA, certificate issuance, certificate-path validation, or revocation model.

Accordingly, MJKSIG can be deployed without an X.509 certificate chain for the envelope's cryptographic check, but it does not replace PKIX identity assurance. Applications needing identity assurance must supply a separate trust mechanism.

## 3. CMS

CMS (RFC 5652) defines a mature ASN.1-based encapsulation syntax for signing, digesting, authentication, and encryption. CMS supports multiple signers and can carry certificate-related material. RFC 10082 specifies conventions for using Composite ML-DSA algorithms within CMS.

MJKSIG uses a binary CBOR container and a deterministic-CBOR profile. Its V3 data model makes the per-signer algorithm set, public-key entries, content digest descriptor, and issuer policy hash explicit parts of each signer's canonical payload. Its envelope seal is a distinct participant signature over a canonical envelope snapshot.

This is a different protocol design, not a claim that CMS cannot represent multi-signer, certificate-bearing, or standardized composite-signature constructions. MJKSIG does not define a CMS mapping or claim direct interoperability with CMS objects.

## 4. COSE

COSE (RFC 9052 and RFC 9053) provides CBOR structures and processing rules for signatures, MACs, encryption, keys, and algorithms. COSE is an established standards-based alternative for applications that need CBOR-native cryptographic messages.

MJKSIG also uses CBOR, but defines its own container framing, schema, algorithm identifiers, domain-separated canonical payloads, issuer policy commitment, and authenticated envelope seal. It is not COSE and is not directly interoperable with COSE objects.

The requirements that motivated MJKSIG's separate envelope model are the integrated combination of per-signer sets of independently identified algorithms and keys in one signed payload; an issuer policy commitment shared by all co-signers before they sign; signed predecessor links for observed co-signing order; and a participant signature over a snapshot of the entire unsealed envelope. This describes the MJKSIG data model, not a claim that COSE cannot represent comparable application behavior through existing structures or extensions. This document does not define a COSE mapping or interoperability profile.

Implementers evaluating MJKSIG SHOULD compare whether an existing COSE structure or COSE extension can satisfy their requirements before adopting a separate envelope protocol. Reusing a standard where it is sufficient can reduce ecosystem fragmentation.

## 5. COSE Hash Envelope (RFC 9995)

RFC 9995 defines COSE header parameters for identifying a payload as the output of a hash function. It addresses digest-oriented signed content and can support validation without carrying the original payload in the signed object.

MJKSIG is also detached and digest-oriented, so RFC 9995 is a close and important comparison. MJKSIG's additional scope is the complete multi-signer envelope: per-signer key sets and multiple independently identified signature values, embedded public keys, an issuer-authenticated policy shared by all participants, distinct-signer quorum evaluation, and a participant-authenticated seal over the whole unsealed envelope snapshot.

This distinction must be presented precisely. RFC 9995 and MJKSIG overlap in their use of digest commitments; MJKSIG does not claim to be the only way to sign a digest or create a CBOR hash envelope. The protocol-specific difference is the integrated policy-bound, multi-signer, self-contained verification envelope and its authenticated sealing semantics.

## 6. RFC 10073 and RFC 10082 composite ML-DSA signatures

RFC 10073 specifies particular post-quantum/traditional composite ML-DSA algorithms for use with X.509/PKIX structures. RFC 10082 specifies conventions for using Composite ML-DSA algorithms within CMS. In either case, a composite is selected as one algorithm identifier with its defined composite public-key and signature representations, rather than as a list of independent MJKSIG entries.

MJKSIG supports such a composite identifier as one possible signature algorithm entry. It also supports a different construction: a signer can select multiple independent algorithm identifiers and carry a corresponding public key and signature for each. Those independent entries are not one RFC 10073 composite key or signature.

For example, a signer can select separate Ed25519, ML-DSA-87, and SLH-DSA-SHA2-256s entries, provided the implementation has the required keys and handlers and application policy permits them. A verifier must validate every selected entry. This document does not redefine the internals of RFC 10073 composite algorithms.

## 7. MJKSMAP relationship

MJKSMAP is a separate batch manifest format. A V3 manifest contains path-to-content-digest entries and the corresponding V3 envelopes, plus a root digest and issuer-authenticated root envelope.

A manifest can consolidate many per-file envelopes into a single .mjksmap artifact. It does not change the inner MJKSIG signature semantics and does not itself establish filesystem completeness or path authorization without the root-envelope checks.

The V3 SDK verifies the manifest root and distinguishes a path match, content tampering at the expected path, and a relocated file whose bytes match a different manifest entry. Relocation detection is a companion-manifest behavior; it does not authorize filesystem paths or replace archive-extraction safety checks.

The MJKSMAP specification remains a companion document, not part of the MJKSIG base envelope's normative schema.

## 8. MajikTimestamp relationship

MajikTimestamp is a separately versioned timestamp-attestation format. It can bind a timestamp assertion to a content digest or signature-record digest and can be attached to a V3 signer record as optional evidence.

A timestamp string in the signature record is not equivalent to a trusted timestamp token. Timestamp issuance, trust, nonce matching, freshness, and time accuracy are not defined by the base MJKSIG envelope.

The existing [TSA workspace](../tsa/README.md) contains the companion timestamp specification and interoperability notes.

The SDK also defines a separate issuer-signed `MajikSignatureOrderV3` attestation that commits to an issuer-required participant sequence and the exact observed ordered signature-record sequence. It is a companion extension, not part of the base envelope or container schema; verification requires every participant signature, original content bytes, and caller-trusted key descriptors.

## 9. Summary

| System | Primary object | Encoding / model | What MJKSIG must not claim |
| --- | --- | --- | --- |
| X.509 / PKIX | Certificate and path trust | ASN.1 certificate structures | That an embedded public key is an identity certificate |
| CMS | Signed or protected message | ASN.1 | That CMS lacks multi-signer support |
| COSE | CBOR security object | CBOR | That MJKSIG is COSE-compatible |
| RFC 9995 | COSE hash-envelope parameters | COSE / CBOR | That digest-only signatures are unique to MJKSIG |
| RFC 10073 | Defined ML-DSA composite algorithms for X.509/PKIX | Composite algorithm identifiers and key/signature formats | That a multi-entry MJKSIG algorithm set is itself an RFC 10073 composite |
| RFC 10082 | Composite ML-DSA for CMS | CMS conventions for standardized composite algorithms | That MJKSIG artifacts are CMS objects or have a defined CMS mapping |
| MJKSIG | Policy-bound detached multi-signer envelope | Deterministic CBOR and namespaced algorithm identifiers | That it replaces PKIX identity infrastructure |

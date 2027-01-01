# Standards and RFC Workspace

This directory contains the repository's standards-facing specifications and preparation material. It is an authoring workspace, not evidence of IETF adoption, consensus, approval, or endorsement.

## Layout

| Location | Purpose |
| --- | --- |
| [envelope/](./envelope/README.md) | MJKSIG V3 signature-envelope Internet-Draft and supporting technical documentation. |
| [tsa/](./tsa/README.md) | MajikTimestamp Internet-Draft preparation, interoperability notes, and ISE submission material. |
| [../../ietf/](../../ietf/) | Authoritative RFCXML Version 3 source files for both independent drafts. |

## Internet-Draft sources

- [The Majik Signature Envelope Format (MJKSIG), revision -01](../../ietf/draft-fabian-majik-signature-01.xml)
- [MajikTimestamp: A Signed Timestamp Attestation Format](../../ietf/draft-fabian-majiktimestamp-00.xml)

The MJKSIG document specifies the signature envelope, including the 3.0.1-aligned caller-trust and authenticated co-signing-order semantics. The prior unpublished MJKSIG author revision -00 is retained under [ietf/archive/](../../ietf/archive/README.md). The MajikTimestamp document specifies the separate timestamp-attestation format. The timestamp paper is not required to understand or verify a base MJKSIG envelope.

## Status and publication safeguards

The XML files are author-controlled draft sources. A source file is not a posted Internet-Draft. A posted Internet-Draft is not an approved RFC. An Independent Stream RFC is not an IETF Standards Track specification and does not represent IETF consensus.

Each draft requires independent technical review, a complete security analysis, editorial review, IPR and rights review, current xml2rfc rendering, and idnits review before submission.

## Companion implementation documents

- [V3 protocol specification](../V3_PROTOCOL_SPEC.md)
- [MJKSIG container specification](../../MJKSIG_SPEC.md)
- [MJKSMAP specification](../../MJKSMAP_SPEC.md)
- [Majik Signature security policy](../../SECURITY.md)
- [MajikTimestamp specification](../TSA_SPEC.md)

The Internet-Drafts must remain self-contained. Repository documents are implementation references and review aids, not normative substitutes for the draft text.

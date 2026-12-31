# Standards and RFC Workspace

This directory holds the repository's standards-facing implementation notes and preparation material for possible IETF/RFC publication. It is a documentation workspace, not a standards claim.

**Preparation only — not submitted.**

No Internet-Draft has been submitted, the IETF has not adopted this work, and no RFC has been published. The XML file is an authoring scaffold and is not submission-ready. Do not describe MajikTimestamp as an IETF-endorsed protocol or RFC 3161-conformant format.

## Documents

| File | Purpose |
| --- | --- |
| [TSA_IETF_SUBMISSION.md](TSA_IETF_SUBMISSION.md) | Preparation checklist for a possible RFC Editor Independent Submission, including editorial, security, IPR, and IANA gates. |
| [TSA_INTEROPERABILITY.md](TSA_INTEROPERABILITY.md) | Standards boundary between MajikTimestamp and RFC 3161 / RFC 5035 / RFC 5816. |
| [composite-ml-dsa-65-ed25519.md](composite-ml-dsa-65-ed25519.md) | RFC 10073 composite signature profile, application contexts, encoding details, and independent reference vectors. |
| [../../ietf/draft-fabian-majiktimestamp-00.xml](../../ietf/draft-fabian-majiktimestamp-00.xml) | RFCXML Version 3 authoring scaffold; not submission-ready. |
| [ISE-SUBMISSION-COVER-LETTER.md](ISE-SUBMISSION-COVER-LETTER.md) | Cover-letter template for the Independent Submissions Editor; do not send before a real draft is posted. |

## Related native protocol documents

The normative implementation-specific MajikTimestamp references remain outside this workspace:

- [TSA_SPEC.md](../TSA_SPEC.md) — native MajikTimestamp data model, canonicalization, and verification.
- [TSA_POLICY.md](../TSA_POLICY_AND_TEST_VECTORS.md) — public operational trust-policy baseline and assurance boundaries.
- [TSA_TEST_VECTORS.md](../TSA_POLICY_AND_TEST_VECTORS.md) — deterministic test-vector inventory and gaps.
- [schemas/](../../schemas/) — JSON structural schemas for the timestamp payloads.

## Authoring workflow

1. Stabilize the native specification and complete the outstanding protocol work.
2. Complete canonicalization, verification, negative, and cross-implementation test vectors.
3. Obtain independent technical and security review.
4. Finalize public operational claims and limitations.
5. Rewrite the XML scaffold into a self-contained Internet-Draft. The submitted draft must not depend on repository files to define normative protocol behavior.
6. Render with current xml2rfc Version 3 tooling, inspect all rendered outputs, and run the current IETF idnits checker.
7. Review IPR, copyright, authorship, IANA considerations, and the intended Independent Stream category.
8. Submit the Internet-Draft through the Datatracker.
9. Only after it is posted, prepare the ISE email using the cover-letter template and current ISE checklist.

## Security and disclosure boundary

The RFC draft should contain public protocol requirements and security analysis. It must not contain production secrets, private-key material, live non-public trust material, internal deployment topology, internal route/middleware descriptions, or details that would facilitate bypassing service protections.

Operational security assessment and vulnerability reports belong in private review channels. The public draft should state security limitations clearly without publishing exploit-enabling implementation details.

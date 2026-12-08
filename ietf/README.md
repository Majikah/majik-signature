# MajikTimestamp RFC Authoring Workspace

This directory contains preparation materials for a possible RFC Editor Independent Submission.

**Status: Not submitted.** The XML source is a working scaffold. It is not ready for the IETF Datatracker and must not be described as an IETF-endorsed document, Internet Standard, or approved RFC.

## Files

- [draft-fabian-majiktimestamp-00.xml](draft-fabian-majiktimestamp-00.xml) — RFCXML Version 3 authoring scaffold.
- [ISE-SUBMISSION-COVER-LETTER.md](ISE-SUBMISSION-COVER-LETTER.md) — cover-letter template for the Independent Submissions Editor.

## Authoring workflow

1. Stabilize [TSA_SPEC.md](../TSA_SPEC.md) and complete the outstanding protocol work.
2. Complete canonicalization, verification, negative, and cross-implementation test vectors.
3. Obtain independent technical and security review.
4. Finalize the public operational claims and limitations in [TSA_POLICY.md](../TSA_POLICY.md).
5. Rewrite this XML scaffold into a self-contained Internet-Draft. The submitted draft must not depend on GitHub source files to define normative protocol behavior.
6. Render with current xml2rfc Version 3 tooling, inspect all rendered outputs, and run the current IETF idnits checker.
7. Review IPR, copyright, authorship, IANA considerations, and the intended Independent Stream category.
8. Submit the Internet-Draft through the Datatracker.
9. After it is posted, prepare the ISE email using the cover-letter template and the current ISE checklist.

## Security and disclosure boundary

The RFC draft should contain public protocol requirements and security analysis. It must not contain production secrets, private-key material, live non-public trust material, internal deployment topology, internal route/middleware descriptions, or details that would facilitate bypassing service protections.

Operational security assessment and vulnerability reports belong in private review channels. The public draft should state security limitations clearly without publishing exploit-enabling implementation details.

# MajikTimestamp IETF / RFC Submission Preparation

**Document status:** Preparation checklist  
**Last reviewed:** 2026-12-09  
**Target route to evaluate:** RFC Editor Independent Submission Stream

This document records the work needed before MajikTimestamp is ready to be considered for publication in the RFC Series. It is not evidence that a draft has been submitted, adopted, reviewed, approved, or published.

## 1. Recommended publication route

The first route to evaluate is the **RFC Editor Independent Submission Stream**.

The Independent Stream can consider some documents that describe vendor-specific protocols, new ideas, or technologies relevant to the Internet community. It is not an approval shortcut and does not represent IETF consensus. An Independent Stream RFC is not an Internet Standard or IETF Best Current Practice.

Official resources:

- [RFC Editor — Independent Submissions](https://www.rfc-editor.org/authors/rfc-independent-submissions/)
- [ISE — How to submit a document](https://www.rfc-editor.org/authors/ise/ise-checklist/)
- [IETF Datatracker — Submit an Internet-Draft](https://datatracker.ietf.org/submit/)
- [IETF — Internet-Drafts](https://www.ietf.org/participate/ids/)
- [Internet-Draft Author Resources](https://authors.ietf.org/)
- [RFC 7991 — RFCXML Version 3](https://www.rfc-editor.org/rfc/rfc7991)
- [RFC 8174 — BCP 14 terminology](https://www.rfc-editor.org/rfc/rfc8174)

The RFC Editor currently describes Independent Stream publication as a process for documents that are relevant to the Internet community and meet technical and editorial quality expectations. Vendor-specific protocol documentation can be considered, but the ISE may decline documents that are primarily internal implementation documentation, introduce security or operational risks, or do not provide sufficient community value.

## 2. Important distinctions

| Artifact or milestone | Meaning |
|---|---|
| `TSA_SPEC.md` | Public native MajikTimestamp specification |
| `TSA_POLICY.md` | Public operational trust-policy baseline |
| RFCXML source | Editable authoring source for a potential Internet-Draft |
| Posted Internet-Draft | Public working document; not an approved standard |
| ISE acceptance for review | Start of an editorial and technical evaluation |
| Published Independent Stream RFC | Formal RFC Series publication, without IETF consensus or Standards Track status |
| Standards Track RFC | Requires the applicable IETF standards process and community consensus |

Posting an Internet-Draft does not mean that the IETF endorses the protocol. Internet-Drafts are working documents and may change or expire.

## 3. Current preparation artifacts

| Artifact | Current status |
|---|---|
| [TSA_SPEC.md](../../TSA_SPEC.md) | Initial working specification |
| [TSA_POLICY.md](../../TSA_POLICY_AND_TEST_VECTORS.md) | Initial public policy; important operational assurances remain unspecified |
| [TSA_INTEROPERABILITY.md](TSA_INTEROPERABILITY.md) | RFC 3161 / RFC 5816 boundary documented |
| [V1 JSON Schema](../../../schemas/majik-timestamp-v1.schema.json) | Structural schema draft |
| [V2 JSON Schema](../../../schemas/majik-timestamp-v2.schema.json) | Structural schema draft |
| [Test vector plan](../../TSA_POLICY_AND_TEST_VECTORS.md) | Required deterministic vectors identified; complete vectors remain outstanding |
| [RFCXML source scaffold](../../../ietf/draft-fabian-majiktimestamp-00.xml) | Initial authoring scaffold; not submission-ready |
| [ISE cover-letter template](ISE-SUBMISSION-COVER-LETTER.md) | Preparation template |

## 4. Technical readiness checklist

The following items should be completed before the document is submitted to the ISE.

### Protocol definition

- [ ] Freeze the terminology and protocol name.
- [ ] Specify the V1 and V2 wire data models unambiguously.
- [ ] Specify canonicalization with byte-exact examples.
- [ ] Specify digest algorithm identifiers, accepted algorithms, output sizes, and deprecation rules.
- [ ] Specify timestamp grammar, UTC semantics, precision, and permitted ranges.
- [ ] Specify nonce generation, entropy expectations, uniqueness, and replay semantics.
- [ ] Specify the authenticated fields and clearly identify unauthenticated metadata.
- [ ] Specify schema versioning, downgrade behavior, and migration rules.
- [ ] Specify parser limits and malformed-input handling.
- [ ] Decide whether a standalone transport, container, or request/response protocol is in scope.

### Security and trust

- [ ] Obtain an independent cryptographic and protocol review.
- [ ] Specify TSA identity enrollment and trust distribution.
- [ ] Specify key activation, rotation, retirement, revocation, and compromise handling.
- [ ] Specify long-term verification and historical trust evidence.
- [ ] Specify operational time-source requirements and a measurable accuracy policy, or explicitly limit claims.
- [ ] Assess replay, nonce misuse, digest substitution, downgrade, parser abuse, and clock manipulation.
- [ ] Ensure no part of the document reveals secrets or operational details that increase attack surface.
- [ ] Ensure the public policy does not claim controls that have not been implemented and evidenced.

### Interoperability and implementation

- [ ] Publish deterministic V1 and V2 canonical payload vectors.
- [ ] Publish positive and negative verification vectors.
- [ ] Publish at least one independent verifier implementation or interoperability report.
- [ ] Document the current service request profile separately from SDK capabilities.
- [ ] Reconcile the current service adapter with the library V2 digest model, or explicitly document the service's supported profile.
- [ ] Define the exact behavior for repeated requests and any response-reuse semantics.
- [ ] Document any optional interoperability adapter without claiming native RFC 3161 conformance.
- [ ] Validate JSON and CBOR representation equivalence where applicable.

### Editorial and RFC process

- [ ] Confirm the intended audience and the protocol's relevance beyond one product deployment.
- [ ] Confirm whether Informational or Experimental is the appropriate requested category.
- [ ] Complete the RFCXML source and render it using current xml2rfc tooling.
- [ ] Run the IETF idnits tool and resolve applicable issues.
- [ ] Check references, terminology, abbreviations, examples, and normative language.
- [ ] Complete the Security Considerations section.
- [ ] Complete the IANA Considerations section. If no action is required, say so explicitly.
- [ ] Complete the Copyright and Intellectual Property review.
- [ ] Confirm all authors agree to the IETF Note Well and applicable IPR rules.
- [ ] Identify competent, independent potential reviewers and obtain permission to provide their contact information.
- [ ] Prepare the ISE cover letter.
- [ ] Obtain approval to publish the document under terms suitable for open implementation and reuse.

## 5. ISE submission requirements to prepare

The ISE checklist asks the submitter to post the document as an Internet-Draft first, then email the Independent Submissions Editor. The submission email should include:

1. The posted Internet-Draft filename.
2. The requested category: Informational or Experimental.
3. A summary of relevant prior discussion in an IETF working group or the IESG, if any.
4. An assertion that the document does not require an IANA allocation that requires IETF Review or Standards Action.
5. A statement explaining the document's purpose, intended audience, merits, and significance.
6. Acknowledgment that the applicable IPR rules apply, including RFC 4846 and RFC 5744.
7. Suggestions for competent and independent potential reviewers, including contact information.

The Independent Stream also expects documents to be technically accurate, concise, relevant to the Internet community, and safe to publish. It generally favors documents that permit open implementation and deployment. The ISE may ask for significant revisions or may decide that a document is not suitable for this stream.

**Do not send the cover letter until a real Internet-Draft has been posted and the author has confirmed the IPR and reviewer details.**

## 6. Internet-Draft format and submission

The current Datatracker submission page recommends a standalone xml2rfc Version 3 XML source file. It can generate plaintext and HTML renderings from the XML. Plaintext can be submitted alongside XML, but it is not necessary when the XML source is valid.

Suggested authoring path:

1. Maintain the authoritative RFCXML source in `ietf/`.
2. Render XML to plaintext and HTML using current xml2rfc tooling.
3. Run idnits against the rendered draft.
4. Resolve all meaningful errors and warnings.
5. Review the rendered output, including references, figures, tables, and code blocks.
6. Submit the XML through the Datatracker.
7. Save the posted draft name and Datatracker URL.
8. Send the ISE submission email with the requested supporting information.

The current RFCXML scaffold is not yet complete enough to submit. Do not submit it as-is.

## 7. IPR, copyright, and licensing

Before submission:

- Confirm who owns the protocol text and implementation-related intellectual property.
- Confirm whether Majikah Solutions OPC authorizes publication and open implementation of the protocol.
- Review the current IETF Trust Note Well and BCP 78 terms.
- Review the ISE's applicable independent-submission IPR process, including RFC 4846 and RFC 5744.
- Ensure the specification does not rely on undisclosed proprietary information needed to implement the protocol.
- Ensure code components intended for reuse include the license language required by the IETF Trust Legal Provisions.

The repository's software license does not, by itself, resolve every author, patent, copyright, or IETF document-rights question. Obtain explicit organizational and author approval before submission.

## 8. IANA considerations

The current MajikTimestamp native specification requests no IANA action and does not create an IANA registry.

If future work requires a media type, URI scheme, protocol parameter, or other assignment, the draft must:

- Identify the exact IANA registry.
- Explain why the assignment is necessary.
- Provide the requested value and complete registration template.
- State the registration policy.
- Obtain the required review or approval.
- Ensure the proposed IANA action is appropriate for the selected RFC publication stream.

Do not request an OID, port, media type, or registry merely to make the protocol appear standardized.

## 9. Public disclosure and security review

The public specification should document externally observable protocol behavior and the requirements for interoperable implementations. It must not disclose:

- Private keys, credentials, API tokens, or secret values.
- Secret names, internal storage paths, or key-management configuration.
- Live signing-key fingerprints or non-public trust material.
- Internal endpoint routing, middleware internals, cache keys, or deployment topology.
- Operational details that would materially help attackers bypass controls.
- Unpatched vulnerability details or sensitive incident information.

Security-relevant protocol limitations must still be documented honestly. Keep vulnerability reproduction details and remediation discussion in the private security-reporting process.

## 10. Submission status

Current status: **Preparation only — no Internet-Draft has been submitted and no RFC publication process has started.**

This status must be updated only after a real Datatracker submission or formal ISE correspondence occurs.

## 11. Official references

- [Independent Submissions — RFC Editor](https://www.rfc-editor.org/authors/rfc-independent-submissions/)
- [ISE submission checklist](https://www.rfc-editor.org/authors/ise/ise-checklist/)
- [Datatracker submission tool](https://datatracker.ietf.org/submit/)
- [Internet-Drafts](https://www.ietf.org/participate/ids/)
- [RFCXML Version 3 — RFC 7991](https://www.rfc-editor.org/rfc/rfc7991)
- [RFC 2119](https://www.rfc-editor.org/rfc/rfc2119)
- [RFC 8174](https://www.rfc-editor.org/rfc/rfc8174)
- [RFC 4846](https://www.rfc-editor.org/rfc/rfc4846)
- [RFC 5744](https://www.rfc-editor.org/rfc/rfc5744)
- [RFC 8126 — IANA Registration Procedures](https://www.rfc-editor.org/rfc/rfc8126)

# MJKSIG Internet-Draft Submission Checklist

**Current status:** Draft authoring and technical-review preparation.  
**Target draft:** draft-fabian-majik-signature-00

**Reference implementation reviewed:** Majik Signature 3.0.1  
**Submission route to evaluate:** RFC Editor Independent Submission Stream  
**Requested category under consideration:** Informational

No Internet-Draft has been posted and no ISE submission has been made. This checklist is not evidence of approval or publication.

## 1. Protocol and implementation alignment

- [ ] Freeze the V3 logical envelope, record, and seal data models.
- [ ] Verify every field and domain separator against the release source.
- [ ] Reconcile size, count, and parser limits with implementation constants.
- [ ] Verify canonical CBOR details against RFC 8949 Sections 4.2.1 and 4.2.3 and the current decoder.
- [ ] Validate the CDDL now included in the -00 RFCXML using an independent RFC 8610 CDDL compiler; verify that every map and group matches the wire and preimage models in the release source.
- [ ] Publish complete positive and negative binary test vectors.
- [ ] Provide at least one independent implementation or cross-language interoperability report.
- [ ] Ensure the algorithm identifier registry is documented, versioned, and has an explicit change-control owner.
- [ ] Publish a frozen snapshot of the base-profile signature algorithm identifiers, key/signature encoding lengths, standards references, and lifecycle status; document the registry-change process and avoid relying on a live external registry for the meaning of a posted draft.
- [ ] Define deterministic treatment of unknown extension fields and future extensions.
- [ ] Review whether the protocol should use COSE or a COSE extension instead of a distinct envelope format.
- [ ] Compare the draft against RFC 9995, RFC 10073, RFC 10082, CMS, and PKIX without overclaiming novelty.

## 2. Security review

- [ ] Obtain independent cryptographic review of the canonical signing payload.
- [ ] Review policy hash construction and co-signer policy-binding requirements.
- [ ] Review multi-algorithm all-signatures-must-verify semantics.
- [ ] Review seal snapshot inclusion and exclusion rules.
- [ ] Review embedded-key versus trusted-identity separation, including default caller-trust requirements and explicit embedded-key compatibility.
- [ ] Test signer-fingerprint impersonation with a different embedded public-key set.
- [ ] Verify required-signer and quorum evaluation uses caller-trusted identities.
- [ ] Review content verification versus commitment-only verification. The base V3 envelope does not require identical contentHash descriptors for all signer records; verify that every supplied signer digest is checked against original content bytes when a common content object is required.
- [ ] Review previousSignatureHash domain separation, SHA-256 record hashing, exact descriptive CBOR record preimage, TSA-field exclusion, `{ alg, hash }` descriptor with `alg: "hash:sha-256"`, and predecessor-chain validation.
- [ ] Verify that tests distinguish removal of an interior record (which breaks a retained later link) from truncation of final records (which a predecessor chain alone cannot detect); verify the exact-sequence attestation and required-seal behavior.
- [ ] Test reordered, removed, substituted, incomplete, and stale concurrent co-signature sequences.
- [ ] Verify legacy V3 multi-signer envelopes remain readable but cannot be extended without an authenticated chain.
- [ ] Review requireSealed, expectedPolicyHash, missing-seal behavior, and trusted-sealer separation.
- [ ] Verify V2 hash-only seal results are always disclosed as unauthenticated.
- [ ] Review downgrade, substitution, replay, algorithm-lifecycle, and cross-protocol risks.
- [ ] Review parser complexity, nesting, byte limits, allocation, and malformed CBOR behavior.
- [ ] Review algorithm selection and policy profiles for constrained devices.
- [ ] Review long-term validation and key-compromise limitations.
- [ ] Confirm public security claims are evidenced and appropriately qualified.

## 3. Interoperability and evidence

- [ ] Produce exact canonical payload fixtures for every base record field and optional field.
- [ ] Produce multi-signer, multi-algorithm fixtures.
- [ ] Produce tests for duplicate IDs, reordered arrays, altered public keys, altered signatures, and altered policy hashes.
- [ ] Produce authenticated-seal fixtures, including missing seal, wrong sealer, modified snapshot, policy-hash mismatch, and post-seal mutation cases.
- [ ] Produce linked multi-signer fixtures with exact previousSignatureHash preimages, plus negative cases for broken links, reordered arrays, removed records, and stale concurrent submissions.
- [ ] Produce trust-substitution fixtures where signerId claims a trusted fingerprint but the embedded key set differs.
- [ ] Produce vectors for empty and populated content-type metadata and optional commitments.
- [ ] Test decoder rejection of non-deterministic CBOR and trailing bytes.
- [ ] Verify the 16 MiB envelope boundary and signer/algorithm limits.
- [ ] Include algorithm-specific vector provenance and dependency/version details.
- [ ] Ensure reference vectors can be consumed without Majik SDK source code.

## 4. Editorial and RFCXML

- [ ] Render the XML with current xml2rfc v3.
- [ ] Review HTML, plaintext, and any generated PDF for layout and content.
- [ ] Run the current IETF idnits checker.
- [ ] Resolve errors and explain or eliminate meaningful warnings.
- [ ] Verify all references, dates, titles, RFC status, and URLs.
- [ ] Review all BCP 14 key words and ensure they describe normative protocol requirements.
- [ ] Ensure all normative definitions appear in the draft, not only repository Markdown.
- [ ] Verify examples are complete enough to implement and do not use placeholders as test vectors.
- [ ] Ensure the abstract and introduction do not claim X.509 replacement or IETF endorsement.
- [ ] Ensure IANA Considerations accurately reflect the existing media-type registrations and request no duplicate allocation.

## 5. Independent Submission Stream fit

- [ ] Before posting, assess whether the proposal is appropriate for the Independent Submission Stream. The RFC Editor's current guidance says that foundational formats upon which standards are expected to be built are generally not accepted in that stream; MJKSIG is a proposed base envelope format, so this is a material eligibility question, not an editorial detail.
- [ ] Ask the ISE or the independent-submissions discussion list for venue guidance before treating an ISE submission as the intended publication route. Be prepared to consider an IETF/IRTF process or another standards venue if the goal is a broadly adopted foundational format.
- [ ] State the Internet-community interoperability problem and why a new format is justified despite existing CMS, COSE, RFC 9995, RFC 10073, and RFC 10082 mechanisms. Do not rely on the existence of a reference implementation or a product ecosystem alone to establish this case.

## 6. IPR, copyright, and submission

- [ ] Confirm authorship and organizational authority to publish the specification.
- [ ] Review the current IETF Trust Legal Provisions and applicable IPR rules.
- [ ] Review RFC 4846, RFC 5744, and current ISE guidance.
- [ ] Confirm rights to publish code components and include required license text where appropriate.
- [ ] Confirm the intended publication stream and category.
- [ ] Identify independent reviewers and obtain permission before sharing their contact details.
- [ ] Post the Internet-Draft through the Datatracker.
- [ ] Save the exact posted filename and Datatracker URL.
- [ ] Only after posting, complete and send the draft-specific ISE submission correspondence.

## 7. Public-status wording

Until submission and publication milestones actually occur, use:

> Proposed Internet-Draft; under author review. Not submitted, adopted, or approved by the IETF.

Do not describe a source XML file as an Internet-Draft already posted to the Datatracker. Do not describe an Independent Stream publication as an IETF Standards Track RFC.

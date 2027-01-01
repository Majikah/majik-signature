# Independent Submission Editor — MJKSIG Envelope Draft Email Template

**Do not send this template until an Internet-Draft has been posted and all statements have been reviewed.**

To: rfc-ise@rfc-editor.org  
Subject: Independent Submission consideration — [exact posted MJKSIG draft filename]

Dear Independent Submissions Editor,

I would like to submit the following Internet-Draft for consideration through the Independent Submission Stream:

- **Internet-Draft filename:** [exact filename returned by the Datatracker]
- **Datatracker URL:** [posted draft URL]
- **Requested category:** Informational

## Purpose, audience, merits, and significance

The document specifies the Majik Signature Envelope Format (MJKSIG), a detached, CBOR-based digital-signature envelope with versioned signer records, namespaced cryptographic identifiers, embedded public-key verification material, issuer-authenticated signer policy, authenticated predecessor links for co-signing order, caller-trusted identity semantics, and authenticated envelope sealing.

The intended audience includes implementers of document-signing systems, cryptographic software, secure file distribution, digital evidence systems, and constrained or embedded applications that need a portable multi-signer envelope.

The document's contribution should be evaluated in the context of existing standards including X.509/PKIX, CMS, COSE, RFC 9995, RFC 10073, and RFC 10082. Its claimed contribution is the combined envelope model, not the invention of multiple signatures, content digests, timestamps, or CBOR. It does not claim to replace PKIX identity assurance, to make COSE or CMS inadequate, or to be an IETF-endorsed protocol.

The reference implementation package is released under the Apache License 2.0. That code license is distinct from the publication rights and IETF Trust permissions required for the submitted document; those must be confirmed separately before sending this correspondence.

[Add a concise explanation of independent implementation evidence, interoperability results, and relevance beyond the reference implementation.]

## Prior IETF discussion

[Summarize any relevant discussion in an IETF working group or with the IESG. If there has been none, say so explicitly.]

## IANA considerations

The document requests no new IANA action and introduces no allocation whose assignment policy requires IETF Review or Standards Action. The MJKSIG media type is already registered in the IANA media type registry. Confirm the exact registry entry and wording immediately before submission.

## IPR and document rights

[Confirm that the authors have reviewed the current ISE instructions, applicable IPR rules (including RFC 4846 and RFC 5744), and the IETF Trust Legal Provisions. Explicitly confirm the rights needed for RFC Editor publication and open implementation, including permission for derivative works as required by the current process. Do not infer this confirmation solely from the Apache-2.0 license on the software repository.]

## Independent reviewers

[Provide names, affiliations, expertise, and email addresses only after obtaining permission.]

Thank you for considering this submission.

Sincerely,

Josef Elijah Fabian  
Majikah Solutions OPC  
business@majikah.solutions  
https://github.com/Majikah/majik-signature

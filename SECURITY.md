# Security Policy

This document describes the security model, trust boundaries, and limitations of
`@majikah/majik-signature`. It is written to reflect the implementation and
should not be interpreted as a claim of independent cryptographic certification.

## Reporting a vulnerability

Please do not disclose an unpatched security vulnerability in a public issue.

Report privately through [GitHub Private Vulnerability Reporting](https://github.com/Majikah/majik-signature/security)
or by email to [business@majikah.solutions](mailto:business@majikah.solutions)
with `SECURITY` in the subject. Include the affected release/commit, runtime or
platform, impact, and a minimal reproduction or proof of concept where possible.

Response and remediation are best-effort. There is no contractual response SLA
or paid bug bounty program. Please allow a reasonable opportunity to
investigate and address a report before public disclosure.

## Security model

Majik Signature signs and verifies content and structured attestations using
registered signature algorithms. Its security boundary is the relationship
between the exact bytes being verified, the signature record, the declared
algorithm set, and the public keys the calling application has chosen to trust.

The V2 default signing profile is hybrid Ed25519 + ML-DSA-87. V2 supports
algorithm agility through an explicit signature-handler registry; it does not
silently substitute an algorithm when a requested ID is unsupported or
ineligible for signatures. V1 remains available for compatibility and is
handled through explicit version dispatch.

### What successful verification means

A successful verification means the supplied content matches the signed
content digest and the included signature primitives verify against the public
keys supplied to the verification operation.

It does **not**, by itself, establish:

- The real-world identity of the key owner.
- That the supplied public key belongs to a person or organization.
- That the signer was authorized to approve the content.
- That the signature has not been revoked or superseded.
- That the signing time is independently trustworthy.
- That the content is safe to open, execute, render, or process.

Applications must obtain expected signer keys from an independently trusted
source and apply their own authorization, revocation, key-rotation, and
business-policy decisions. A public key embedded in a signature record is
evidence to verify against, not an independent trust anchor.

### Envelope policies

V2 envelope policies are integrity commitments, not identity certificates.
The issuer authenticates the selected policy and issuer algorithm profile by
including the policy commitment in its signature. Later signatures are checked
against the policy's signer and algorithm rules.

Applications should configure policy before the first signature, use signer
allowlists where the workflow requires known participants, and treat a policy
as untrusted until the issuer's signature and the relevant signer keys have
been verified. An open policy intentionally permits a broader set of signers
or algorithms and must not be mistaken for an access-control boundary.

### Timestamps and external attestations

A timestamp written by a signer is a signed claim, not proof of trusted wall
clock time. A TSA token is only as trustworthy as the TSA identity and public
key configured by the application. Merely attaching or parsing a TSA token
does not establish trust; callers must verify it against a trusted TSA signer
and enforce nonce, scope, time, and freshness requirements appropriate to
their workflow.

Similarly, external chain anchors and notary metadata do not become trusted
solely because they are present in an envelope. Applications should verify
external evidence using the relevant chain or service and their own trust
configuration.

## Untrusted-input handling

Signature JSON, V1/V2 records, envelopes, detached sidecars, CBOR values,
signer metadata, and algorithm identifiers must be treated as untrusted input.

The implementation applies structural checks before cryptographic work,
including:

- Explicit supported-version dispatch; a failed V2 parse or verification is
  not retried as V1.
- Canonical Base64 and digest encodings, strict algorithm identifiers, and
  algorithm-specific public-key/signature lengths.
- Duplicate and mismatched key/signature rejection, canonical algorithm order,
  and rejection of undeclared V2 record/envelope fields.
- Plain-data-object checks that reject accessor-backed protocol objects,
  inherited schema fields, sparse arrays, and array entries implemented as
  getters.
- Bounds on serialized envelope/CBOR input, signer counts, allowlist entries,
  signature algorithms per signer, metadata strings, and nested TSA depth.
- CBOR framing checks that reject empty or trailing top-level data.

Current parser limits include a 16 MiB serialized envelope/CBOR ceiling, at
most 1,024 signatures per envelope, at most 1,024 allowlist entries, at most
32 algorithms in one signer profile, and a maximum TSA nesting depth of 8.
These are defensive parser bounds, not guarantees against every form of
resource exhaustion in an application.

The library cannot make hostile JavaScript Proxy traps side-effect free. Code
that accepts arbitrary JavaScript objects from another trust domain should
prefer serialized JSON/CBOR bytes and the library's parsers rather than passing
live objects across a trust boundary.

### Content and file handling

A valid signature authenticates content bytes, not the safety of the content.
Do not execute, render, extract, or parse a signed file solely because its
signature verifies. Continue to apply content-type allowlists, sandboxing,
malware scanning, archive expansion limits, and safe file handling in the
application.

The library supports streaming hashing and large-file workflows. Applications
must still apply workload-specific limits to file sizes, stream duration,
concurrency, memory use, decompression, and downstream processors.

### Manifest integrity and migration

A MJKSMAP v2 root hash is an unkeyed SHA3-512 commitment to the canonical manifest payload. It can detect a change when compared with a previously trusted or retained hash, but it does not authenticate a manifest if an attacker can replace both the manifest and its hash. It is not a signature, identity proof, or authorization decision. Applications must verify each nested signature envelope against independently trusted signer keys and apply their own policy to manifest paths and file resolution. A matching content digest does not by itself establish that a path or filename is authoritative.

The migration helpers convert supported V1 records, envelopes, and containers into the current V2 representation. They preserve historical signed-payload semantics where required; they do not re-sign old content or establish signer trust. The artifact-inspection helper can report header support or structural validity, but neither mode performs signer authorization or establishes cryptographic authenticity. Applications must perform normal verification after migration or inspection.

## Cryptographic implementation and agility

Majik Signature uses algorithm definitions and identifiers provided by Majik
Key, and its own immutable handler registries for the signature and hash
operations it implements. Only algorithms registered for signature purpose
and backed by an installed handler can be used.

The default profile is Ed25519 + ML-DSA-87. Other registered algorithms may
have different standardization, implementation, and maturity statuses.
Experimental algorithms must be enabled deliberately by the application and
must not be described as equivalent in assurance to the default stable profile
without an independent assessment.

Algorithm agility is a migration mechanism, not a promise that every algorithm
is equally mature, interoperable, performant, or suitable for every use case.
Applications that require a fixed profile should enforce it using the V2
policy and their own verification policy.

## Runtime and dependency limitations

Majik Signature runs inside the application's JavaScript runtime. It cannot
protect signing keys or verified content from an attacker who already controls
the process, runtime, browser extension environment, host operating system,
or application code. It is not a hardware security module, certificate
authority, identity provider, revocation service, trusted timestamp authority,
malware scanner, or secure execution sandbox.

JavaScript memory handling and garbage collection do not provide a general
guarantee that every copy of sensitive material can be erased. Key lifecycle
and secret storage are responsibilities of Majik Key and the application that
uses it.

The package depends on upstream cryptographic and serialization libraries.
Repository CI and regression tests are not a substitute for an independent
cryptographic audit, dependency review, secure release process, or
application-level penetration test.

## Secure usage guidelines

1. Retrieve expected signer public keys from an independently authenticated
   source. Do not trust keys solely because they are embedded in the envelope.
2. Enforce the exact signer and algorithm policy required by the workflow.
   Avoid open policies where participant admission must be restricted.
3. Treat V1 compatibility as a parsing and verification feature, not as an
   endorsement of new V1 signatures. Use V2 for new signing operations.
4. Verify TSA and external anchoring evidence against configured trust anchors;
   do not equate a timestamp string or metadata field with trusted time.
5. Apply limits and sandboxing to the content and file-handling pipeline even
   after signature verification succeeds.
6. Keep the package and cryptographic dependencies updated, and run the
   project's typecheck, security lint, and complete test suite in CI.

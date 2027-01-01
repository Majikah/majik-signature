# Security Policy

This document describes the security model, trust boundaries, and limitations of
`@majikah/majik-signature`. It is written to reflect the implementation and
should not be interpreted as a claim of independent cryptographic certification.

## Long-term evidence preservation

Applications that need durable verification should preserve the original artifact bytes, versioned signature/envelope records, timestamp requests and tokens, trust and authorization snapshots, applicable policy versions, historical revision bytes, separate signing-order attestations, and independently verifiable external-anchor evidence. A verification report is a derived record and does not replace its supporting evidence. See [LONG_TERM_EVIDENCE_PRESERVATION.md](./docs/TRUST_AND_EVIDENCE.md) for a structured application-owned retention model. The SDK does not provide archival storage, trusted trust-bundle distribution, or retention enforcement.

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

The current root-default signing profile is V3 hybrid Ed25519 + ML-DSA-87. V3
supports algorithm agility through the Majik Key-backed signature-handler
registry and commits the selected signer/algorithm policy in each record. V2
remains an explicit compatibility protocol for existing files and workflows
that do not yet have V3 schemas; V1 remains available for legacy compatibility.
All three protocols are routed by their declared version.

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

For V2 and V3 file verification, the SDK exposes `cryptographicallyValid` and
`trusted` separately. V2 retains its historical embedded-key fallback for
compatibility; it reports embedded keys as untrusted, and applications should
set `requireTrustedSigners: true` when every V2 signer must match caller-held
trust.

V3 fails closed by default: every signer must resolve to a caller-trusted
identity for the overall result to be `valid`. Supplying `expectedSigners` or
a `trustProvider` establishes the trust source; a missing, mismatched, or
unknown key does not become trusted merely because the signature verifies
against the envelope's embedded key. Applications that deliberately need
embedded-key-only compatibility must set `allowEmbeddedSigners: true` (or
explicitly set `requireTrustedSigners: false`). Setting
`requireTrustedSigners: true` overrides that opt-in. The V3 CLI follows the
same fail-closed default; `--allow-embedded-signers` is the explicit
compatibility switch.

V3 required-signer and quorum constraints always count caller-trusted
identities. Embedded-key verification can leave
`policyEvaluation.satisfied` true while `trustedSatisfied` is false; in that
case the overall V3 result remains invalid.

`allowEmbeddedSigners: true` is a compatibility switch for cryptographic
verification against public keys carried in the envelope. It does not
authenticate signer identity or authorization. Applications must check
`trusted` and use caller-owned signer descriptors or a `trustProvider`
before identity-sensitive decisions. A `valid: true` result in this explicit
compatibility mode is not evidence that the embedded key belongs to a named
person or organization.

### V2 envelope policies

V2 envelope policies are integrity commitments, not identity certificates.
The issuer authenticates the selected policy and issuer algorithm profile by
including the policy commitment in its signature. Later signatures are checked
against the policy's signer and algorithm rules. V2's historical hash-only seal
can establish only that the stored digest matches the envelope state; its
verification result now explicitly reports `authenticated: false`. It must
not be described as a signer-authenticated seal.

Applications consuming V2 seal results must check
`authenticated === true` before treating a seal as authenticated; the V2
hash-only verifier always returns `authenticated: false`, including when
`valid: true`. Do not use V2 hash-only seals as signer identity, authorization,
or approval evidence.

Applications should configure policy before the first signature, use signer
allowlists where the workflow requires known participants, and treat a policy
as untrusted until the issuer's signature and the relevant signer keys have
been verified. An open policy intentionally permits a broader set of signers
or algorithms and must not be mistaken for an access-control boundary.

Policy schema v1 preserves the original signer-admission and algorithm-rule
commitment. Policy schema v2 adds issuer-committed `requiredSigners` and/or a
minimum `quorum`; the policy-v2 hash uses a separate domain from the v1 hash.
A required identity must also be present in the policy signer allowlist so its
fingerprint is bound to its public keys. A quorum-only policy may use an open
signer rule. Existing schema-v0/v1 policies and historical signature records
remain readable and retain their original signed-payload interpretation.


### V3 envelope policies

V3 signature records require a mandatory policy hash. The issuer creates the
initial envelope policy before signing, and each participant signs the same
policy commitment. The policy can express an open or allowlist signer rule,
an issuer-algorithm rule, required signer fingerprints, and a distinct-signer
quorum. A V3 seal is a dedicated signature from an eligible envelope
participant over a domain-separated envelope snapshot.

Policy integrity, cryptographic validity, and signer trust are distinct
signals. A valid V3 signature with an embedded public key proves only that the
signature is consistent with those key bytes; it does not establish the
identity of the signer. Applications should verify against independently
trusted `ExpectedSignerV3` descriptors, and provide a trusted sealer
descriptor when seal identity matters.

The SDK reports `policyIntegrity` separately from `policyEvaluation`.
Integrity confirms that the issuer policy commitment matches the policy data;
evaluation reports both cryptographically verified and caller-trusted
satisfaction. Runtime `requiredSigners` and `quorum` constraints are
additive: identities are unioned and the greater quorum applies, so a verifier
cannot relax issuer requirements. `satisfied` uses cryptographically verified
identities, while `trustedSatisfied` uses only identities matched to
caller-supplied trusted public keys. V3's final `valid` result requires the
trusted requirements to be satisfied; otherwise cryptographic validity alone
is not enough. These values must not be interpreted as a trust certificate
for the issuer; applications must independently authenticate the issuer and
every signer whose identity matters.

A missing required signer or quorum makes the overall verification `valid`
result false without turning an otherwise valid signature proof into a
cryptographic failure. Consequently `cryptographicallyValid` may be true
while the participant policy is incomplete. `getEnvelopeInfo().policyRequirements`
is descriptive metadata only and must never be used in place of verification.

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

Signature JSON, V1/V2/V3 records, envelopes, detached sidecars, CBOR values,
signer metadata, and algorithm identifiers must be treated as untrusted input.

The implementation applies structural checks before cryptographic work,
including:

- Explicit supported-version dispatch; a failed V1, V2, or V3 parse or
  verification is not retried as another protocol.
- Embedded verification rejects multiple Majik-owned signature blocks in
  JPEG, PNG, FLAC, MP3, MP4 and WAV rather than extracting one while stripping
  every duplicate.
- Canonical Base64 and digest encodings, strict algorithm identifiers, and
  algorithm-specific public-key/signature lengths.
- Duplicate and mismatched key/signature rejection, canonical algorithm order,
  and rejection of undeclared fields in each versioned record/envelope schema.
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

The explicit `migrate*V1ToV2()` helpers convert supported V1 records, envelopes, and containers into V2 representations. They preserve historical signed-payload semantics where required; they do not re-sign old content or establish signer trust. The separate V3 legacy-preservation helper retains exact source bytes and a digest without reissuing them. Artifact inspection can report header support or structural validity, but neither inspection nor migration establishes signer authorization or cryptographic authenticity. Applications must perform normal version-specific verification after migration or inspection.

## Cryptographic implementation and agility

Majik Signature uses algorithm definitions and identifiers provided by Majik
Key, together with an immutable signature-handler registry in this SDK. Only
algorithms registered for the signature purpose and backed by an installed
handler can be selected. The current registry provides **29 standalone signature algorithms** and **3 RFC 10073 composite handlers**. The complete standalone list, standards lineage, and maturity status are maintained in the [Supported signature algorithms](./docs/README.md#supported-signature-algorithms) table. The three composite handlers are distinct algorithm IDs rather than two separately selected component algorithms; see the [RFC 10073 composite guide](./docs/ietf/composite-ml-dsa-65-ed25519.md).

V2 accepts a non-empty, duplicate-free selected set of up to 32 algorithm
entries per signer record. The value 32 is the parser/protocol bound, not a
claim that every permitted ID is an implemented standalone primitive. This
release provides 29 standalone handlers and 3 RFC 10073 composite handlers.
A selected set can be used only when the supplied Majik Key contains every
corresponding private keypair. A signature record binds its exact selected
algorithm IDs and matching public keys into the signed payload. Each selected
primitive signs that same payload, and every declared signature must verify.
Removing or changing one algorithm entry is not a downgrade path: it changes
the signed payload and invalidates the record. The library never adds a
preferred algorithm to an explicit caller selection and never silently
replaces an unavailable algorithm.

**The selected set must also exist in the supplied Majik Key.** New Majik Key
accounts include Ed25519 and ML-DSA-87 as core signing keys. Other signing
algorithms are optional and must be present in the account's stored keypairs.
Importing or restoring a key only makes available the keys that the restored
account contains or that the caller explicitly derives during a mnemonic-based
restore. A key must be unlocked to sign. Applications can check key presence
with `hasKeys()` before starting an operation.

The default profile is Ed25519 + ML-DSA-87. The SDK also exports Hybrid Light,
PQ Hybrid Compact, and Maximum PQ presets, but presets are conveniences rather
than an exhaustive list of allowed combinations. The exact algorithm set is cryptographically bound into each V2 or V3 record. Applications that require a
fixed profile should check `requiredAlgorithms` during content verification
and configure an appropriate V2 envelope algorithm policy for multi-signer
files.

Algorithm agility is not a promise that every algorithm has equal maturity,
interoperability, performance, or suitability for every workload. In
particular, SLH-DSA signature size and signing time vary by parameter set;
Falcon remains experimental. Assess the chosen combination for the
application's performance, compatibility, and assurance requirements before
deploying it.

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
3. Treat V1 and V2 compatibility as parsing and verification features, not as an endorsement of new legacy signatures. Use V3 for new signing operations; select V1 or V2 only when compatibility with an existing artifact or V2-only workflow requires it.
4. Verify TSA and external anchoring evidence against configured trust anchors;
   do not equate a timestamp string or metadata field with trusted time.
5. Apply limits and sandboxing to the content and file-handling pipeline even
   after signature verification succeeds.
6. Keep the package and cryptographic dependencies updated, and run the
   project's typecheck, security lint, and complete test suite in CI.


## V3-specific security properties

V3 uses a strict deterministic-CBOR profile for cryptographic payloads and
requires a mandatory issuer policy hash in every V3 signature record. Each
co-signer therefore signs the same policy commitment. The envelope parser
checks policy-hash consistency, allowlist/key binding, required signer
constraints, and quorum limits before verification.

A V3 envelope seal includes a dedicated V3 signature from a participant over a
domain-separated seal payload. Recomputing the snapshot digest alone is not
sufficient. Cryptographic seal validity and caller-trusted sealer identity
remain separate results; applications must supply an independently trusted
`expectedSealer` when they require identity trust.

When an application requires a seal, it must set `requireSealed: true`.
For security-sensitive workflows, also set `requireTrustedSealer: true` and
supply a caller-trusted `expectedSealer` or `TrustProvider`. A missing seal
fails these requirements. Use `expectedPolicyHash` to pin the canonical
issuer policy digest expected by the application. A seal's presence alone
does not prove who applied it.

The V3 legacy-preservation helper retains exact V1/V2 artifact bytes and a
source digest. It does not verify, re-sign, or upgrade those signatures. Use
the historical version-specific verifier for the preserved artifact. V3 does
not silently retry a failed V1/V2 or V3 verification as another version.

See [V3_PROTOCOL_SPEC.md](./docs/V3_PROTOCOL_SPEC.md) for the precise payload and
wire rules, and [V3_COMPATIBILITY_MATRIX.md](./docs/COMPATIBILITY_MATRIX.md) for
current workflow coverage and release gates.

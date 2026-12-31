# V3 Compatibility and Release Matrix

**Target package release:** 3.0.0  
**Finalization PR:** [#37](https://github.com/Majikah/majik-signature/pull/37)  
**Protocol default:** V3 for new raw records, single-file workflows, root TSA issuance, SignRoom file methods, and MJKSMAP/batch APIs

## Protocol routing

| Artifact/workflow | 3.0.0 route | Compatibility behavior |
| --- | --- | --- |
| V1 signature record | V1 parser and verifier | Preserved; explicit V1 output through `MajikSignature.v1` |
| V2 signature record | V2 parser and verifier | Preserved; explicit V2 operations through `MajikSignature.v2` |
| V3 signature record | V3 parser and verifier | Current root default for new records |
| V1 envelope/file | V1 handler | Historical V1 payload and seal semantics retained |
| V2 envelope/file | V2 handler | Historical V2 payload and hash-seal semantics retained |
| V3 envelope/file | V3 handler | Policy-bound signing, caller-trust verification, authenticated seal |
| MJKSIG outer container | Existing container framing | CBOR container version 2 carries inner logical schema 3 |
| MJKSMAP / batch root APIs | V3 default | Root `signBatchDetached()`, `signBatchDetachedStream()`, `verifyFilesFromMjksMap()`, `verifyFilesFromMjksMapStream()`, `verifyFilesFromMjksMapWithKey()`, and `summarizeBatchVerification()` use the authenticated V3 manifest. Explicit `...V2` methods and `MajikSignature.v2` preserve V2 behavior. |
| SignRoom root APIs | V3 default | Root `signSessionFile()` / `verifySessionFile()` use V3 participant context commitments; `signSessionFileEmbedded()` provides embedded V3 signing. V2 access is explicit through `...V2` methods or `MajikSignature.v2`. |
| TSA issuance root API | V3 default | Root `signTSA()` issues V3 tokens. V2 issuance remains available through `signTSAV2()` or `MajikSignature.v2`; V1/V2 payloads remain unchanged. |
| Revision chains / signing order / anchors SDK | V3 and V2 | V3 has domain-separated revision commitments, a separately signed order attestation, and seal-bound anchor requests with explicit external evidence verification; V2 historical helpers remain supported. |
| CLI single-file sign/verify/seal | V3 default | `--v2` and `--v1` select historical protocols |
| CLI folder/MJKSMAP/SignRoom/batch/signing-order workflows | V2 | V3 root SDK methods are available, but dedicated V3 CLI subcommands are not included in 3.0.0. The CLI rejects unsupported V3 combinations rather than silently falling back. V3 TSA request/attach is available for single-file envelopes. |

## 3.0.0 implementation coverage

| Milestone | Implementation | Validation expectation |
| --- | --- | --- |
| V3 protocol and deterministic serialization | Deterministic-CBOR profile, canonical V3 signature payload, policy/snapshot/seal domains, JSON/CBOR records and envelopes | Golden vectors, malformed-CBOR and canonical-input tests |
| Authenticated seals and co-signer policy commitments | Every participant signs one issuer policy hash; required-signer and quorum evaluation; participant-authenticated seal | Policy mutation, signer substitution, seal mutation, and trusted-sealer tests |
| Version-aware parsing and backward compatibility | Root parsers and verification dispatch support V1/V2/V3; V1/V2 implementations remain explicit | Historical fixtures and no-downgrade tests |
| V3 single-file SDK | Root embedded/detached signing, verification, and authenticated sealing | Embedded and detached root-facade tests across supported format handlers |
| V3 native timestamp tokens | Request-generated nonce/ID; content/signature digest scopes; TSA policy commitment; V3 signature; freshness, expected-request binding, explicit TSA trust, and envelope trusted-time integration | Issue/attach/verify, request replay/tamper, freshness, JSON/CBOR round trips, TSA trust, and historical retired-key tests |
| Algorithm lifecycle policy | Caller-owned status lookup separates active, verify-only, disabled, and unknown; no provider preserves local registry behavior | New signing rejected for verify-only/disabled/unknown; verify-only historical checks allowed; disabled/unknown fail closed; envelope and timestamp operations exercise provider |
| V3 CLI single-file workflows | V3 default, explicit selectors, trusted signer/sealer/TSA descriptors, TSA request/attach, required trusted signature-scope timestamps, required signer/quorum, authenticated sealing, inspection and can-sign dispatch | CLI parser, V3 sign/verify/seal/TSA workflows, request binding, trust and tamper tests |
| Documentation and package surface | V3 root API, migration guide, explicit V2 routes, versioned package exports | API docs, package smoke tests and consumer type checks |
| Root facade workflow parity | V3 root TSA issuance, SignRoom file methods, buffered/streaming MJKSMAP batch, key-pinned verification, summary, seal and extraction; explicit V2 aliases | Root-facade tests, V3 stream truncation/path tests, buffered existing-embedded-metadata tests, V2 regression tests |
| V2 compatibility retention | Historical MJKSMAP, batch, SignRoom, TSA, revisions/order, and anchor formats remain available through explicit legacy APIs; V3 has separately versioned SDK protocols for the capabilities listed above | V2 regression suites must explicitly select V2 and preserve V1/V2 TSA canonical bytes |

## Compatibility invariants

- Never change V1 or V2 canonical payload bytes, signature fields, timestamps, or seal interpretation.
- Never rewrite `version: 1` or `version: 2` to `version: 3`.
- Never retry a failed verification with another protocol version.
- V3 signatures require `payloadVersion: 3` and a mandatory policy hash.
- Every V3 co-signer must sign the same issuer policy hash.
- A V3 authenticated seal is checked as a signature, not only as a recomputed hash.
- Embedded public keys are cryptographic inputs, not proof of real-world identity.
- Migration evidence checks exact-byte preservation only; it does not verify or reissue the legacy signature.
- V3 CLI support in this release is limited to single-file workflows and TSA request/attachment. V3 MJKSMAP/batch, SignRoom, revision-chain, signing-order, and chain-anchor APIs are SDK capabilities without matching dedicated CLI subcommands; the CLI routes its supported folder/MJKSMAP/SignRoom/signing-order commands through V2 and rejects unsupported combinations rather than silently falling back.

## Pre-publication release gate

Package version 3.0.0 is a release candidate target, not evidence of publication. Before publishing or tagging:

- [ ] CI passes on the exact release commit for supported Node.js versions.
- [ ] Typecheck, security lint, full Vitest, build, and installed-package smoke checks pass on supported Node.js versions.
- [ ] V3 root and CLI sign/verify/seal/TSA workflows pass with caller-trusted signer and TSA descriptors.
- [ ] V1/V2 regression fixtures pass without changing their canonical payloads or seal meanings.
- [ ] Installed-tarball exports and the `mjksig` executable are verified from the packed package.
- [ ] Documentation, local links, IETF workspace pointers, and version metadata are consistent.
- [ ] npm trusted publishing and the protected `npm` GitHub environment are configured.
- [ ] Maintainer performs a final review of release notes, provenance, and package contents.

Browser smoke remains optional local/manual validation through `npm run test:browser`; it is not a required CI or release gate because the GitHub-hosted Chrome process timed out. Reconsider browser automation only after it has a bounded, repeatable execution strategy.

No release should be tagged or published solely because the source branch is versioned 3.0.0.


## V3 protocol additions

| Capability | V3 status | Compatibility boundary |
|---|---|---|
| MJKSMAP manifest | Authenticated deterministic-CBOR manifest with issuer-signed root envelope and per-file V3 envelopes | Existing transport header retained; logical schema explicitly version 3 |
| Batch signing | V3 per-file envelopes plus authenticated manifest root | V2 map/batch formats unchanged |
| SignRoom | Per-participant session/challenge/policy hash committed in V3 signature preimage | V2 session context and TSA formats unchanged |
| Revision chain | Per-revision V3 versionChainHash commits file ID, sequential revision, content digest, signer/time, and predecessor hash | V1/V2 revision payloads unchanged |
| Signing order | Separate V3 signature attestation commits envelope policy hash and ordered signer fingerprints | Array order alone is not treated as signed policy |
| External chain anchor | Chain-neutral request commits exact V3 seal snapshot hash; caller verifies transaction inclusion/finality | No implicit chain RPC or transaction submission |

## V3 revision, order, and anchor additions

| V3 revision chains | Domain-separated V3 revision descriptors and predecessor links committed by each revision's signed `versionChainHash` | Chain sequence, predecessor tamper, signer/content/time binding tests |
| V3 signing order | Separate V3-signed order attestation bound to envelope policy hash and exact signer fingerprint sequence | Exact order match/mismatch and serialization tests |
| V3 external seal anchor | Chain-neutral request commits exact V3 seal snapshot hash; explicit chain provider verifies transaction inclusion, confirmations, and finality | Seal/request mismatch, confirmation-depth, and provider-verification tests |

# Compatibility Matrix

This document combines the historical V2 preservation matrix with the current V3 compatibility matrix. V3 is the default for new root-facade workflows; V1 and V2 remain explicit, versioned compatibility surfaces for existing artifacts.

## V3 Compatibility and Release Matrix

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

## Release verification boundary

This matrix documents protocol and API compatibility. It is not a substitute for checking the exact release commit, workflow results, package contents, npm publication state, or release provenance. Those facts are time-dependent and must be verified against the release being prepared. The repository's release workflow performs the configured CI and publication steps; publication additionally depends on the repository's protected `npm` environment and npm trusted-publisher configuration.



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


---

## Pre-2.0.0 Compatibility and V2 Capability Matrix

This document tracks preservation of the pre-2.0.0 Majik Signature feature
set as the package uses V3 by default and retains V2 as an explicit
compatibility route.

## Compatibility verdict

**Yes: the pre-2.0.0 capabilities remain available.** The original V1 reader,
writer, and high-level helper surface is retained behind
`MajikSignature.v1` and the `@majikah/majik-signature/v1` entry point.
Existing V1 wire artifacts remain V1 and must continue to be handled by the V1
protocol when an application needs legacy V1 output.

V2 is not required to write V1 wire data to preserve the old capabilities.
Where a V2-native equivalent exists, use the explicit `MajikSignature.v2`
handler. V2 now covers the V1 stable file-verification, signer-inspection,
sealing, and chain-anchor helper families, in addition to signing-order,
archive-assisted revision verification, and detached batch workflows.

The package-root API changed in 2.0.0 and again in 3.0.0: callers that previously relied on
unsuffixed methods to produce V1 records must use the explicit `.v1`
handler. In 3.0.0, unsuffixed raw-record and single-file workflows move to V3;
callers that need V2 output or V2-only workflows must use `.v2` (or the
V2-suffixed root convenience methods). This is an API-routing migration, not
deleting of historical protocol implementations.

## Capability matrix

| Previous capability | Explicit V2 handler support | Preserved compatibility route |
| --- | --- | --- |
| Raw content signing and streaming | V2-native; crypto-agile registered algorithms | `MajikSignature.v1.sign()` / `signStream()` for V1 output |
| Version-aware parsing and verification | V2 records use V2; root verification dispatches by declared record version | `MajikSignature.v1` for explicit legacy verification |
| JSON, Base64, CBOR, compact records | V2 record serializers and compact APIs | V1 serializers and compact APIs remain on `MajikSignature.v1.Signature` |
| Embedded and detached file signing | V2-native | V1 methods remain available |
| Embedded and detached file verification | V2-native, including revision-aware historical commitment checks; detached verification validates and strips accidental embedded envelopes before hashing, matching V1 | V1 methods remain available |
| Multi-signer policy, sealing, and SignRoom | V2-native envelope policy, seal, and session APIs | V1 allowlist, seal, and session APIs remain available |
| Detached batch signing, map or separate sidecars | V2-native: `signBatchDetached()` | V1 batch writer remains available |
| Streaming detached batch signing | V2-native: `signBatchDetachedStream()` | V1 streaming batch writer remains available |
| Buffered MJKSMAP verification and relocation | V2-native: `verifyFilesFromMjksMap()`; the map model also exposes V1-compatible path, envelope, relocation, magic-prefix, and `isValid()` helpers | V1 batch verifier remains available |
| Streaming MJKSMAP verification and relocation | V2-native: `verifyFilesFromMjksMapStream()` | V1 streaming verifier remains available |
| Batch verification with a key and aggregate summary | V2-native: `verifyFilesFromMjksMapWithKey()`, `summarizeBatchVerification()` | V1 convenience methods remain available |
| File signing order and detached signing order | V2-native: `verifyFileOrder()`, `verifyFileDetachedOrder()` / `verifyDetachedOrder()`, and `normalizeExpectedOrder()`; historical signers use their signed revision commitments and latest bytes are verified directly | V1 methods remain available |
| Tier-1 revision-chain verification | V2-native: `verifyFileChain()`, `verifyDetachedChain()`, and the V1-named alias `verifyFileDetachedChain()`; ordinary file verification also understands revision chains | V1 chain methods remain available |
| Tier-2 archive-assisted revision verification | V2-native: `verifyFileRevisions()`, `verifyFileRevisionsDetached()` / `verifyDetachedRevisions()`; each supplied revision is hashed with its tagged algorithm and matched to its signature | V1 revision methods remain available |
| Envelope/file inspection helpers | V2-native: V1-compatible embed/extract/verify aliases, file/key verification helpers, allowlist, signatory, issuer, envelope-info, multi-sig, and handler-list helpers; records preserve algorithm-indexed keys | V1 inspection methods remain available |
| Seal helpers | V2-native: `seal()`, `sealFile()`, `verifySeal()`, `getSealInfo()`, `isSealed()`; structural seal metadata is kept distinct from cryptographic verification | V1 seal methods remain available |
| Chain-anchor helper workflow | V2-native: `canAnchor()`, `registerChainAnchor()`, `getChainAnchors()`; V2 anchor records bind algorithm-tagged seal digests; registration embeds a supplied record but does not submit an external transaction | V1 experimental anchor helpers remain available |
| Digest/key convenience helpers | V2-native: record-level `expectedSignerFromKey()`, `verifyDigest()`, content- and file-level `verifyWithKey()`, `verifyFileWithKey()`, `verifyFileDetachedWithKey()`, and `normalizeExpectedOrder()`; digest-only results are explicitly marked commitment-only | V1 helpers remain available |
| Image stamping | Remains experimental and outside the stable V2 protocol | Existing experimental stamp API and wire format remain available |

## Intentional V2 API redesigns

- V1's `resolveAllowlistHashFor()` is replaced by
  `MajikSignatureEnvelopeV2.createPolicyHash()`. The V2 commitment binds the
  issuer identity, signer-admission rule, and allowed-algorithm rule rather
  than only the signer list. Allowlist-mode policies must include the issuer,
  and the issuer's exact public-key set is validated like every other signer.
- V1's mutable `addTSA()` is replaced by immutable `withTSA()`; a new
  envelope is returned instead of changing the existing record.
- `MajikSignatureEnvelopeV2.isSealed` is a readonly boolean getter. The
  root file-level convenience remains `MajikSignature.isSealed(file)`.
- Experimental image stamping remains on the existing V1 experimental format
  until a separately versioned V2 stamp format is designed. It is intentionally
  not represented as a completed stable V2 feature.

## V2 batch API

The explicit `MajikSignature.v2` handler exposes:

- `signBatchDetached(files, key, options?)`
- `signBatchDetachedStream(files, key, options?)`
- `verifyFilesFromMjksMap(map, files, options?)`
- `verifyFilesFromMjksMapStream(map, files, options?)`
- `verifyFilesFromMjksMapWithKey(map, files, key, options?)`
- `summarizeBatchVerification(results)`

The output uses V2 signatures, algorithm-tagged hashes, issuer policy,
revision-chain commitments, and the schema-v2 MJKSMAP manifest/root hash.
Batch streaming consumes exact unsigned bytes once and does not strip embedded
file envelopes from one-shot inputs.

## How to access the preserved V1 surface

```ts
// Explicit V1 protocol behavior for an existing integration.
const v1Signature = await MajikSignature.v1.sign(content, key);
const v1File = await MajikSignature.v1.signFile(file, key);
const v1Batch = await MajikSignature.v1.Signature.signBatchDetached(
  [{ path: "report.pdf", blob: file }],
  key,
);

// Explicit V2 behavior for legacy artifacts and V2-only workflows.
const v2Signature = await MajikSignature.v2.sign({ content, key });
const v2Batch = await MajikSignature.v2.signBatchDetached(
  [{ path: "report.pdf", blob: file }],
  key,
);
```

The explicit `/v1` package entry point is also retained for consumers that
prefer versioned imports.

## Regression checklist

- [x] Keep V1 record, envelope, map, embed, handler, and type exports.
- [x] Keep `MajikSignature.v1` and the `/v1` entry point.
- [x] Keep root verification dispatch based on the declared record version.
- [x] Add V2 buffered batch signing in map and separate modes.
- [x] Add V2 streaming batch signing with progress, length checks, and per-file failures.
- [x] Add V2 buffered and streaming MJKSMAP verification.
- [x] Preserve path-first tamper detection and content-hash relocation.
- [x] Add V2 key convenience and batch summary methods.
- [x] Add V2 embedded and detached signing-order verification with explicit trusted-TSA handling.
- [x] Add V2 archive-assisted revision verification for embedded and detached envelopes, including actual-byte hashing and per-revision signature verification.
- [x] Add V2 Tier-1 embedded/detached revision-chain verification and make ordinary file verification revision-aware.
- [x] Add V2 file/envelope inspection, signatory, issuer, allowlist, canSign, seal, and chain-anchor convenience helpers.
- [x] Add V2 digest-only verification, MajikKey verification, and mixed-key expected-order normalization.
- [ ] Port experimental image stamping to a separately versioned V2-compatible experimental format.
- [x] Keep image stamping outside the stable V2 protocol and available under the experimental entry point.

This checklist distinguishes **preserved compatibility** from **V2-native
API parity**. A V1-only helper is not deleted; it remains callable through
`MajikSignature.v1` until an explicit V2-native equivalent is designed,
implemented, and regression-tested.


## V3 and the 3.0.0 default transition

V3 is the current root default for new raw records and single-file workflows. MJKSMAP, batch, SignRoom, TSA, archive revisions/order, and anchors remain V2-only and are available through `MajikSignature.v2`. See [V3_PROTOCOL_SPEC.md](./V3_PROTOCOL_SPEC.md), [MIGRATION_V3.md](./MIGRATION_GUIDE.md), and [V3_COMPATIBILITY_MATRIX.md](./COMPATIBILITY_MATRIX.md). V1/V2 artifacts remain handled by their original versioned implementations; V3 migration evidence preserves exact legacy bytes and does not reissue signatures.

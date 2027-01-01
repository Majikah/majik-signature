# Changelog

## 3.0.1

- Fix a V3 trust-boundary vulnerability where a signature could claim a trusted signer fingerprint while verifying against a different embedded public key.
- Require caller-trusted signer identities by default in V3 verification; make embedded-key-only acceptance an explicit SDK/CLI opt-in.
- Evaluate V3 issuer/runtime required-signer and quorum constraints over caller-trusted identities rather than cryptographic signature presence alone.
- Add regression coverage for impersonated signer IDs, missing trust, required signers, quorum, CLI behavior, and root V3 key-pinned embedded/detached helpers.
- Route unsuffixed root `verifyFileWithKey()` and `verifyFileDetachedWithKey()` helpers through V3; retain explicit `...V2` compatibility methods.
- Mark historical V2 hash-only seal verification results as unauthenticated; the digest-integrity result remains available.
- Correct README, API, CLI, and security guidance to match the new trust defaults.
- Bind each V3 co-signature to the immediately preceding immutable signature record and reject reordered or unlinked sequences as authenticated-order evidence.
- Verify every participant signature and the original content during V3 signing-order attestation checks; require caller-trusted descriptors for every participant before reporting an authenticated identity order.
- Require the order attestation signer to match the envelope policy issuer and commit the attestation to the exact ordered signature-record set.
- Add V3 `requireSealed` and `expectedPolicyHash` verification requirements, plus CLI `--require-sealed` and `--expected-policy-hash` support; trusted-sealer requirements also fail when a seal is absent.
- Make V2 hash-only seal metadata expose mandatory `authenticated: false` across seal, verification, and envelope-inspection helpers; document consuming-app checks.
- Clarify that embedded-key-only V3 verification establishes cryptographic matching, not signer identity or authorization.
- Make V3 co-signing append-only and sequential: every participant must sign the latest accepted envelope head. Concurrent signatures prepared against the same earlier snapshot become stale after one is appended and must be regenerated against the updated envelope.
- Require applications coordinating concurrent submissions to atomically compare-and-append the envelope; the SDK detects stale predecessor commitments but does not provide shared-state locking or distributed request arbitration.
- Reject direct `withSignature()` extension of legacy multi-signer V3 envelopes that lack a complete authenticated predecessor chain. Historical artifacts remain parseable, but must be preserved as evidence rather than extended.
- Document the V3 wire compatibility boundary: 3.0.0 readers do not recognize the new `previousSignatureHash` field and reject newly linked V3 records; all readers of linked envelopes must be upgraded to 3.0.1 or later.
- Clarify that `fromJSON()` / `fromCBOR()` parsing is not semantic verification. Parsed policy, signer, and order data must not be presented as authenticated facts until `verify()` succeeds with caller-trusted signer material and, where required, the original content bytes.

## Unreleased

### 3.0.0 release preparation

- Make V3 the default for root raw-record signing, streaming signing, embedded/detached single-file workflows, and authenticated file seals.
- Preserve V1/V2 parsing and verification by declared version; retain explicit V1/V2 handlers and V2-suffixed root single-file helpers.
- Make the CLI V3-default for single-file signing, verification, detached signatures, and authenticated sealing, with mutually exclusive `--v1`, `--v2`, and `--v3` selectors.
- Keep the existing folder/MJKSMAP/batch, SignRoom, and signing-order CLI command paths on V2 in 3.0.0; V3 SDK/root APIs provide authenticated MJKSMAP/batch, SignRoom context, TSA, revision, signing-order, and anchor protocols through their versioned interfaces.
- Add caller-trusted V3 signer and sealer descriptor support, independent signer/sealer trust requirements, policy-required signer and quorum options, authenticated seal verification, and V3-aware inspect/can-sign dispatch.
- Add root-facade and CLI regression coverage for V3 defaults, explicit V2 compatibility, version dispatch, and embedded/detached V3 workflows.
- Consolidate migration and compatibility documentation; move IETF/RFC preparation and interoperability notes into the `ietf/` workspace.
- Set package metadata to 3.0.0 for release-candidate validation. Publishing and tag creation remain separate, gated actions.

- Make root `signTSA()`, SignRoom file methods, and buffered/streaming MJKSMAP batch methods V3-default; retain explicit `...V2` compatibility methods and V2 model aliases.
- Add V3 streaming batch signing and verification with single-pass hashing, authenticated manifest coverage checks, relocation handling, key-pinned verification, and result summaries.
- Add format-aware detached-content preparation so buffered batch signing and verification strip existing embedded Majik metadata consistently.
- Preserve V2 `sealFileV2()` and `extractEnvelopeV2()` semantics; expose explicit V3 aliases while keeping unsuffixed methods V3-default.

### Completed V3 parity extensions in the 3.0.0 finalization

- Add a deterministic-CBOR authenticated V3 MJKSMAP manifest and V3 batch SDK signing/verification while retaining the existing outer MJKSMAP transport framing and unchanged V1/V2 map formats.
- Add V3 SignRoom session, participant-challenge, and policy commitments in the participant signature preimage; global one-time challenge consumption remains an application/service responsibility.
- Add V3 request-bound TSA tokens, signature-scope trusted-time evaluation, caller-owned TSA trust, and V3 CLI `tsa-request` / `tsa-attach` support; V1/V2 tokens remain version-specific.
- Add V3 deterministic revision-chain commitments, separately signed signing-order attestations, and seal-bound external-chain anchor requests verified only by an explicit caller-supplied provider.
- Preserve the V2 revision/order/anchor implementation as a separate compatibility surface; no V3 failure is retried under V2.

### Earlier V3 protocol implementation work

- Add the explicit V3 protocol namespace and `@majikah/majik-signature/v3` package export .
- Add deterministic-CBOR encoding/decoding for the defined V3 value profile and use it for V3 signing payloads, envelope policy commitments, snapshot hashes, V3 CBOR records/envelopes, and MJKSIG V3 envelopes.
- Add V3 record signing/verification with a mandatory `policyHash`; issuer policy schema v3; co-signer commitments that require every participant to sign the same issuer policy hash; required-signer and distinct-identity quorum evaluation.
- Replace hash-only sealing in the V3 path with a signer-authenticated V3 seal over a domain-separated envelope snapshot; expose cryptographic and trusted-sealer results separately.
- Add V3 embedded/detached file workflows for the existing format-handler registry and fail closed on V1/V2 embedded artifacts rather than rewriting them.
- Add non-destructive V1/V2 artifact byte-preservation evidence; this helper checks source-byte integrity only and does not verify or reissue legacy signatures.
- At this earlier implementation stage, V3 MJKSMAP, SignRoom, TSA, archive-revision, and anchoring workflows still used their existing V1/V2 implementations; the completed V3 parity extensions below supersede that interim boundary.
- Target package major release 3.0.0 after the full compatibility and release gates pass.

- Restrict GitHub OIDC `id-token: write` to the npm publish job, pin workflow actions to immutable commit SHAs, and isolate Slack notifications from publishing permissions. The `npm` GitHub environment and matching npm trusted-publisher environment binding must be configured by repository/package administrators before release.
- Reject duplicate Majik-owned metadata blocks in JPEG, PNG, FLAC, MP3, MP4 and WAV during extraction and stripping; add format-specific duplicate-container regression tests.
- Report V2 file verification's `cryptographicallyValid` and `trusted` outcomes separately, with per-signature trust metadata and an opt-in `requireTrustedSigners` requirement that overrides embedded-key fallback.
- Add repeatable CLI `--trusted-signer` public-key-only descriptor inputs and `--require-trusted`; retain the existing Majik Key `--key` input and default embedded-key compatibility behavior.
- Preserve V1/V2 wire payloads, historical signature records, and legacy hash-seal interpretation; this work does not introduce a new seal or alter existing signature bytes.
- Add trust-aware policy evaluation across file, detached, batch/MJKSMAP, SignRoom session, signing-order, and archive-assisted revision verification; report issuer policy integrity, requirement satisfaction, and caller-trusted requirement satisfaction separately.
- Add envelope policy schema v2 with issuer-authenticated required signer fingerprints and distinct-signer quorum; use a separate v2 policy-hash domain while retaining schema-v0/v1 policy hashes and historical signature payloads unchanged.
- Add additive runtime `requiredSigners` and `quorum` verification constraints and repeatable CLI `--required-signer` / `--quorum` options for V2 policy creation and verification; document trusted-key requirements and policy evaluation semantics.

- Upgrade `@majikah/majik-key` to `^1.6.0` and register Ed448, ECDSA P-256/P-384/P-521, secp256k1, Brainpool P-256/P-384/P-512, and RSA-2048/3072/4096 signature handlers.
- Add raw-byte `MajikSignature.signBytes()`, `verifyBytes()`, and `publicKeyFromMajikKey()` APIs for dependent standards packages; keep X.509 and PAdES workflows out of this package.
- Add strict compact/DER ECDSA signature conversion helpers for registered curves, and Web Crypto RSA-PSS / PKCS#1 v1.5 primitives with explicit hash parameters.
- Document format-package dependency direction, experimental algorithm statuses, X448 key-agreement-only semantics, and the current V2 RSA parameter limitation.

- Expand developer documentation for all currently registered V2 signature algorithms, key-availability requirements, stream and multi-signer workflows, CLI algorithm selection, contributor guidance, and coding-agent instructions.

## 2.3.0 - 2026-12-16

- Add version-aware root verification for V1 and V2 records, including commitment, digest, and MajikKey verification, plus root Base64 JSON and CBOR deserialization dispatch.
- Expose the latest V2 signature record as `MajikSignature.Signature`, add `getProtocolVersion()`, and export the `SignatureInput` TypeScript union from the package root.
- Clarify the boundary between version-aware record operations and V2-default signing, file, envelope, session, and batch workflows.
- Add installed-tarball consumer checks and browser integration smoke testing to release CI; validate release tags against the package version.
- Decode root-dispatched CBOR signature records once and pass the decoded model to the matching protocol adapter.

## 2.2.1 - 2026-12-16

- Preserve exact original Office/ODF bytes for new detached signatures when no Majik-owned metadata entry exists, while detached verification retains compatibility with older canonicalized-ZIP signatures. Embedded Office signing keeps its existing canonical ZIP representation.

## 2.2.0 - 2026-12-13

- Complete V2-native parity for the stable V1 API families, including file-operation aliases, signer and issuer inspection, allowlist checks, envelope metadata, handler discovery, sealing, and chain-anchor helpers. The original V1 reader/writer and explicit `MajikSignature.v1` route remain available for legacy wire compatibility.
- Add embedded and detached signing-order verification using algorithm-aware trusted signer descriptors, with explicit trusted-TSA handling and visibility into untrusted timestamps and invalid extra signer records.
- Add Tier-1 embedded/detached revision-chain verification and Tier-2 archive-assisted revision verification that hashes supplied historical file bytes, matches them to revision records, and verifies the corresponding V2 signatures.
- Make ordinary V2 file verification revision-aware, and extend revision verification to buffered and streaming MJKSMAP batch workflows.
- Align detached file verification with V1 behavior by validating and stripping accidental embedded envelopes before hashing against the detached envelope.
- Complete V2 MJKSMAP path, envelope, relocation, validation, and hash-lookup helpers using algorithm-tagged content digests.
- Add algorithm-agile MajikKey verification, expected-signer construction, digest verification, and mixed-key expected-order normalization helpers.
- Strengthen V2 issuer policy enforcement: allowlist policies require the issuer to be listed, and the issuer's exact algorithm-indexed public keys and algorithm restrictions are checked consistently.
- Restore the V2-default detached batch API: buffered and streaming signing, MJKSMAP and separate MJKSIG output modes, buffered and streaming verification, relocation lookup, per-file failures/progress, key convenience, and aggregate summaries.
- Add V2 MJKSMAP verification that computes every required registered digest during one pass over a one-shot stream, including manifests whose signatures use different hash algorithms.
- Expose the V2 batch types and `MajikSignatureBatchV2` through the root and `/v2` public exports.
- Document the V1 compatibility route, V2-native parity, intentional API redesigns, archive-verification trust semantics, and remaining experimental V1-only image-stamping format.

## 2.0.0 - 2026-12-08

- Make the algorithm-agile v2 signature protocol the default for root SDK signing and CLI signing/verification.
- Introduce `MajikSignatureV1` and `MajikSignatureV2` protocol-handler instances implementing `ProtocolHandler`, with immutable record models `MajikSignatureRecordV1` and `MajikSignatureRecordV2` and versioned package subpath exports.
- Add a V2-default `MajikSignature` facade that dispatches from declared wire versions and never falls back after a failed v2 verification.
- Keep v1 readers and writers available through the `MajikSignature.v1` handler and `@majikah/majik-signature/v1`; preserve original v1 payload, seal, revision, and TSA verification semantics.
- Add explicit v1-to-v2 normalization without re-signing historical signatures.
- Make v2 allowlist, revision-entry, revision-chain, session-context, and envelope-seal commitments algorithm-selectable, while retaining fixed legacy v1 digest rules.
- Migrate CLI embedded/detached folder operations, MJKSMAP creation, cosign, verification, signing-order checks, sealing, and per-file digest-bound TSA attachment to v2.
- Add explicit `--v1` CLI compatibility mode; v2 is the default, and `--v2` remains an accepted explicit alias.
- Move the existing image-stamp steganography implementation under `experimental/stamp` and expose it through the `/experimental` package entry points without changing its existing image format.
- Bump the package to major version 2.0.0 and document the compatibility and migration contract.

## 1.6.0 - 2026-11-28

- Make MJKSMAP container version 2 with CBOR the default binary output; continue reading legacy version 1 JSON containers.
- Encode MJKSMAP entry content hashes and nested envelope binary fields (keys, signatures, signer IDs, digests, hashes, and anchors) as raw CBOR byte strings instead of Base64/hex text.
- Preserve the public version-1 `MjksMapJSON` schema and `toJSON()` / `fromJSON()` compatibility APIs.
- Keep the 16 MiB limit on binary payloads; allow a 24 MiB JSON model input budget for Base64 expansion while preserving the legacy v1 container's 16 MiB limit.
- Align the TypeScript core release with `majik-signature-rs` 1.6.0.
- Cap the supported streaming hash chunk override at 64 MiB while retaining the 1 MiB default and 8 MiB automatic threshold.
- Add `StreamingHashOptions.totalBytes` to validate exact stream length and detect truncated or overlong sources.
- Add `MajikSignature.signBatchDetachedStream()` for sequential, bounded-memory detached batch signing into `.mjksmap` or separate `.mjksig` outputs.
- Add per-file progress reporting and per-file failure collection for streaming batch signing.
- Add `MajikSignature.verifyFilesFromMjksMapStream()` with single-pass hashing, path-first tamper detection, and content-hash relocation.
- Cover both `.mjksmap` and separate `.mjksig` output modes in streaming batch signing tests.
- Add regression tests for declared stream lengths, chunk boundaries, cross-path verification, and streaming batch results.
- Bound MJKSMAP payloads to 16 MiB, entries to 10,000, and normalized paths to 4,096 UTF-16 code units; reject traversal, spoofing controls, duplicate normalized paths, malformed UTF-8, trailing bytes, and invalid header fields.
- Apply the 16 MiB envelope ceiling to object inputs and immutable builders; reject oversized Base64 before decoding and validate builder-supplied signatures, allowlists, seals, anchors, and revision metadata.
- Deep-freeze envelope and MJKSMAP instances plus nested JSON snapshots; `toJSON()` returns detached mutable copies so post-validation mutation cannot alter stored state.
- Add virtual 32 MiB multi-chunk stress tests and an opt-in 10 GiB streaming stress test; exercise timer cancellation, stream errors, malformed chunks, and option validation.

# Repository instructions for coding agents

These instructions apply to automated coding agents and contributors working
in this repository.

## Start with repository truth

- Read [README.md](./docs/README.md), [API_REFERENCE.md](./API_REFERENCE.md),
  [INSTALLATION_GUIDE.md](./docs/INSTALLATION_GUIDE.md), and [SECURITY.md](./SECURITY.md)
  before changing public behavior.
- Read [MIGRATION_V2.md](./docs/MIGRATION_GUIDE.md), [V2_COMPATIBILITY_MATRIX.md](./docs/COMPATIBILITY_MATRIX.md), [V3_PROTOCOL_SPEC.md](./docs/V3_PROTOCOL_SPEC.md), and [V3_COMPATIBILITY_MATRIX.md](./docs/COMPATIBILITY_MATRIX.md) before touching versioned behavior.
- Inspect the current source and tests. Do not rely on an old example, a
  stale generated type, or an assumption about an API.
- The package requires Node.js 22.12.0 or newer and uses ESM.

## Preserve protocol boundaries

- The package-root MajikSignature facade writes V3 for new raw records and single-file workflows. V3 also provides separately versioned SDK APIs for MJKSMAP/batch, SignRoom, TSA, revision chains, signing-order attestations, and chain-anchor requests. The explicit `MajikSignature.v2` handler preserves historical V2 artifacts and legacy workflows; do not reinterpret V2 data as V3. The CLI has a narrower V3 surface: single-file operations and TSA request/attachment, with legacy folder/MJKSMAP/batch, SignRoom, and signing-order commands routed through `--v2`. V1 remains explicit through `MajikSignature.v1`.
- V3 uses the strict deterministic-CBOR profile and mandatory co-signer policy commitments defined in V3_PROTOCOL_SPEC.md.
- V1 remains an explicit compatibility surface through MajikSignature.v1
  and the /v1 package export.
- Verification dispatches from the artifact's declared version. Never add
  a fallback that retries a failed V1, V2, or V3 verification under another version.
- Do not change V1 or V2 canonical payloads, serialization, timestamps, or
  verification semantics as an incidental part of later-protocol work.
- Never relabel or reissue a V1/V2 record as V3. V3 migration preserves exact legacy bytes and uses the original versioned verifier.
- V2 and V3 bind the exact selected algorithm IDs and matching public keys into
  their versioned canonical payloads. Every selected algorithm must verify.
- Every V3 signature must commit to the envelope's mandatory policy hash; all
  participants must authenticate the same policy commitment. V3 seals are
  participant signatures, not V2-style hash-only integrity seals.
- Never silently add a default algorithm to an explicit caller selection,
  discard a selected algorithm, or replace an unavailable algorithm.

## Key and algorithm rules

- Majik Key owns the permanent KeyId namespace and key lifecycle. Treat its
  registry as the source of truth for algorithm ID, purpose, implementation
  status, and maturity.
- Only use signature-purpose IDs with an implemented SignatureHandler and
  an eligible status.
- The current registry exposes 29 standalone signature handlers and 3 RFC
  10073 composite handlers. Each composite is selected as one algorithm ID.
  The 32-entry record bound is a protocol limit, not a standalone count.
- New Majik Keys include Ed25519 and ML-DSA-87. Other signing keys are
  optional and must exist on the supplied account.
- Check key presence before signing and fail clearly when any selected
  private key is missing.
- Falcon-512 and Falcon-1024 are experimental padded Round 3 algorithms;
  they are not FN-DSA / FIPS 206. FN-DSA remains reserved and LMS unsupported.
- ML-KEM is key encapsulation, not a signature algorithm.
- V2 verification must use ExpectedSignerV2 key sets from an independently
  trusted source. Keys embedded in untrusted artifacts are not identity proof.

## Security and input handling

- Treat JSON, CBOR, envelopes, sidecars, signer descriptors, metadata,
  paths, and stream inputs as untrusted.
- Preserve explicit size, count, depth, density, canonical-encoding, and
  algorithm-specific key/signature-length checks.
- Do not add unbounded buffering to stream paths. Preserve cancellation,
  byte-length checks, and maxBytes limits.
- Do not log private keys, mnemonic phrases, passphrases, or secret-bearing
  backups.
- Do not treat a signer timestamp as trusted time without a trusted TSA
  verification path.
- Do not describe signatures, manifests, seals, or migration as proof of
  identity, authorization, revocation, or content safety.

## Engineering practices

- Keep public types and exports intentional. Update root and subpath exports
  only when the public API is meant to change.
- Follow the existing TypeScript, ESM, and Vitest patterns.
- Prefer focused changes and immutable protocol data models.
- Avoid introducing new runtime dependencies without a clear need.
- Do not edit generated dist output or lockfile contents unless the task
  specifically requires a dependency or release change.
- Add regression tests for both the expected path and adversarial boundaries.
- Keep docs and code examples aligned with actual exports and options.

## Validation commands

Run relevant focused tests while working. For a full change, run:

~~~bash
npm run typecheck
npm run lint
npm test
npm run build
npm run test:package
~~~

For browser-facing changes, also run:

~~~bash
npm run test:browser
~~~

Report the exact commands executed and their outcomes. Never state that a
check passed if it was not run. A documentation-only change does not need to
modify application code or add unrelated tests, but documentation examples
must still be checked against the real public API.

## Pull request discipline

- Keep the branch scoped to the requested work.
- Describe compatibility, security, and user-facing effects.
- Update documentation and CHANGELOG.md for public changes.
- Do not merge a pull request unless the user explicitly asks.
- Do not make a documentation-only request into an implementation refactor.

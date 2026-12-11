# Pre-2.0.0 Compatibility and V2 Capability Matrix

This document is the release gate for preserving the pre-2.0.0 Majik Signature
feature set as the package uses V2 by default.

## Compatibility verdict

**Yes: the pre-2.0.0 capabilities remain available.** The original V1 reader,
writer, and high-level helper surface is retained behind
`MajikSignature.v1` and the `@majikah/majik-signature/v1` entry point.
Existing V1 wire artifacts remain V1 and must continue to be handled by the V1
protocol when an application needs legacy V1 output.

V2 is not required to write V1 wire data to preserve the old capabilities.
Where a V2-native equivalent exists, use the V2-default root facade. This
release adds V2-native signing-order and archive-assisted revision verification
alongside the detached batch workflows, so applications do not need to fall
back to V1 for these file-verification capabilities.

The package-root API changed in 2.0.0: callers that previously relied on
unsuffixed methods to produce V1 records must now use the explicit
`.v1` handler. This is a routing/API migration, not deletion of the V1
implementation.

## Capability matrix

| Previous capability | Current V2/root support | Preserved compatibility route |
| --- | --- | --- |
| Raw content signing and streaming | V2-native; crypto-agile registered algorithms | `MajikSignature.v1.sign()` / `signStream()` for V1 output |
| Version-aware parsing and verification | V2 records use V2; root verification dispatches by declared record version | `MajikSignature.v1` for explicit legacy verification |
| JSON, Base64, CBOR, compact records | V2 record serializers and compact APIs | V1 serializers and compact APIs remain on `MajikSignature.v1.Signature` |
| Embedded and detached file signing | V2-native | V1 methods remain available |
| Embedded and detached file verification | V2-native | V1 methods remain available |
| Multi-signer policy, sealing, and SignRoom | V2-native envelope policy, seal, and session APIs | V1 allowlist, seal, and session APIs remain available |
| Detached batch signing, map or separate sidecars | V2-native: `signBatchDetached()` | V1 batch writer remains available |
| Streaming detached batch signing | V2-native: `signBatchDetachedStream()` | V1 streaming batch writer remains available |
| Buffered MJKSMAP verification and relocation | V2-native: `verifyFilesFromMjksMap()` | V1 batch verifier remains available |
| Streaming MJKSMAP verification and relocation | V2-native: `verifyFilesFromMjksMapStream()` | V1 streaming verifier remains available |
| Batch verification with a key and aggregate summary | V2-native: `verifyFilesFromMjksMapWithKey()`, `summarizeBatchVerification()` | V1 convenience methods remain available |
| File signing order and detached signing order | V2-native: `verifyFileOrder()` and `verifyFileDetachedOrder()`; historical signers use their signed revision commitments and latest bytes are verified directly | V1 methods remain available |
| Revision-chain and archive-assisted revision verification | V2-native: `verifyFileRevisions()` and `verifyFileRevisionsDetached()` hash every supplied historical byte sequence using its tagged algorithm and verify its corresponding signature | V1 chain/revision methods remain available |
| Envelope inspection helpers (signatories, issuer, allowlist, state, and extraction helpers) | V2 exposes envelope/map models and V2 extraction; not every V1 convenience helper has a same-named V2 wrapper | V1 inspection methods remain available |
| Chain-anchor helper workflow | V2 envelopes carry typed chain-anchor records; not every V1 convenience workflow has a same-named V2 wrapper | V1 anchor helpers remain available |
| Image stamping | Remains experimental and outside the stable V2 protocol | Existing experimental stamp API and wire format remain available |

## V2 batch API

The V2-default package root and `MajikSignature.v2` expose:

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

// Current V2 behavior for new work.
const v2Signature = await MajikSignature.sign(content, key);
const v2Batch = await MajikSignature.signBatchDetached(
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
- [ ] Migrate remaining V1-only inspection and chain-anchor convenience helpers to V2-native wrappers where their V2 semantics are defined.
- [x] Keep image stamping outside the stable V2 protocol and available under the experimental entry point.

This checklist distinguishes **preserved compatibility** from **V2-native
API parity**. A V1-only helper is not deleted; it remains callable through
`MajikSignature.v1` until an explicit V2-native equivalent is designed,
implemented, and regression-tested.

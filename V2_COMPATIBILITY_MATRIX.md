# Pre-2.0.0 Compatibility and V2 Capability Matrix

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

V3 is the current root default for new raw records and single-file workflows. MJKSMAP, batch, SignRoom, TSA, archive revisions/order, and anchors remain V2-only and are available through `MajikSignature.v2`. See [V3_PROTOCOL_SPEC.md](./V3_PROTOCOL_SPEC.md), [MIGRATION_V3.md](./MIGRATION_V3.md), and [V3_COMPATIBILITY_MATRIX.md](./V3_COMPATIBILITY_MATRIX.md). V1/V2 artifacts remain handled by their original versioned implementations; V3 migration evidence preserves exact legacy bytes and does not reissue signatures.

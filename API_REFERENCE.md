# Majik Signature API Reference

This document contains the detailed TypeScript SDK reference: protocol behavior, workflow examples, method summaries, serialization, file formats, errors, and security guidance.

Start with the [main README](./README.md) for the package overview, supported algorithms, and quick start. Use the [developer installation guide](./docs/INSTALLATION_GUIDE.md) for copy-ready application examples and the [CLI guide](./CLI_README.md) for command syntax and automation.

## Protocol versions

The package-root `MajikSignature` facade uses **V3 by default** for new raw records, streaming signatures, embedded/detached single-file operations, authenticated seals, root TSA issuance, SignRoom file methods, and buffered/streaming MJKSMAP batch workflows. Root `fromJSON()`, `deserialize()`, `fromCBOR()`, `verify()`, and `verifyStream()` dispatch V1/V2/V3 record forms by their declared version. A failed verification is never retried using another protocol.

The root `Map`, `Batch`, and `Session` properties preserve the V3 model class references. `MapV2`, `BatchV2`, and `SessionV2` preserve the corresponding V2 class references. The normalized workflow adapters remain available through `MajikSignature.Implementations.vN.capabilities`. The explicit `MajikSignature.v2` handler and root `...V2` aliases retain V2-native MJKSMAP, batch, SignRoom, V2 TSA tokens, archive-revision, signing-order, chain-anchor, and V2 hash-seal workflows. V3 has its own timestamp-token format and does not reinterpret V1/V2 TSA records. Use `MajikSignature.v1` or the `@majikah/majik-signature/v1` entry point when a workflow explicitly requires V1 writes or V1-specific file behavior. V2 single-file helpers also remain available through `signFileV2()`, `signFileDetachedV2()`, `verifyFileV2()`, and `verifyFileDetachedV2()`.

The current root-default signature profile is V3 **Ed25519 + ML-DSA-87**, with a mandatory issuer policy commitment and participant-authenticated envelope seals. See [V3_PROTOCOL_SPEC.md](./docs/V3_PROTOCOL_SPEC.md), [MIGRATION_V3.md](./docs/MIGRATION_GUIDE.md), and [V3_COMPATIBILITY_MATRIX.md](./docs/COMPATIBILITY_MATRIX.md).

## V3 API

The root facade and explicit `MajikSignature.v3` handler (also exported at `@majikah/majik-signature/v3`) expose V3 record signing and verification, policy-bound envelopes, co-signing, distinct-signer quorum evaluation, authenticated seals, V3 timestamp requests/tokens, authenticated MJKSMAP and buffered/streaming batch operations, SignRoom file-context operations, deterministic CBOR/MJKSIG serialization, supported-format embedded/detached files, and legacy byte-preservation helpers.

The V1/V2/V3 implementation registry and the compile-time contracts shared by records, envelopes, maps and workflow capabilities are documented in [Versioned implementation contracts](./docs/architecture/versioned-implementation-contracts.md). Import the public contract types and descriptors from `@majikah/majik-signature/implementations`, or import only the interfaces from `@majikah/majik-signature/implementations/contracts`.

~~~ts
const issuerDescriptor = MajikSignature.v3.expectedSignerFromKey(issuerKey);
const signerDescriptor = MajikSignature.v3.expectedSignerFromKey(coSignerKey);

const envelope = await MajikSignature.v3.createEnvelope(fileBytes, issuerKey, {
  signers: { mode: "allowlist", allowedSigners: [issuerDescriptor, signerDescriptor] },
  algorithms: { mode: "issuer" },
  requiredSigners: [issuerKey.fingerprint, coSignerKey.fingerprint],
  quorum: { minimumSigners: 2 },
});
const completed = await MajikSignature.v3.coSign(fileBytes, envelope, coSignerKey);
const result = await completed.verify({
  content: fileBytes,
  expectedSigners: [issuerDescriptor, signerDescriptor],
  requireTrustedSigners: true,
});
~~~

V3 CLI support covers single-file signing, verification, detached signatures, authenticated sealing, and the `tsa-request` / `tsa-attach` timestamp handoff. Separately, the V3 SDK defines MJKSMAP manifests, batch sign/verify, SignRoom context, revision chains, signing-order attestations, and chain-anchor requests. Those SDK APIs do not imply equivalent V3 CLI commands: the CLI's folder/MJKSMAP/batch, SignRoom, and signing-order workflows remain on the explicit V2 route in 3.0.0. Historical V1/V2 schemas and verifiers remain available independently.

### Root facade workflow methods (V3 defaults)

The following root methods create or verify V3 artifacts. V2 compatibility methods remain explicitly versioned.

| Root method | V3 behavior |
| --- | --- |
| `MajikSignature.signTSA(request, key, tsa, options?)` | Issues a request-bound V3 timestamp token. Use `MajikSignature.signTSAV2()` for V2 tokens. |
| `MajikSignature.signSessionFile(file, key, options)` | Creates a detached V3 SignRoom participant signature with a participant-specific session context. |
| `MajikSignature.signSessionFileEmbedded(file, key, options)` | Creates and embeds a V3 SignRoom participant signature. |
| `MajikSignature.verifySessionFile(file, envelope, options)` | Verifies V3 file bytes, each participant's authoritative session/challenge/policy context, signer policy, and caller-trusted signer requirements. |
| `MajikSignature.signBatchDetached(files, key, options?)` | Signs buffered files as V3 detached envelopes and creates an issuer-authenticated V3 MJKSMAP manifest. |
| `MajikSignature.signBatchDetachedStream(files, key, options?)` | Signs exact one-shot unsigned byte sources using bounded-memory hashing and creates a V3 MJKSMAP manifest. |
| `MajikSignature.verifyFilesFromMjksMap(map, files, options?)` | Verifies buffered files against an authenticated V3 manifest using the same format-aware stripping rules as detached signing. |
| `MajikSignature.verifyFilesFromMjksMapStream(map, files, options?)` | Verifies one-shot streams against a V3 manifest with a single pass across all required manifest digest algorithms. |
| `MajikSignature.verifyFilesFromMjksMapWithKey(map, files, key, options?)` | Uses the supplied Majik Key as a caller-configured signer/sealer trust source for V3 verification. |
| `MajikSignature.summarizeBatchVerification(results)` | Summarizes V3 per-file status, including verified, invalid, tampered, missing, and relocated counts. |
| `MajikSignature.sealFile(file, sealer, options?)` / `extractEnvelope(file, options?)` | Uses V3 authenticated sealing and V3 envelope extraction. |

For stream batch signing, each `source` must contain the exact canonical unsigned bytes. The stream workflow does not attempt to parse or strip embedded file metadata; use buffered format-aware inputs when you need that behavior. Both buffered and streaming verification require complete manifest coverage by default. Set `requireAllPresent: false` only when partial manifest verification is intentional.

~~~ts
const batch = await MajikSignature.signBatchDetached(
  [{ path: "contracts/agreement.pdf", file }],
  issuerKey,
);
const verification = await MajikSignature.verifyFilesFromMjksMap(
  batch.manifest,
  [{ path: "contracts/agreement.pdf", file }],
  {
    expectedSigners: [issuerDescriptor],
    requireTrustedSigners: true,
  },
);
const summary = MajikSignature.summarizeBatchVerification(verification.files);
~~~

Explicit V2 root compatibility methods are `signBatchDetachedV2()`, `signBatchDetachedStreamV2()`, `verifyFilesFromMjksMapV2()`, `verifyFilesFromMjksMapStreamV2()`, `verifyFilesFromMjksMapWithKeyV2()`, `summarizeBatchVerificationV2()`, `signSessionFileV2()`, `verifySessionFileV2()`, `signTSAV2()`, `sealFileV2()`, and `extractEnvelopeV2()`. The same historical operations remain available on `MajikSignature.v2`.

### V3 timestamp authority

V3 uses a timestamp token schema distinct from the V1/V2 formats. The default
request scope is `signature`, which hashes the completed V3 signature
attestation (excluding the optional attached TSA token) under a dedicated
domain separator. A `content`-scope token timestamps only the content digest
and is **not** evidence that the signature record itself existed at the TSA
time.

```ts
const envelope = await MajikSignature.v3.createEnvelope(contentBytes, signerKey, {
  signers: { mode: "allowlist", allowedSigners: [signerDescriptor] },
  algorithms: { mode: "issuer" },
});
const subjectSignature = envelope.signatures[0]!;
const request = subjectSignature.buildTSARequestPayload("signature");

const token = await MajikSignature.signTSA(
  request,
  tsaKey,
  {
    id: "tsa.example",
    signerFingerprint: tsaKey.fingerprint,
  },
  { accuracyMs: 250 },
);

const stamped = await envelope.withTSA(
  signerKey.fingerprint,
  token,
  { expectedRequest: request },
);

const verification = await stamped.verify({
  expectedSigners: [signerDescriptor],
  trustProvider,
  requireTrustedSigners: true,
  requireTrustedTimestamps: true,
  maxTimestampAgeMs: 24 * 60 * 60 * 1000,
});

if (!verification.valid || !verification.timestampTrustSatisfied) {
  throw new Error(verification.reason ?? "Trusted V3 timestamp requirements failed");
}
```

The token signs the request ID, nonce, digest scope, digest descriptor,
timestamp, TSA identity, and optional accuracy metadata. The V3 TSA policy hash
commits to the TSA identity and sorted signature algorithms. The verifier
checks the digest again, verifies the TSA's nested V3 signature and its policy
commitment, applies freshness limits, and evaluates the authority using an
explicit `expectedTsa` descriptor or a `TrustProvider` resolution with
purpose `timestamp-authority`.

A self-consistent token can be `valid` and `cryptographicallyValid` while
`trusted` is false. Only a valid, trusted **signature-scope** token is used
internally as trusted time evidence for historical key/authorization lifecycle
checks. A signed `accuracyMs` value is TSA-declared metadata, not proof of
clock accuracy. The nonce and request ID bind a response to a saved request;
they do not replace server-side replay tracking. See [TSA_SPEC.md](./docs/TSA_SPEC.md)
and [schemas/majik-timestamp-v3.schema.json](./schemas/majik-timestamp-v3.schema.json).

### V3 algorithm lifecycle policy

Algorithm lifecycle is independent from the signature-handler registry. An
application can supply a `SignatureAlgorithmPolicyProvider` to V3 signing,
verification, envelope, and timestamp operations:

- `active`: permits new signatures and verification.
- `verify-only`: rejects new signatures but permits historical verification.
- `disabled`: rejects both operations.
- `unknown`, missing, malformed, or failed provider responses: fail closed.

Without a provider, the SDK retains its existing local registry behavior.
The SDK does not discover or call a remote policy service implicitly.

```ts
const algorithmPolicyProvider: SignatureAlgorithmPolicyProvider = {
  resolveAlgorithm: ({ algorithm }) => ({
    algorithm,
    status: "active",
    sourceId: "application-algorithm-policy",
  }),
};

const created = await MajikSignature.v3.createEnvelope(contentBytes, signerKey, {
  signers: { mode: "open" },
  algorithms: { mode: "issuer" },
  algorithmPolicyProvider,
});

const checked = await created.verify({
  algorithmPolicyProvider,
  expectedSigners: [signerDescriptor],
});
```

### V3 revision chains

V3 revision metadata is committed by each revision's `versionChainHash`.
The chain descriptor includes the stable file ID, sequential revision number,
content digest, signer identity, asserted signing time, and prior revision
hash. The commitment uses deterministic CBOR and the
`majikah-revision-chain-v3:` domain.

```ts
const revisionOneHash = buildRevisionChainHashV3({
  fileId: "contract-001",
  revision: 1,
  contentHash: firstContentHash.toJSON(),
  signerId: issuerKey.fingerprint,
  signedAt,
});

const first = await MajikSignature.v3.sign(firstBytes, issuerKey, {
  versionChainHash: revisionOneHash,
  policyHash,
});

const verifiedChain = await verifyRevisionChainV3(
  revisionEntries,
  [issuerDescriptor, reviewerDescriptor],
);
```

The verifier checks contiguous sequence numbers, a single file ID, predecessor
hashes, record metadata, signed version-chain commitments, and each record's
signature against caller-supplied signer descriptors. It verifies signature
commitments over recorded content hashes; callers still need original bytes
to perform content-level verification of each historical revision.

### V3 authenticated signing order

A V3 signature array is not proof of signing order by itself. Each co-signer's
V3 signature payload now includes `previousSignatureHash`: a domain-separated
hash of the immediately preceding immutable signature record. The first
(issuer) signature has no predecessor. Reordering records breaks the
predecessor chain without requiring a private key.

`MajikSignatureOrderV3` adds an issuer-signed attestation over the canonical
envelope policy hash, exact ordered signer fingerprints, and exact ordered
signature-record hashes. The verifier checks the attestation, issuer identity,
predecessor chain, every participant signature, and the original content bytes.
It only returns `valid: true` when each participant also matches a
caller-trusted descriptor:

```ts
const order = await MajikSignatureOrderV3.create(
  completedEnvelope,
  [issuerKey.fingerprint, reviewerKey.fingerprint],
  issuerKey,
);

const orderResult = await order.verify(completedEnvelope, issuerDescriptor, {
  content: new Uint8Array(await originalFile.arrayBuffer()),
  expectedSigners: [reviewerDescriptor], // expectedIssuer covers the issuer
});

if (!orderResult.valid) {
  throw new Error(orderResult.reason ?? "Signing-order proof failed");
}
```

Without `content`, verification can check signature commitments but cannot
prove that the supplied file bytes match them; `valid` remains false.
Without caller-trusted descriptors for every participant,
`cryptographicallyValid` may be true while `identityTrusted` and `valid`
are false. Embedded public keys establish only that a signature matches its
own included key, not who owns that key. The order attestation must be kept
with the envelope. The attestation's `orderedSignerIds` is the required
sequence; the separate `envelopeSignatureHash` commits to the sequence that
was actually signed. This distinction lets verification report an A–C–B
history as out of order when the required order is A–B–C, even if an attacker
reorders the envelope array to make its positions appear correct.
Historical V3 multi-signer envelopes without signed predecessor links remain
parseable, but cannot be upgraded into authenticated order evidence or
extended with new co-signatures.

### Required V3 seals and issuer-policy pins

Use `requireSealed: true` when a valid V3 seal must be present. Seal presence
does not establish sealer identity. For an identity-sensitive workflow, also
set `requireTrustedSealer: true` and supply `expectedSealer` or a trusted
`trustProvider`. Use `expectedPolicyHash` when the caller must pin the exact
canonical issuer policy:

```ts
const verification = await MajikSignature.verifyFile(file, {
  expectedSigners: [issuerDescriptor, reviewerDescriptor],
  requireSealed: true,
  requireTrustedSealer: true,
  expectedSealer: issuerDescriptor,
  expectedPolicyHash: expectedPolicyHash.toJSON(),
});
```

`requireSealed` checks presence and cryptographic seal validity;
`requireTrustedSealer` additionally requires the sealer to match caller-owned
trust. Supplying `expectedPolicyHash` makes verification fail when the
envelope policy differs from the caller-pinned digest.

### V3 external chain anchors

V3 anchor requests bind a chain/network identifier and the exact authenticated
seal snapshot hash. The resulting request hash is encoded into a deterministic
memo. The SDK does not submit transactions or perform implicit RPC lookups;
the application supplies the transaction evidence and a chain-specific
`ChainAnchorProviderV3` which independently verifies inclusion, payload
equality, confirmations, and finality.

```ts
const request = createChainAnchorRequestV3(
  sealedEnvelope,
  "my-chain",
  "production",
);
const anchorResult = await verifyChainAnchorV3(
  sealedEnvelope,
  request,
  externallyRetrievedEvidence,
  chainAnchorProvider,
  { minimumConfirmations: 12, requireFinalized: true },
);
```

A transaction ID or self-reported `finalized` status is not proof by itself.
See [V3 revision/order/anchor specification](./docs/V3_PROTOCOL_SPEC.md) and the [long-term evidence-preservation guidance](./docs/TRUST_AND_EVIDENCE.md) for application-owned archival responsibilities.

### Caller-supplied V3 trust and key lifecycle

V3 envelope verification can use a caller-owned `TrustProvider`. The SDK only
calls it when the application supplies it; it performs no implicit network
discovery. A provider resolves identity status, purpose authorization, and the
complete public-key set for a signer or sealer.

`TrustedSignerResolution` can include canonical UTC lifecycle timestamps:

- `authorizationValidFrom` / `authorizationValidUntil` bound the requested purpose authorization.
- `validFrom` / `validUntil` bound a key's signing-validity interval.
- `retiredAt` / `revokedAt` record the effective time at which that key stopped being acceptable for new signatures.

The evaluator compares those boundaries with the signature's asserted
`timestamp`. A retired or revoked key with an explicit effective date may be
reported as valid at the *asserted* signing time when the record predates that
date. The same rule applies when a key or purpose authorization has
expired since the asserted signing time. In those historical cases, the
overall trust result remains `unknown` with `timeEvidenceRequired: true`
until the time is independently authenticated. The record's own timestamp is
not sufficient: an attacker could backdate it.
Missing effective dates fail closed; unknown provider states remain
`unknown`. `TrustEvaluation` exposes the provider's current key state and the
separate temporal result for each key.

The verification time is passed to the provider as context so the application
can resolve current status or freshness. This comparison does **not** establish
that the record's timestamp is trustworthy. A signed timestamp is still an
assertion until separately supported by a trusted timestamp attestation; V3
native timestamp attestations are tracked as a separate #40 deliverable.



## Contents

- [V1 security architecture and compatibility](#v1-security-architecture-and-compatibility)
- [Legacy V1 workflow examples](#legacy-v1-workflow-examples)
- [V3 API](#v3-api)
- [Explicit V2 API reference](#explicit-v2-api-reference)
- [V2 signature algorithm selection](#v2-signature-algorithm-selection)
- [Raw-byte primitives for format SDKs](#raw-byte-primitives-for-format-sdks)
- [Standards-facing algorithms and interoperability](#standards-facing-algorithms-and-interoperability)
- [Legacy V1 API reference](#legacy-v1-api-reference)
- [Supported file formats](#supported-file-formats)
- [Signature and envelope structure](#signature--envelope-structure)
- [Binary container formats](#binary-container-formats-mjksig--mjksmap)
- [Error handling](#error-handling)
- [Security considerations](#security-considerations)

## Raw-byte primitives for format SDKs

Majik Signature provides algorithm-level signing and verification without
owning a higher-level format. Use these methods from dependent packages such
as MajikX509 and MajikPAdES:

```ts
import { KeyId } from "@majikah/majik-key";
import { MajikSignature } from "@majikah/majik-signature";

const signature = await MajikSignature.signBytes(canonicalBytes, account, {
  keyId: KeyId.ECDSA_P256,
});
const publicKey = MajikSignature.publicKeyFromMajikKey(account, KeyId.ECDSA_P256);
const valid = await MajikSignature.verifyBytes(
  canonicalBytes,
  signature,
  publicKey,
  { keyId: KeyId.ECDSA_P256 },
);
```

These methods consume the exact byte sequence defined by the calling standard.
They return or consume raw algorithm signatures; they do not create a V1/V2
record, certificate, CSR, CMS object, PDF byte range, or PAdES container.
Verification uses the public key supplied by the caller and does not establish
trust in it.

ECDSA primitive signatures use fixed-width compact `r || s` encoding.
Call `encodeEcdsaDerSignature(keyId, signature)` when the format requires
ASN.1 DER `Ecdsa-Sig-Value`, and `decodeEcdsaDerSignature()` when importing a
DER value for primitive verification. SPKI and AlgorithmIdentifier
construction remain the format package's responsibility.

Raw RSA APIs accept `rsa` parameters for `pss` or `pkcs1-v1_5` and
SHA-256/384/512. Omitted options mean RSA-PSS/SHA-256 with a digest-length
salt. The format package must encode matching algorithm parameters and pass
the same tuple to verification. The current V2 record schema has no per-entry
RSA parameter field, so V2 record signing uses the default tuple.

Format-specific entry points belong in their own packages:
`MajikX509.signCertificate()/verifyCertificate()` and
`MajikPAdES.signPAdES()/verifyPAdES()`. CSR operations should identify the
request object explicitly. This keeps Majik Signature independent from both
packages and avoids circular dependencies.

## Standards-facing algorithms and interoperability

Majik Signature exposes raw algorithm primitives and RFC 10073 composite handlers for dependent format packages. The detailed composite profiles, RFC message construction, application-context rules, key/signature layouts, MajikPAdES integration, and independent vectors are maintained in the canonical [IETF standards workspace](./docs/ietf/README.md), including the [RFC 10073 composite handler guide](./docs/ietf/composite-ml-dsa-65-ed25519.md).

This API reference documents the SDK surface; it does not duplicate standards-facing wire specifications.

## V1 security architecture and compatibility

```mermaid
flowchart TD
    A[12/24-word BIP-39 Seed Phrase] --> B[Majik Key]

    %% Signing branch
    B --> S[Signing]
    S --> S1[Ed25519]
    S --> S2[ML-DSA-87]

    %% Identity branch
    B --> I[Identity]
    I --> I1[BIP-39]
    I --> I2[X25519]

    %% Products (fan-in)
    S1 --> P1[Majik Signature]
    S2 --> P1
```

### 1. Hybrid Dual-Algorithm Signing

The historical V1 profile and V2 Hybrid Standard profile each use **two independent signing algorithms** over the same canonical payload. V2 also supports selecting other registered algorithm sets, so custom V2 profiles may differ from this profile:

- **Ed25519** — classical elliptic curve signature (128-bit security, 64-byte signature)
- **ML-DSA-87 (FIPS-204)** — post-quantum lattice-based signature (NIST Category 5, ~4627-byte signature)

Verification requires **both** to pass. This means:
- A classical attacker breaking Ed25519 still cannot forge the ML-DSA-87 signature.
- A quantum attacker breaking ML-DSA-87 still cannot forge the Ed25519 signature.
- No single algorithmic break is sufficient to forge a valid signature.

### 2. Canonical Payload Binding

For V1, both signatures cover a **domain-separated canonical payload**:

```
"majik-signature-v1:" + JSON({ v, id, ts, ct, hash[, alh][, vu][, vch][, sch] })
```

| Field  | Description                                                                                                                                                                                                                                                                                                                                                 |
| ------ | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `v`    | Envelope version                                                                                                                                                                                                                                                                                                                                            |
| `id`   | Signer fingerprint (MajikKey identity)                                                                                                                                                                                                                                                                                                                      |
| `ts`   | ISO 8601 timestamp                                                                                                                                                                                                                                                                                                                                          |
| `ct`   | Content type (advisory, or `null`)                                                                                                                                                                                                                                                                                                                          |
| `hash` | SHA-256 of the original content, base64                                                                                                                                                                                                                                                                                                                     |
| `alh`  | SHA-256 of the canonical allowlist, base64 — **present only** when this signer is establishing an allowlist                                                                                                                                                                                                                                                 |
| `vu`   | Optional ISO 8601 expiry. When present, verify() treats the signature as invalid once the current time is past this value. Absent = never expires (matches all pre-existing signatures — fully backward compatible). Covered by the canonical signing payload when present, so it cannot be stripped or extended post-hoc without breaking both signatures. |
| `vch`  | SHA-256 of the `fileVersions` revision chain, Base64 — present only when file versioning is in use; commits the signer to the chain state at their turn. |
| `sch`  | SHA-256 commitment to a SignRoom session, one-time challenge, and immutable policy snapshot; present only for session-bound signing.                                                                                                                               |

`alh` is *omitted entirely* (not set to `null`) on every signature that isn't establishing an allowlist. This is a deliberate backward-compatibility guarantee: every signature produced before multi-sig support existed still verifies today, because its payload bytes are unchanged.

This V1 binding means a valid signature cannot be reused on different content, transferred to a different signer, replayed with a modified timestamp, or forged without both private keys. V2 uses its own versioned canonical-payload model.

**V1 serialization compatibility note:** For legacy V1 records, CBOR is only the encoding used to transport the stored envelope; it does **not** replace or redefine the V1 canonical signing payload. Those records continue to use `majik-signature-v1:` and the established canonical JSON representation. V2 records use the distinct algorithm-agile `majik-signature-v2:` payload described in the current V2 protocol documentation. Container versions describe storage serialization, not the signature algorithm set or canonical-payload version.


### 3. Content-Agnostic Hashing

Content is never embedded in the envelope — only a digest is signed. V1 uses SHA-256; V2 defaults to SHA-256 and supports registered hash algorithms. Hashing remains linear in the number of input bytes. Once the digest is available, the signature operation works on that fixed-size value, so its cryptographic cost does not grow with the original file size. Use the streaming APIs to bound memory while hashing large inputs.

### 4. File Embedding & Detachment Integrity

When a signature is embedded into a file, it always covers the **original file bytes before embedding**. Verification strips the embedded envelope before re-hashing, so the round-trip is always:

```
sign(originalBytes) → embed into file → extract → strip → verify(originalBytes)
```

The same guarantee applies to **detached** signing: `signFileDetached()` signs the clean, stripped bytes and returns them alongside the envelope — the envelope and the file travel separately, but verification always strips the file first, so an accidentally-still-embedded envelope never double-counts or corrupts the hash.

Re-signing (or re-embedding) the same file is always safe — the existing envelope is stripped before the new one is written, so signatures never stack or corrupt each other.

### 5. Multi-Party Signing, Allowlists & Sealing

Files don't hold a single signature — they hold a **`MultiSigEnvelope`** (modeled at runtime by the `MajikSignatureEnvelope` class): an array of per-signer envelopes, plus optional allowlist, seal, and chain-anchor metadata.

- **Open signing** (default): anyone with a `MajikKey` can add a signature.
- **Restricted signing**: the first signer may supply an `expectedSigners` allowlist. That allowlist is cryptographically committed to via `allowlistHash` in the issuer's own canonical payload — tampering with the allowlist after the fact breaks the issuer's signature. Non-listed signers are rejected *before* any cryptographic operation runs.
- **Sealing**: the issuer (and only the issuer) can seal an envelope, computing a **SHA3-512** hash over every current signatory plus a seal timestamp, domain-separated with `"majik-seal-v1:"`. A sealed envelope rejects all further signing attempts — including from the issuer.

### 6. File Versioning for Visually-Mutating Multi-Sig Workflows

Ordinary multi-sig assumes every signer signs the *same* underlying bytes. That breaks when signing also means visually stamping the document — each signer's stamp changes the file's content, so the next signer is working from different bytes than the one before them.

The V1 `signFile()` workflow's `priorSignedFile` option handles this: pass the file as it was received (carrying the prior signer's envelope), and the library verifies that prior envelope before extending it with a new `FileVersion` revision entry, cryptographically bound via `versionChainHash`. V2 exposes versioned revision inputs through its own file-signing options. See [File Versioning & Multi-Sig Revisions](#file-versioning--multi-sig-revisions).

### 7. Trusted Timestamps (TSA)

A V1 signature can optionally carry a `MajikTimestamp` signed by a timestamp authority over the `majikah-tsa-v-1:` canonical payload, which binds a digest, nonce, and TSA timestamp. V2 uses its versioned timestamp model and canonical payload. Legacy/content-scoped tokens attest to the document `contentHash`; signature-scoped tokens use `buildTSARequestPayload("signature")` to attest to the specific unsigned signer record, including its keys and signed metadata. The TSA token is itself a hybrid Majik Signature. When TSA provenance matters, pass an independently trusted TSA public-key bundle to `addTSA()` and `verifyTSA()`; verification against the token's embedded key alone proves internal consistency, not authoritative TSA identity. TSA timestamps can support *attested* [signing-order verification](#verifying-signing-order).

### 8. Chain Anchoring

A V1 sealed envelope's seal hash can be committed to an external blockchain (handled by a companion product, e.g. `majik-notary`) and the resulting confirmed anchor registered back into the envelope via `MajikChainAnchor` records. The SDK does not talk to any chain itself — it only builds the canonical memo to anchor (`buildChainAnchorMemo()`) and embeds/reads already-confirmed anchors. Anchoring requires the envelope to already be sealed.

---

> The following workflow recipes preserve the legacy V1 API. They use `MajikSignature.v1` deliberately; new integrations should start with the V2 examples in the [main README](./README.md) and the [current V2 API reference](#current-v2-api-reference).

## Legacy v1 workflow examples

### Signing Raw Content

```typescript
import { MajikKey } from '@majikah/majik-key';
import { MajikSignature, CONTENT_TYPES } from '@majikah/majik-signature';

// Step 1 — create and unlock a MajikKey
const mnemonic = MajikKey.generateMnemonic();
const key = await MajikKey.create(mnemonic, 'my-passphrase', 'My Signing Key');

// Step 2 — sign content
const document = 'This is the original content of my document.';
const signature = await MajikSignature.v1.Signature.sign(document, key, {
  contentType: CONTENT_TYPES.TEXT,
});

console.log('Signer ID:', signature.signerId);
console.log('Content Hash:', signature.contentHash);
console.log('Timestamp:', signature.timestamp);

// Step 3 — serialize for storage or transport
const serialized = signature.serialize(); // base64 string

// Step 4 — verify (no private key needed)
const publicKeys = MajikSignature.v1.Signature.publicKeysFromMajikKey(key);
const result = MajikSignature.v1.Signature.verify(document, signature, publicKeys);
console.log('Valid:', result.valid);

// Shorthand — verify directly against a MajikKey (works even if locked)
const result2 = MajikSignature.v1.Signature.verifyWithKey(document, signature, key);
```

---

### File Embedding

```typescript
import { MajikSignature } from '@majikah/majik-signature';

// Sign a file and embed the signature into it
const { blob: signedBlob } = await MajikSignature.v1.Signature.signFile(file, key);
// signedBlob is the same format as file — PDF stays PDF, WAV stays WAV, etc.

// Verify — returns one VerificationResult PER SIGNER
const results = await MajikSignature.v1.Signature.verifyFile(signedBlob, key);
const allValid = results.every((r) => r.valid);
console.log('All signatures valid:', allValid);
console.log('Signed by:', results.map((r) => r.signerId));

// Check if a file is signed, without verifying
const signed = await MajikSignature.v1.Signature.isSigned(file);

// Extract embedded signatures as typed instances — always an array
const sigs = await MajikSignature.v1.Signature.extractFrom(signedBlob);
for (const sig of sigs) {
  console.log(sig.signerId, sig.timestamp, sig.contentHash);
}

// Get the original clean file back (signature removed)
const originalBlob = await MajikSignature.v1.Signature.stripFrom(signedBlob);
```

> **Note:** `verifyFile()` and `extractFrom()` return **arrays**, not single values — a file may carry more than one signature. Legacy single-signature files still return a one-item array, so existing call sites that only read `results[0]` continue to work.

---

### Detached Signing

Use detached signing when the signature envelope needs to travel independently of the file — for example, storing envelopes in a database while files sit in blob storage, or verification pipelines that never touch the original file storage layer.

```typescript
import { MajikSignature } from '@majikah/majik-signature';

// Sign — returns the clean file bytes AND the envelope, separately
const { blob, envelope, signature } = await MajikSignature.v1.Signature.signFileDetached(file, aliceKey);

// The envelope can be stored/transported however you like:
const envelopeJson = envelope.toJSON();
const envelopeB64 = envelope.serialize();
const envelopeBinary = envelope.toMJKSIG(); // a portable .mjksig Blob

// Verify later, against the same clean file bytes + the detached envelope
const results = await MajikSignature.v1.Signature.verifyFileDetached(blob, envelope, aliceKey);
console.log('Valid:', results.every((r) => r.valid));

// Multiple signers can be added to the same detached envelope before it's ever embedded
const { envelope: envelope2 } = await MajikSignature.v1.Signature.signFileDetached(blob, bobKey, {
  existingEnvelope: envelope, // continue from Alice's envelope
});
```

You can attach a Trusted Timestamp to a detached signature in the same call:

```typescript
const { envelope, signature } = await MajikSignature.v1.Signature.signFileDetached(file, aliceKey, {
  tsa: myTsaTimestamp,
});
console.log(signature.hasTSA); // true
```

---

### Multi-Signature Files & Allowlists

```typescript
import { MajikSignature } from '@majikah/majik-signature';

// Alice signs first and restricts who else may sign
const { blob: step1 } = await MajikSignature.v1.Signature.signFile(file, aliceKey, {
  expectedSigners: [
    MajikSignature.v1.Signature.expectedSignerFromKey(aliceKey),
    MajikSignature.v1.Signature.expectedSignerFromKey(bobKey),
  ],
});

// Bob signs — allowed, he's on the allowlist
const { blob: step2 } = await MajikSignature.v1.Signature.signFile(step1, bobKey);

// Someone not on the allowlist — rejected before any crypto runs
try {
  await MajikSignature.v1.Signature.signFile(step2, eveKey);
} catch (err) {
  // MajikSignatureAllowlistError
}

// Check status without signing
const { permitted, reason } = await MajikSignature.v1.Signature.canSign(step2, eveKey);

// Inspect who has signed and who is still pending
const { signed, pending } = await MajikSignature.v1.Signature.getSignatories(step2);
console.log('Pending:', pending.map((s) => s.signerId));
```

---

### Sealing an Envelope

Only the issuer (the signer who established the allowlist) can seal a file, and only once every intended signer's status is where you want it to be.

```typescript
import { MajikSignature } from '@majikah/majik-signature';

// Alice (the issuer) seals the file — no further signatures accepted after this
const { blob: sealed, sealInfo } = await MajikSignature.v1.Signature.seal(step2, aliceKey);
console.log('Sealed at:', sealInfo.sealTimestamp);

// Anyone can verify the seal itself (structural — not the individual signatures)
const sealResult = await MajikSignature.v1.Signature.verifySeal(sealed);
console.log('Seal valid:', sealResult.valid, 'sealed by:', sealResult.sealedBy);

// Still verify the underlying cryptographic signatures separately
const sigResults = await MajikSignature.v1.Signature.verifyFile(sealed, aliceKey);
```

---

### Trusted Timestamps (TSA)

TSA support works at the signature-object level, independent of file embedding. A TSA server signs a canonical payload binding either the document digest (legacy/content scope) or the canonical unsigned signer record (signature scope) to a nonce and TSA timestamp; you attach the resulting `MajikTimestamp` to your own signature.

```typescript
import { MajikSignature } from '@majikah/majik-signature';

// Client side — build the request payload from an existing signature
const signature = await MajikSignature.v1.Signature.sign(document, key);
// Choose "signature" to bind this TSA token to the complete signer record.
const tsaRequest = signature.buildTSARequestPayload("signature");

// Send tsaRequest to your TSA server, receive back a MajikTimestamp...
// (server side, using a TSA-controlled MajikKey)
const timestamp = await MajikSignature.v1.Signature.signTSA(
  tsaRequest,
  tsaKey,
  { id: 'tsa.majikah.solutions', signerFingerprint: tsaKey.fingerprint },
);

// Client pins the TSA to an independently trusted key before attaching it
const trustedTsaPublicKeys = MajikSignature.v1.Signature.publicKeysFromMajikKey(tsaKey);
signature.addTSA(timestamp, trustedTsaPublicKeys); // checks token/digest and expected TSA fingerprint

console.log('Has TSA:', signature.hasTSA);
console.log('TSA still valid:', signature.verifyTSA().valid);
```

#### Timestamp protocol documentation

MajikTimestamp is a versioned, Majik-native timestamp-attestation format. Its protocol model, operational policy, and native test vectors are documented in [TSA_SPEC.md](./docs/TSA_SPEC.md), [TSA_POLICY.md](./docs/TSA_POLICY_AND_TEST_VECTORS.md), and [TSA_TEST_VECTORS.md](./docs/TSA_POLICY_AND_TEST_VECTORS.md).

All standards-facing material—including RFC 3161 / RFC 5035 / RFC 5816 interoperability analysis and any future RFC Editor submission preparation—is maintained under the canonical [IETF workspace](./docs/ietf/README.md).

The native MajikTimestamp format is **not** an RFC 3161 token and does not claim RFC 3161/RFC 5816 conformance.

---

### Batch Signing a Folder

Sign every file in a folder, project export, or zip's contents in one call, packaged as a single manifest.

```typescript
import { MajikSignature, MajikSignatureMap } from '@majikah/majik-signature';

const result = await MajikSignature.v1.Signature.signBatchDetached(
  [
    { path: 'docs/report.pdf', blob: reportBlob },
    { path: 'docs/appendix.pdf', blob: appendixBlob },
    { path: 'assets/cover.png', blob: coverBlob },
  ],
  aliceKey,
);

if (result.mode === 'map') {
  // result.map is a MajikSignatureMap instance; result.mapBlob is a ready-to-store .mjksmap Blob
  zip.file('signatures.mjksmap', await result.mapBlob.arrayBuffer());
}

// Later — verify an extracted batch against the manifest
const map = await MajikSignatureMap.fromMJKSMAP(mapBlob);


const results = await MajikSignature.v1.Signature.verifyFilesFromMjksMap(
  map,
  extractedFiles, // { path, blob }[]
  publicKeys,
);

const summary = MajikSignature.v1.Signature.summarizeBatchVerification(results);
console.log(`${summary.verified}/${summary.total} verified`);

if (!summary.allValid) {
  for (const r of results) {
    if (r.status !== 'verified') console.log(r.path, r.status, r.reason);
  }
}
```

A batch-verified file that was renamed or moved after signing is still resolved correctly — matched by content hash and reported with `relocatedFrom` set to its original path, rather than showing up as missing.

---

### Verifying Signing Order

Beyond confirming *who* signed a file, you can confirm they signed in a required *sequence* — e.g. "Bob must sign before Dave." TSA-attested timestamps are preferred automatically when present; self-reported timestamps are used as a fallback and flagged accordingly.

```typescript
import { MajikSignature } from '@majikah/majik-signature';

// expectedOrder accepts MajikKey instances and/or ExpectedSigner objects, mixed freely
const result = await MajikSignature.v1.Signature.verifyFileOrder(signedBlob, [bobKey, daveKey]);

if (!result.allExpectedSigned) {
  console.log('Still pending:', result.pendingSigners);
} else if (!result.allValid) {
  console.log('Invalid/tampered signature(s):', result.invalidSigners);
} else if (!result.orderRespected) {
  console.log('Signed out of order:', result.violations);
} else if (result.softTieWarnings.length > 0) {
  console.log('Valid, but note:', result.reason); // identical timestamps — order indistinguishable
} else {
  console.log('Signed in the expected order — all valid.');
}

if (result.usesUnattestedTimestamp) {
  console.log('Note: order relied on at least one self-reported (non-TSA) timestamp.');
}

// Strict mode — fail if anyone outside expectedOrder signed at all
const strictResult = await MajikSignature.v1.Signature.verifyFileOrder(
  signedBlob,
  [bobKey, daveKey],
  { strict: true },
);
```

The same check works against a detached envelope via `verifyFileDetachedOrder(file, envelope, expectedOrder, options?)`.

---

### Chain Anchoring

Chain anchoring is a two-step handoff: this SDK prepares and reads anchor data; a separate chain-integration layer (e.g. `majik-notary`) is responsible for actually submitting and confirming the transaction.

```typescript
import { MajikSignature } from '@majikah/majik-signature';

// 1. File must be sealed first
const { permitted, reason } = await MajikSignature.v1.Signature.canAnchor(sealedBlob);

// 2. Build the canonical memo to submit on-chain (elsewhere, e.g. via majik-notary)
const memo = MajikSignature.v1.Signature.buildChainAnchorMemo(sealInfo.sealHash);

// 3. Once the external chain integration confirms the transaction, register the anchor
const blob = await MajikSignature.v1.Signature.registerChainAnchor(sealedBlob, confirmedAnchor);

// 4. Read anchors back later
const anchors = await MajikSignature.v1.Signature.getChainAnchors(blob);
```

---

### File Versioning & Multi-Sig Revisions

Use this when signing also means visually stamping the file (drawn signatures, watermark overlays) — so each signer's turn changes the bytes, not just adds a detached signature.

```typescript
import { MajikSignature } from '@majikah/majik-signature';

// Issuer signs first — same as a normal first signature.
const { blob: signedV1 } = await MajikSignature.v1.Signature.signFile(originalFile, aliceKey, {
  expectedSigners: [
    MajikSignature.v1.Signature.expectedSignerFromKey(aliceKey),
    MajikSignature.v1.Signature.expectedSignerFromKey(bobKey),
  ],
});

// Bob visually stamps the file (application-specific), THEN signs — passing
// priorSignedFile so the new revision correctly chains onto Alice's.
const stampedByBob = await applyVisualStamp(signedV1, bobKey);
const { blob: signedV2 } = await MajikSignature.v1.Signature.signFile(stampedByBob, bobKey, {
  priorSignedFile: signedV1,
  message: 'Approved pending final review',
});

// Tier 1 — self-contained verification, no archived revisions needed.
// Proves every signer's commitment is genuine and the chain hasn't been
// rewritten, using only the final file.
const chainResult = await MajikSignature.v1.Signature.verifyFileChain(signedV2);
console.log('Chain valid:', chainResult.chainValid);
console.log('Latest signer valid:', chainResult.latest.valid);

// Tier 2 — archive-assisted, full proof against retained revision bytes.
// Accepts Blob, File, Uint8Array, or ArrayBuffer for each prior revision.
const revisionResult = await MajikSignature.v1.Signature.verifyFileRevisions(
  signedV2,
  [originalFile, signedV1],
);
console.log('All revisions valid:', revisionResult.allValid);
console.log('Complete set supplied:', revisionResult.isCompleteSet);
```


---

## Explicit V2 API reference

V2 remains fully supported for existing artifacts and capabilities that do not yet have V3 schemas. Use `MajikSignature.v2` as the version-explicit API. The package-root unsuffixed raw-record and single-file operations use V3; V1 remains available through `MajikSignature.v1`.

### Core operations

| API | Purpose |
| --- | --- |
| `MajikSignature.v2.sign(content, key, options?)` | Create a V2 signature record for bytes or UTF-8 text using an unlocked `MajikKey`. |
| `MajikSignature.v2.signStream(source, key, options?)` | Sign a supported byte stream without buffering the complete source. |
| `MajikSignature.v2.verify(content, signature, expectedSigner, options?)` | Verify a V2 record against an application-supplied `ExpectedSignerV2`. |
| `MajikSignature.v2.verifyStream(source, signature, expectedSigner, options?)` | Verify streamed content against a V2 record and trusted signer key set. |
| `MajikSignature.verify(content, signature, expectedSigner, options?)` | Version-dispatching root verifier for V1, V2, and V3 records; the trust descriptor must match the record version. |
| `MajikSignature.verifyCommitment(signature, trustedSigner, options?)` | Verify a V1, V2, or V3 signed commitment without original content bytes; dispatches by declared schema version. |
| `MajikSignature.verifyDigest(expectedHash, signature, trustedSigner, options?)` | Verify a version-specific digest commitment without original content bytes. |
| `MajikSignature.deserialize(serialized)` / `fromCBOR(bytes)` | Decode a record and dispatch to the V1, V2, or V3 parser. |
| `MajikSignature.v2.signFile(file, key, options?)` | Create an embedded V2 envelope for a supported file format. |
| `MajikSignature.v2.signFileDetached(file, key, options?)` | Return a clean file and a detached V2 envelope / `.mjksig` representation. |
| `MajikSignature.v2.verifyFile(file, options?)` | Extract and verify a V2 embedded envelope using configured expected signers. |
| `MajikSignature.v2.verifyFileDetached(file, envelope, options?)` | Verify file bytes against a separately supplied V2 envelope. |
| `MajikSignature.v2.sealFile(file, sealer, options?)` | Add a V2 hash-based envelope integrity seal. |
| `MajikSignature.v2.signTSA(request, key, tsa, options?)` | Create a V2 timestamp token for a TSA service using its signing key. |
| `MajikSignature.v2.signBatchDetached(files, key, options?)` | Sign a buffered batch into one schema-V2 MJKSMAP manifest or separate MJKSIG sidecars. |
| `MajikSignature.v2.signBatchDetachedStream(files, key, options?)` | Sign one-shot byte sources sequentially with bounded-memory hashing and per-file progress. |
| `MajikSignature.v2.verifyFilesFromMjksMap(map, files, options?)` | Verify buffered files against a V2 manifest, with path-first tamper detection and content-hash relocation. |
| `MajikSignature.v2.verifyFilesFromMjksMapStream(map, files, options?)` | Verify streams against a V2 manifest in one pass per file. |
| `MajikSignature.v2.signSessionFile(file, key, options)` | Create a detached, session-context-bound participant signature. |
| `MajikSignature.v2.verifySessionFile(file, envelope, options)` | Verify session context, signer keys, policy, revisions, seal, and configured TSA requirements. |

A `MajikKey` must be unlocked for signing. Verification does not require private-key material. For V2, pass a complete expected signer key set as `ExpectedSignerV2`; do not treat public keys copied from an untrusted envelope as a trust source. Root file methods use V3. V2 single-file root aliases are available when migration code needs a root-level method name.

### V2 signature algorithm selection

V2 lets an application select one or more signature algorithms for a signer. All selected algorithms sign the same versioned payload, and verification checks every signature in the record. A record does not silently drop an algorithm or fall back to another one.

This release exposes **29 standalone signature handlers and 3 RFC 10073 composite handlers**. Each composite is registered and selected as one algorithm ID. The 32-entry V2 record bound is a protocol limit, not a statement that all possible IDs are implemented. For the complete algorithm IDs, standards lineage, maturity status, and key availability guidance, see the canonical [Supported signature algorithms](./README.md#supported-signature-algorithms) table and the [RFC 10073 composite handler guide](./docs/ietf/composite-ml-dsa-65-ed25519.md).

Falcon entries use the existing padded NIST PQC Round 3 Falcon implementation. They are experimental and are not FN-DSA / FIPS 206. Reserved or unsupported identifiers such as FN-DSA and LMS are not currently usable signing algorithms. Key-encapsulation algorithms such as ML-KEM are not signature algorithms and are not part of this table.

**Your Majik Key determines which combinations you can use.** Every selected algorithm needs its corresponding private key in the supplied Majik Key, and the key must be unlocked. A new Majik Key always includes Ed25519 and ML-DSA-87; the other signing keys are optional. For an imported account, the available algorithms are the keypairs that were included when it was created or restored. Check with `key.hasKeys(algorithms)` before signing. Add missing keypairs with Majik Key's `addKeys()` workflow when you have the original recovery phrase and account passphrase.

The V2 default profile is **Hybrid Standard** (Ed25519 + ML-DSA-87), which is also the V3 default signing profile. Current root-facade signing uses V3; this section documents the explicit V2 handler. Four recommended presets are exported: Hybrid Standard, Hybrid Light (Ed25519 + ML-DSA-44), PQ Hybrid Compact (ML-DSA-87 + SLH-DSA-SHA2-128s), and Maximum PQ (ML-DSA-87 + SLH-DSA-SHAKE-256s). These are conveniences, not restrictions: select any non-empty, unique combination supported by both this SDK and the supplied key.

~~~ts
import { MajikKey, KeyId } from "@majikah/majik-key";
import { MajikSignature } from "@majikah/majik-signature";

const mnemonic = await MajikKey.generateMnemonic();
const passphrase = process.env.MAJIK_KEY_PASSPHRASE;
if (!passphrase) throw new Error("Set MAJIK_KEY_PASSPHRASE before running this example");

const extraAlgorithms = [KeyId.SLH_DSA_SHA2_128S] as const;

const key = await MajikKey.create(
  mnemonic,
  passphrase,
  "Application signing key",
  { keys: [...extraAlgorithms] },
);

const algorithms = [
  KeyId.ED25519,
  KeyId.ML_DSA_87,
  KeyId.SLH_DSA_SHA2_128S,
] as const;

if (!key.hasKeys(algorithms)) {
  throw new Error("This Majik Key does not contain every selected signing key");
}

const signature = await MajikSignature.v2.sign("The exact content", key, {
  algorithms,
});

const trustedSigner = MajikSignature.v2.expectedSignerFromKey(key, algorithms);
const verification = await MajikSignature.verify(
  "The exact content",
  signature,
  trustedSigner,
  { requiredAlgorithms: algorithms },
);

if (!verification.valid) {
  throw new Error(verification.reason ?? "Signature verification failed");
}
~~~

`algorithms` selects signature primitives. `hashAlgorithm` is a separate option that selects the digest used for content and commitment hashes.


The root `Signature` and `Envelope` properties refer to the current V3 models. Use `MajikSignature.v1.Signature` or `MajikSignature.v2.Signature` for historical V1/V2 model classes. The root `fromJSON()`, `deserialize()`, and `fromCBOR()` methods return the matching V1, V2, or V3 record class based on its declared schema version. `getProtocolVersion()` accepts an already parsed record or JSON record, not Base64 or CBOR bytes.

The root `verify()`, `verifyStream()`, `verifyCommitment()`, `verifyDigest()`, and `verifyWithKey()` methods dispatch from the record's explicit schema version. V2 overloads use algorithm-aware `ExpectedSignerV2` trust inputs; V3 overloads use `ExpectedSignerV3`. The historical V1 overloads use `MajikSignerPublicKeys` (or a `MajikKey` for `verifyWithKey()`). V1 `verifyDigest()` accepts a Base64 SHA-256 digest, while V2 and V3 accept a `MajikHash` or its JSON representation. Unsupported or missing versions are rejected, and a failed verification is never retried as another protocol.

### Signing order and archive-assisted revision verification

V2 exposes first-class embedded and detached signing-order checks. Expected signers
must be supplied as algorithm-aware `ExpectedSignerV2` descriptors, generated from
trusted keys or resolved by the application; public keys copied only from an
untrusted envelope are not an identity trust source.

```ts
const order = await MajikSignature.v2.verifyFileOrder(
  signedFile,
  [
    MajikSignature.v2.expectedSignerFromKey(issuerKey),
    MajikSignature.v2.expectedSignerFromKey(approverKey),
  ],
  {
    strict: true,
    // A TSA timestamp is treated as attested only when this trusted key is supplied.
    trustedTsaSigners: [MajikSignature.v2.expectedSignerFromKey(tsaKey)],
  },
);

if (!order.valid) {
  console.warn(order.reason, order.violations, order.pendingSigners);
}
```

`verifyFileOrder()` and `verifyFileDetachedOrder()` verify V2 signature commitments,
revision-chain integrity, policy/seal integrity, and the latest file bytes. When
signers signed different historical revisions, older signatures are verified
against their signed revision commitments; this does **not** establish that the
archived bytes of those earlier revisions were supplied. An embedded TSA token
is not treated as a trusted clock unless its signer is present in
`trustedTsaSigners`; otherwise the signer timestamp is used and the signer is
listed in `untrustedTsaSigners`. The result also exposes `latestKeySource`,
`envelopeSignaturesValid`, and `invalidEnvelopeSigners` so the trust source
for the latest signature and any invalid extra signature records remain visible.

For archive-assisted verification, supply every retained historical file. The
current/final file is included automatically:

```ts
const revisions = await MajikSignature.v2.verifyFileRevisions(
  finalSignedFile,
  [revisionOne, revisionTwo],
  {
    expectedSigners: [
      MajikSignature.v2.expectedSignerFromKey(issuerKey),
      MajikSignature.v2.expectedSignerFromKey(approverKey),
    ],
    allowEmbeddedSigners: false,
  },
);

// V1-compatible detached behavior: any embedded envelope is validated and stripped
// before hashing; the detached envelope remains the signature source of truth.
const detachedRevisions = await MajikSignature.v2.verifyFileRevisionsDetached(
  finalCleanFile,
  [revisionOneClean, revisionTwoClean],
  detachedEnvelope,
  { expectedSigners: trustedSigners },
);
```

Each result is reported in chain order as `verified`, `unmatched`,
`chain_broken`, or `signature_invalid`. The verifier hashes supplied bytes
using the algorithm registered on each revision's `contentHash`, verifies the
corresponding V2 signature and chain commitment, and reports both
`allValid` (all revisions matched and verified and the envelope's policy,
chain, and optional seal are valid) and `isCompleteSet` (no recorded revision
is missing). Historical files may be supplied in any order. When
`expectedSigners` is supplied, every revision signer must be included in that
trusted set unless `allowEmbeddedSigners: true` is explicitly enabled. The
deprecated `resolvePublicKeys` callback accepts the legacy Ed25519 +
ML-DSA-87 key-pair shape; crypto-agile signers should use
`resolveExpectedSigner` and return a complete `ExpectedSignerV2` descriptor.
Both embedded and detached revision inputs may contain an embedded envelope.
V2 validates any such envelope and strips it before hashing, matching V1's
detached-file behavior. The detached envelope remains the source of signature
evidence. At most 10,000 revisions are accepted.

### V2 file verification and legacy inspection helpers

The standard V2 file-verification methods are revision-aware. When an envelope
contains `fileVersions`, the verifier checks the latest revision against the
actual supplied bytes and verifies earlier signatures against their signed
revision commitments. Historical results carry `commitmentOnly: true` and
`revisionVersion`; they must not be presented as proof that archived historical
bytes were supplied. Use the Tier-2 archive-assisted methods above for that
stronger guarantee.

```ts
// Tier-1: embedded or detached revision-chain integrity.
const embeddedChain = await MajikSignature.v2.verifyFileChain(signedFile, {
  expectedSigners: trustedSigners,
});
const detachedChain = await MajikSignature.v2.verifyDetachedChain(
  cleanFile,
  detachedEnvelope,
  { expectedSigners: trustedSigners },
);

// V2 file inspection and signing-state helpers.
const info = await MajikSignature.v2.getEnvelopeInfo(signedFile);
const signatories = await MajikSignature.v2.getSignatories(signedFile);
const allowlist = await MajikSignature.v2.getAllowlist(signedFile);
const canAppend = await MajikSignature.v2.canSign(signedFile, nextSigner);
const handlerNames = MajikSignature.v2.listHandlers();
```

When a V3 record uses signed predecessor links, ordinary envelope verification
also reports `signingOrderIntegrity`; a broken chain makes both
`cryptographicallyValid` and `valid` false. The field is omitted for
historical V3 envelopes that predate predecessor links. Those legacy
envelopes remain parseable, but they do not constitute authenticated-order
evidence and cannot be extended with new co-signatures.

The file helper surface includes `extractFrom()`, `stripFrom()`,
`isSigned()` / `hasSignature()`, `getAllowlist()`, `getSignatories()`,
`getSignedSignatories()`, `getPendingSignatories()`,
`getAllSignatories()`, `getIssuer()`, `getEnvelopeInfo()`,
`isMultiSig()`, `canSign()`, and `listHandlers()`. Signatory records retain
the full algorithm-indexed `ExpectedSignerV2` key set rather than projecting
contacts into fixed Ed25519/ML-DSA-87 fields.

V2 file verification reports three separate outcomes:
- `cryptographicallyValid`: all included signatures, signed content and envelope-integrity commitments verify according to the protocol, without conflating signer identity trust.
- `trusted`: every signature was matched to a caller-supplied `ExpectedSignerV2` descriptor or equivalent trusted-key resolver.
- `valid`: the complete operation result, including any requested trust requirements, is accepted.

The default remains backward compatible: embedded keys can still be used for cryptographic verification and are reported with `keySource: "embedded"` and `trusted: false`. To require caller-trusted public keys for every signer, set `requireTrustedSigners: true`. This requirement overrides `allowEmbeddedSigners`; when it fails, `valid` is false while `cryptographicallyValid` can remain true.

**V2 seal warning:** legacy V2 seals are hash-only integrity commitments, not
signer-authenticated seals. Every V2 seal verification and inspection result
reports `authenticated: false`, including a matching seal with
`valid: true`. Applications must not use V2 hash-seal results as proof of
signer identity, authorization, or approval. Check the authentication label
explicitly before accepting any seal as authenticated evidence; V2's
hash-only format can never satisfy that requirement.

```ts
const verification = await MajikSignature.v2.verifyFile(file, {
  expectedSigners: trustedSigners,
  requireTrustedSigners: true,
});

if (!verification.valid || !verification.trusted) {
  throw new Error("The file did not satisfy the trusted-signer policy.");
}
```

### Required signers, quorum, and policy evaluation

V2 issuer policies support two schema versions. Policy schema v1 retains the
original signer-admission and algorithm-rule commitment. Policy schema v2 adds
`requiredSigners` (a set of signer fingerprints) and/or `quorum` (a minimum
number of distinct signers). Schema v2 is selected automatically when either
field is provided to `signFile()` or `signFileDetached()`; existing schema v0
and v1 envelopes remain readable without rewriting their signed policy bytes.

Required identities in a committed policy must appear in the policy's signer
allowlist, which binds each fingerprint to its algorithm-indexed public keys.
A quorum-only policy may use an open signer rule. The first issuer signature
authenticates the entire schema-v2 policy using a separate policy-hash domain;
later signers cannot change the committed requirements.

```ts
const allowedSigners = [
  MajikSignature.v2.expectedSignerFromKey(issuerKey),
  MajikSignature.v2.expectedSignerFromKey(approverKey),
  MajikSignature.v2.expectedSignerFromKey(auditorKey),
  MajikSignature.v2.expectedSignerFromKey(complianceKey),
];

const issuerRevision = await MajikSignature.v2.signFile(file, issuerKey, {
  policy: {
    signers: { mode: "allowlist", allowedSigners },
    algorithms: { mode: "issuer" },
    requiredSigners: [approverKey.fingerprint, auditorKey.fingerprint],
    quorum: { minimumSigners: 3 },
  },
});
const approverRevision = await MajikSignature.v2.signFile(issuerRevision.blob, approverKey);
const auditorRevision = await MajikSignature.v2.signFile(approverRevision.blob, auditorKey);
const complianceRevision = await MajikSignature.v2.signFile(auditorRevision.blob, complianceKey);

// Caller requirements are additive; they cannot weaken the issuer policy.
const verification = await MajikSignature.v2.verifyFile(complianceRevision.blob, {
  expectedSigners: allowedSigners,
  allowEmbeddedSigners: false,
  requiredSigners: [complianceKey.fingerprint],
  quorum: { minimumSigners: 4 },
});

if (!verification.valid) {
  throw new Error(verification.policyEvaluation.reason ?? "Signer policy was not satisfied");
}
```

`VerifyFileV2Options.requiredSigners` and `quorum` add runtime requirements to
those committed by the issuer. Required identities are combined as a set and
the greater quorum threshold applies. A caller cannot remove a committed
identity or lower the issuer's threshold. The same options are available to
MJKSMAP and SignRoom session verification, and to signing-order and
archive-assisted revision verification.

`policyIntegrity` and `policyEvaluation` answer different questions:
- `policyIntegrity.valid` confirms the issuer commitment and policy rules are
  internally consistent; it does not prove the issuer is trusted.
- `policyEvaluation.satisfied` confirms each required identity and the minimum
  count are present among successfully verified signatures.
- `policyEvaluation.trustedSatisfied` confirms those same conditions using
  caller-trusted signer keys rather than embedded keys.
- `policyEvaluation.verifiedSignerCount` and `trustedSignerCount` count
  distinct fingerprints, not signature records.
- `policyRequirements` on `getEnvelopeInfo()` is a metadata-only snapshot of
  which identities appear in the envelope; it is not a cryptographic result.

Missing required signers or quorum make the overall `valid` result false while
`cryptographicallyValid` can remain true. This deliberately distinguishes a
valid signature proof from a workflow whose participant policy is incomplete.
V3 required-signer and quorum conditions are evaluated over caller-trusted
identities; `trustedSatisfied` must be true for the envelope to be valid.
V3 also requires caller trust for every signer by default. Set
`allowEmbeddedSigners: true` only when embedded-key compatibility is
deliberately acceptable; this does not satisfy trusted required-signer or
quorum constraints.

The V2 signature record also exposes
`MajikSignatureRecordV2.expectedSignerFromKey()`, the algorithm-agile
counterpart to V1's record-level helper. V2's
`MajikSignatureEnvelopeV2.createPolicyHash()` replaces the V1
`resolveAllowlistHashFor()` flow: its commitment covers the complete issuer
policy (signer admission, algorithm rules, and issuer identity), not only the
signer allowlist. Allowlist-mode V2 policies require the issuer to be included
in the allowlist, and that entry's exact algorithm-indexed public keys are
checked like every other signer. The deprecated V2 legacy allowlist format
remains readable.

V1 file-operation names also have V2-native aliases: `embed()`,
`signAndEmbed()`, `extract()`, `verify()`, `verifyWithKey()`,
`verifyDetached()`, `verifyDetachedWithKey()`, and `strip()`. The
`MajikSignature.v2` handler exposes V2 `verifyFileWithKey()` /
`verifyFileDetachedWithKey()` methods. The unsuffixed root facade uses V3
for these key-pinned file workflows; explicit V2 compatibility aliases are
`verifyFileWithKeyV2()` and `verifyFileDetachedWithKeyV2()`. The deprecated
`publicKeysFromMajikKey()` fixed Ed25519 + ML-DSA-87 projection is retained
for migration only; new V2 integrations should use `ExpectedSignerV2`.

V2 MJKSMAP inspection also mirrors V1's path/content helpers:
`getEntry()`, `hasEntry()`, `withoutEntry()`, `getEnvelope()`,
`getAllEnvelopes()`, `findEntry()`, `findEntriesByHash()`,
`resolveEntry()`, `isMJKSMAP()`, and `isValid()`. The hash lookup and
resolution helpers compare each entry using its own algorithm-tagged content
digest. The V2 envelope and record models also retain `validate()` and
`isValid()` structural checks.


Sealing and anchoring helpers are also available: `seal(file, key)`,
`sealFile(file, sealedBy)`, `verifySeal(file)`, `getSealInfo(file)`,
`isSealed(file)`, `canAnchor(file)`, `registerChainAnchor(file, anchor)`,
and `getChainAnchors(file)`. Seal metadata returned by `getSealInfo()` is
descriptive only; call `verifySeal()` to recompute and verify it. Anchor
registration only embeds a supplied chain-anchor record after confirming that
its digest matches the current seal. It does not submit a transaction or claim
external chain confirmation.

`buildChainAnchorMemo(sealHash)` retains compatibility with the existing
Majik Notary v1 memo format and therefore accepts only SHA3-512 seal hashes.
Do not use that memo format for a V2 seal using another digest algorithm; that
requires a matching Notary memo protocol.

The V2 surface also supplies `normalizeExpectedOrder()` for a mixture of
`MajikKey` instances and trusted `ExpectedSignerV2` descriptors,
`verifyWithKey()` as a one-call key-based content verifier, and
`verifyDigest()` for algorithm-tagged digest/commitment checks. The latter
returns `commitmentOnly: true`; it does not verify possession of the original
content bytes.

Experimental image stamping remains V1-format-only for now and stays outside the stable V2 API; porting it requires a separately versioned V2-compatible stamp format rather than silently rewriting existing image-stamp payloads.

V2 intentionally uses immutable TSA attachment (`withTSA()`) rather than
V1's mutating `addTSA()`. The V2 envelope exposes `isSealed` as a readonly
boolean getter; the root file helper remains `MajikSignature.isSealed(file)`.
File embedding is performed through
`signFile()` / `signFileDetached()`, which bind the file bytes, revision
history, signer policy, and envelope in one operation.

### Detached batch workflows

V2 provides the same core batch workflow capabilities as the previous V1 API while writing V2 envelopes and schema-v2 MJKSMAP manifests.

```ts
const batch = await MajikSignature.v2.signBatchDetached(
  [
    { path: "docs/report.pdf", blob: reportBlob },
    { path: "assets/cover.png", blob: coverBlob },
  ],
  key,
  {
    mode: "map", // default; "separate" returns one MJKSIG Blob per file
    hashAlgorithm: HASH_ALGORITHM_ID.SHA3_512,
    continueOnError: true,
  },
);

if (batch.mode === "map") {
  // Store this alongside the files or at the batch root.
  const manifest = batch.mapBlob;
  const results = await MajikSignature.v2.verifyFilesFromMjksMap(
    batch.map,
    [
      { path: "docs/report.pdf", blob: reportBlob },
      { path: "assets/cover.png", blob: coverBlob },
    ],
    {
      expectedSigners: [MajikSignature.v2.expectedSignerFromKey(key)],
      allowEmbeddedSigners: false,
    },
  );
  const summary = MajikSignature.v2.summarizeBatchVerification(results);
}
```

The V2 API also supports streaming batches:

```ts
const signed = await MajikSignature.v2.signBatchDetachedStream(
  [
    {
      path: "archive/large-video.mp4",
      source: videoStream,
      totalBytes: videoByteLength,
      mimeType: "video/mp4",
    },
  ],
  key,
  {
    hashAlgorithm: HASH_ALGORITHM_ID.SHA3_512,
    onProgress: ({ path, bytesProcessed, totalFiles }) => {
      console.log(path, bytesProcessed, totalFiles);
    },
  },
);
```

- Buffered signing accepts `{ path, blob }` entries. The normal V2 format handler strips an existing embedded envelope before detached signing.
- Streaming signing accepts exact canonical unsigned sources (`Uint8Array`, `ArrayBuffer`, `Blob`, `ReadableStream`, or `AsyncIterable`); it does not parse or strip an embedded envelope.
- Both signing modes support `mode: "map" | "separate"` and `continueOnError`. The default is one MJKSMAP. Separate mode returns `.mjksig` sidecars.
- V2 manifests store algorithm-tagged content hashes and V2 envelopes. New map output uses the V2 CBOR MJKSMAP container and carries its canonical root hash.
- Verification resolves exact paths first. A digest mismatch at an existing path is `tampered`; only a missing path is eligible for content-hash relocation lookup.
- Verification accepts trusted `ExpectedSignerV2` entries. When `expectedSigners` is supplied, embedded keys are not trusted unless `allowEmbeddedSigners: true` is explicitly selected.
- Streaming verification hashes every hash algorithm represented in the manifest/envelopes during a single source pass. `totalBytes`, `maxBytes`, cancellation, chunk sizing, and progress are supported.
- `MajikSignature.v2.verifyFilesFromMjksMapWithKey()` verifies the selected key's signer record. `requireAllPresent: true` promotes missing entries from per-file results to a thrown error.

### Streaming inputs

The `StreamingByteSource` type accepts `Uint8Array`, `ArrayBuffer`, `Blob`, `ReadableStream<Uint8Array>`, and `AsyncIterable<Uint8Array>`. Streaming options let callers control chunk size, the one-shot threshold, maximum accepted bytes, declared total length, cancellation, and progress reporting. `maxBytes` is an upper bound; `totalBytes` asserts the complete source length. These options are distinct and should be selected according to the application's workload and trust boundary.

### Versioned models and utilities

The root export exposes `MajikSignatureEnvelopeV2`, `MajikSignatureMapV2`, `MajikSignatureRecordV2`, and their public data types. The facade's `MajikSignature.Envelope`, `Map`, `Batch`, and `Session` convenience references point to V3; use `MapV2`, `BatchV2`, `SessionV2`, `MajikSignature.v2`, or the explicit `...V2` root methods for historical V2 artifacts.

The `@majikah/majik-signature/utils` subpath provides developer helpers:

- `migrateSignatureV1ToV2()`, `migrateEnvelopeV1ToV2()`, `migrateMjksmapV1ToV2()`, `migrateMjksmapV1ToV2Bytes()`, and `migrateMjksigV1ToV2()` normalize legacy artifacts.
- `migrateToLatest()` identifies and normalizes a supported artifact to its latest logical representation; binary artifacts also return current CBOR container bytes.
- `inspectMajikArtifact()` identifies supported models and containers. Binary inspection is header-only by default; set `{ validate: true }` to parse the complete structure.
- `createMjksMapEntryV2()` hashes the original content and checks it against every signature in the supplied envelope before producing a manifest entry.
- `createMjksMapV2()` constructs and validates a v2 manifest and derives its root hash.

Migration and inspection are structural operations. They do not establish signer identity, authorization, TSA trust, or cryptographic authenticity. Verify migrated records and nested envelopes against keys obtained from an independently trusted source.

### Package entry points

| Import | Intended use |
| --- | --- |
| `@majikah/majik-signature` | Stable V3-default root facade, public types, V1/V2/V3 models, and low-level primitives. |
| `@majikah/majik-signature/v1` | Explicit legacy v1 protocol API. |
| `@majikah/majik-signature/v2` | Explicit V2 compatibility API for V2-only workflows and historical files. |
| `@majikah/majik-signature/cbor` | Low-level CBOR serialization helpers. |
| `@majikah/majik-signature/protocol-handler` | Generic, version-aware protocol handler contract types. |
| `@majikah/majik-signature/envelope-handler` | Generic versioned envelope handler contract types. |
| `@majikah/majik-signature/cli` | Command-line entry point. |
| `@majikah/majik-signature/experimental` and `/experimental/stamp` | Experimental APIs; not covered by the stable protocol contract. |

The package declares Node.js **22.12.0 or later** in its `engines` field. The root entry point also re-exports migration, artifact-inspection, and MJKSMAP builder helpers; these are not a separate `/utils` package subpath. Browser-facing consumers should use the supported browser APIs and bundler configuration for their target runtime.

---

## Legacy v1 API reference

The detailed API section below describes the legacy v1 class surface retained
for migration. Access these methods through `MajikSignature.v1.Signature`, or through `MajikSignatureV1.Signature` from the explicit `/v1` entry point. For new V3 raw-record and single-file integrations, use the root facade shown above. Use `MajikSignature.v2` or explicitly import the `/v2` entry point for V2-only workflows. For exact method and return-type changes, see [MIGRATION_V2.md](./docs/MIGRATION_GUIDE.md).


### Content Signing (bytes/strings)

#### `MajikSignature.v1.Signature.sign(content, key, options?)`

Sign raw bytes or a string with an unlocked `MajikKey`.

- `content: Uint8Array | string` — content to sign; strings are UTF-8 encoded before hashing
- `key: MajikKey` — an unlocked key with signing keys present
- `options?: SignOptions`
  - `contentType?: string` — advisory label (see `CONTENT_TYPES`)
  - `timestamp?: string` — ISO 8601 override (defaults to `new Date().toISOString()`)
  - `expectedSigners?: ExpectedSigner[]` — accepted at the type level for allowlist-establishing flows; ignored by the bare `sign()` call itself (only meaningful via the file-level allowlist APIs)

**Returns:** `Promise<MajikSignature>`
**Throws:** `MajikSignatureKeyError` if the key is locked or has no signing keys.

---

#### `MajikSignature.v1.Signature.verify(content, signature, publicKeys)`

Verify a signature against content and the signer's public keys. Both Ed25519 and ML-DSA-87 must pass.

**Returns:** `VerificationResult`

```typescript
{
  valid: boolean;
  signerId?: string;
  contentHash?: string;
  timestamp: string;
  contentType?: string;
  handler?: string;  // present when result came from a file-level verify
  reason?: string;   // present when valid is false
}
```

---

#### `MajikSignature.v1.Signature.verifyWithKey(content, signature, key)`
Convenience wrapper — verifies directly against a `MajikKey` instance. Works even if the key is locked, since only public keys are needed.

#### `MajikSignature.v1.Signature.publicKeysFromMajikKey(key)`
Extracts `{ signerId, edPublicKey, mlDsaPublicKey }` from a `MajikKey` for use with `verify()`. Works on locked keys.

#### `signature.extractPublicKeys()` *(instance method)*
Extracts `{ signerId, edPublicKey, mlDsaPublicKey }` **from the signature envelope itself**, rather than from a `MajikKey`. Useful when you only have a serialized signature and need its embedded public keys — for example, to independently verify a TSA token via `verifyTSA()`. Validates key lengths before returning.

> ⚠️ Keys extracted this way are **self-asserted by the envelope** — always cross-check the returned `signerId` against a trusted source before relying on the result. See [Security Considerations](#security-considerations).

#### `signature.validate()` / `signature.isValid()`
`validate()` re-runs structural validation on the signature's own JSON shape and throws on failure; `isValid()` is the non-throwing boolean wrapper. Useful as a cheap sanity check after deserializing from untrusted storage, before running full cryptographic verification.

#### `MajikSignature.v1.Signature.fromJSON(json)` / `MajikSignature.v1.Signature.deserialize(base64)`
Reconstruct a `MajikSignature` instance from stored JSON or a base64 string.

---

### File Embedding API

These methods sign or verify files with the signature envelope embedded directly in the file. Format is auto-detected from magic bytes and MIME type.

#### `MajikSignature.v1.Signature.signFile(file, key, options?)`

Sign a file and embed the signature in one call. Strips any existing envelope first, so re-signing is always safe.

- `file: Blob`
- `key: MajikKey`
- `options?`
  - `contentType?: string`
  - `timestamp?: string`
  - `mimeType?: string` — override auto-detected MIME type
  - `expectedSigners?: ExpectedSigner[]` — only honored on the **first** signature; establishes a signing allowlist

**Returns:** `Promise<{ blob: Blob; signature: MajikSignature; envelope: MajikSignatureEnvelope; handler: string; mimeType: string }>`

---

#### `MajikSignature.v1.Signature.verifyFile(file, keyOrPublicKeys, options?)`

Verify every signature embedded in a file. Accepts a `MajikKey` or raw `MajikSignerPublicKeys`.

- `options?.expectedSignerId?: string` — verify only one specific signer
- `options?.mimeType?: string`

**Returns:** `Promise<VerificationResult[]>` — one result per signer in the envelope; legacy single-sig files return a one-item array.

---

#### `signature.embedIn(file, options?)` *(instance method)*
Embed an already-computed `MajikSignature` into a file. The signature must have been created from the file's original bytes *before* embedding — use `signFile()` if you want signing and embedding together in one step.

**Returns:** `Promise<Blob>`

#### `MajikSignature.v1.Signature.extractFrom(file, options?)`
Extract every embedded signature as typed `MajikSignature` instances.

**Returns:** `Promise<MajikSignature[]>` — empty array if the file has no envelope.

#### `MajikSignature.v1.Signature.stripFrom(file, options?)`
Return a clean copy of the file with the embedded envelope removed — exactly the bytes that were originally signed.

**Returns:** `Promise<Blob>`

#### `MajikSignature.v1.Signature.isSigned(file, options?)`
Structural presence check — does the file contain an envelope at all? Does not verify. Use as a fast guard before calling `verifyFile()`.

**Returns:** `Promise<boolean>`

---

### Detached Signing & MajikSignatureEnvelope API

#### `MajikSignature.v1.Signature.signFileDetached(file, key, options?)`

Sign a file and return the resulting envelope **detached** — the returned `blob` is the clean, stripped file; the envelope travels separately.

- `options?.existingEnvelope?: MajikSignatureEnvelope | MajikSignatureEnvelopeJSON | Uint8Array | Blob` — continue signing an envelope that started out-of-band (any of: an instance, its JSON shape, raw `.mjksig` bytes, or a `.mjksig` Blob)
- `options?.expectedSigners?: ExpectedSigner[]` — same allowlist-establishing semantics as `signFile()`
- `options?.tsa?: MajikTimestamp` — attach a Trusted Timestamp to this signer's entry before it's added to the envelope

**Returns:** `Promise<{ blob: Blob; envelope: MajikSignatureEnvelope; signature: MajikSignature; handler: string; mimeType: string }>`

#### `MajikSignature.v1.Signature.verifyFileDetached(file, envelope, keyOrPublicKeys, options?)`
Verify a file against a detached envelope (instance, JSON, `.mjksig` bytes, or Blob — accepted via the same flexible shape as `existingEnvelope` above). Strips the file first, in case it also happens to carry an embedded envelope.

**Returns:** `Promise<VerificationResult[]>`

---

#### `MajikSignatureEnvelope`

The behavior-rich, immutable in-memory counterpart to the wire-format `MultiSigEnvelope` JSON. Every `with*` method returns a **new** instance — the receiver is never mutated. This is the class returned by `signFileDetached()`, accepted by `verifyFileDetached()`, and underlying every multi-sig query method.

**State predicates:** `isSealed()`, `hasAllowlist()`, `isFirstSigner()`, `isMultiSig()`, `hasMultipleSignatories()`, `isIssuer(keyOrFingerprint)`

**Lookup:** `findSignature(signerId)`, `get signatures`, `get allowlist`, `get chainAnchors`

**Allowlist enforcement:** `checkAllowlist(key)`, `assertCanSign(key)` (throws), `canSign(key)` (non-throwing), `verifyAllowlistIntegrity()`

**Builders (immutable):** `withSignature(sig)`, `withAllowlist(allowlist, signerId)`, `withSeal(sealedBy, timestamp?)`, `withChainAnchor(anchor)`

**Seal queries:** `verifySeal()`, `getSealInfo()`, `canAnchor()`

**Signatory resolution:** `resolveIssuer()`, `getSignatories(filter?)`, `getEnvelopeInfo()`

**Serialization:** `toJSON()`, `serialize()` / `MajikSignatureEnvelope.deserialize(base64)`, `toMJKSIG()` / `toMJKSIGBytes()` / `MajikSignatureEnvelope.fromMJKSIG(input)`, `MajikSignatureEnvelope.isMJKSIG(input)`, `MajikSignatureEnvelope.getMJKSIGVersion(input)`, `toCBOR()` / `MajikSignatureEnvelope.fromCBOR(bytes)`

**Creation / parsing:** `MajikSignatureEnvelope.empty()`, `MajikSignatureEnvelope.fromJSON(json)` (also transparently promotes legacy bare single-sig JSON), `MajikSignatureEnvelope.from(input)` (accepts an instance, JSON, `.mjksig` bytes, or Blob — the universal entry point used internally by every detached-envelope-accepting method)

**Validation:** `validate()` (throws), `isValid()` (boolean)

See [Binary Container Formats](#binary-container-formats-mjksig--mjksmap) for details on `.mjksig`.

---

### Multi-Signature & Allowlist API

#### `MajikSignature.v1.Signature.expectedSignerFromKey(key)`
Builds an `ExpectedSigner` entry (`{ signerId, edPublicKey, mlDsaPublicKey }`) from a `MajikKey`, for use in `signFile()`'s / `signFileDetached()`'s `expectedSigners` option. The key does not need to be unlocked.

#### `MajikSignature.v1.Signature.getAllowlist(file, options?)`
**Returns:** `Promise<ExpectedSigner[] | null>` — `null` for open-signing or unsigned files.

#### `MajikSignature.v1.Signature.canSign(file, key, options?)`
Checks whether a key is permitted to add a signature — accounts for seal status and full three-field allowlist membership (`signerId` + both public keys).

**Returns:** `Promise<{ permitted: boolean; reason?: string }>`

#### `MajikSignature.v1.Signature.getSignatories(file, options?, filter?)`
Returns the full signing-status breakdown of a file. `filter` narrows which slice of the result is populated, but the full `SignatoriesResult` shape is always returned.

**Returns:** `Promise<SignatoriesResult | null>`

```typescript
{
  all: SignatoryInfo[];
  signed: SignatoryInfo[];
  pending: SignatoryInfo[];
}
```

Convenience aliases: `getSignedSignatories()`, `getPendingSignatories()`, `getAllSignatories()`.

#### `MajikSignature.v1.Signature.getIssuer(file, options?)`
Returns the signatory who established the allowlist (or, for open-signing files, the first signer). **Returns:** `Promise<SignatoryInfo | null>`

#### `MajikSignature.v1.Signature.getEnvelopeInfo(file, options?)`
One call, full picture — `isMultiSig`, `isSealed`, `issuer`, `signatories`, `allowlist`, `signatureCount`, and `sealInfo` when sealed. Built for rendering a signing-status UI without multiple round trips.

**Returns:** `Promise<EnvelopeInfo | null>`

#### `MajikSignature.v1.Signature.isMultiSig(file, options?)`
`true` only when the file has a **restricted** multi-sig envelope (an allowlist with more than one expected signer). `false` for unsigned, open-signing, or single-signer files.

---

### Sealing API

#### `MajikSignature.v1.Signature.seal(file, key, options?)`
Only the issuer may seal, and only once. Computes a SHA3-512 hash over all current signatories plus a seal timestamp — this is a hash-based integrity lock, not a new cryptographic signature.

**Returns:** `Promise<{ blob: Blob; sealInfo: SealInfo; handler: string; mimeType: string }>`

#### `MajikSignature.v1.Signature.verifySeal(file, options?)`
Recomputes and compares the seal hash. Does **not** verify individual signer signatures — call `verifyFile()` for that.

**Returns:** `Promise<SealVerificationResult>`

#### `MajikSignature.v1.Signature.getSealInfo(file, options?)`
**Returns:** `Promise<SealInfo | null>` — `{ sealHash, sealTimestamp, sealedBy }`, without performing verification.

#### `MajikSignature.v1.Signature.isSealed(file, options?)`
Structural check only. **Returns:** `Promise<boolean>`

---

### Trusted Timestamps API

#### `signature.buildTSARequestPayload()`
Builds a `MajikTSARequest` from an existing signature. The default `content` scope retains legacy behavior; the `signature` scope hashes the canonical unsigned signer record, including both hybrid signatures and signed metadata, while excluding the TSA property itself.

#### `MajikSignature.v1.Signature.signTSA(request, key, tsa, options?)`
**Server-side.** Signs a TSA payload and returns a complete `MajikTimestamp`, including a server-generated nonce and timestamp.

#### `signature.addTSA(timestamp)`
Attaches and validates a `MajikTimestamp` on an existing signature instance. Signature-scoped timestamps are checked against the canonical unsigned signature record. When supplied, `trustedTsaPublicKeys` validates the attestation against the authoritative TSA signer identity and both public keys. A TSA, once attached, cannot be replaced.

#### `signature.verifyTSA()`
Re-verifies the attached TSA's digest and hybrid signature. Supply `MajikSignature.v1.Signature.publicKeysFromMajikKey(trustedTsaKey)` to pin verification to the authoritative TSA public keys.

#### `signature.hasTSA`
`boolean` getter.

---

### SignRoom Session-Bound Signing

SignRoom can bind each participant to a session ID, a server-issued one-time challenge ID, and an immutable policy hash. For detached document workflows, prefer the session-aware file APIs below: they build the context commitment internally and preserve the normal detached envelope and revision-chain behavior.

#### `MajikSignature.v1.Signature.signSessionFile(file, key, options)`

Sign one detached document for a SignRoom participant. A session context is required; the method computes its canonical commitment and includes it in both the Ed25519 and ML-DSA-87 signing payloads.

```ts
const sessionContext = {
  sessionId,
  challengeId,
  policyHash, // base64 SHA-256 digest of the immutable session policy
};

const signed = await MajikSignature.v1.Signature.signSessionFile(
  documentBlob,
  unlockedMajikKey,
  {
    sessionContext,
    contentType: "application/pdf",
    expectedSigners, // optional; used when this signer establishes the allowlist
  },
);

// The document is detached and clean. Store/send the sidecar separately.
const document = signed.blob;
const envelope = signed.envelope;
const sidecar = signed.mjksig; // binary .mjksig Blob
```

For subsequent participants, pass the existing envelope. When a participant adds a visual stamp, pass the exact next `fileVersion` entry. The SDK validates that it follows the existing envelope, matches the signer and signed content, appends it to the returned envelope, and commits its chain hash. A signer who does not add a new revision is automatically bound to the current chain:

```ts
const next = await MajikSignature.v1.Signature.signSessionFile(stampedDocument, participantKey, {
  sessionContext: participantSessionContext, // that participant's own challenge
  existingEnvelope: previous.envelope,
  fileVersion: {
    version: previous.envelope.lastFileVersion!.version + 1,
    timestamp: new Date().toISOString(),
    contentHash: stampedContentHash,
    previousVersionHash: MajikSignatureEnvelope.hashFileVersionEntry(
      previous.envelope.lastFileVersion!,
    ),
    createdBy: participantKey.fingerprint,
    message: "Participant added a visual stamp",
  },
  contentType: "application/pdf",
});
```

The returned `mjksig` contains the envelope as it exists when this call returns. If a server later attaches an official TSA token, serialize the updated envelope again with `updatedEnvelope.toMJKSIG()` so the sidecar includes that attestation.

#### `MajikSignature.v1.Signature.verifySessionFile(file, envelope, options)`

Verify the detached document and every participant's session-bound signature. Verification fails closed unless callers supply both the authoritative session context and trusted signing public keys for every signer. The maps are keyed by signer fingerprint because each participant has a distinct one-time challenge.

```ts
const verification = await MajikSignature.v1.Signature.verifySessionFile(
  documentBlob,
  sidecar, // .mjksig Blob, envelope JSON, or MajikSignatureEnvelope
  {
    expectedSessionContexts: {
      [issuerKey.fingerprint]: issuerSessionContext,
      [participantKey.fingerprint]: participantSessionContext,
    },
    expectedSignerPublicKeys: {
      [issuerKey.fingerprint]: MajikSignature.v1.Signature.publicKeysFromMajikKey(issuerKey),
      [participantKey.fingerprint]: MajikSignature.v1.Signature.publicKeysFromMajikKey(participantKey),
    },
    trustedTsaPublicKeys, // optional: pins TSA verification to this key
    requireTSA: true,
    requireTrustedTSA: true,
  },
);

if (!verification.valid) {
  console.error(verification.reason, verification.results);
}
```

The result includes one cryptographic/session verification result per participant, TSA status per signature, and revision-chain details when present. When `requireTrustedTSA` is enabled, `trustedTsaPublicKeys` is mandatory and every signer must have a valid attestation pinned to that TSA identity. Without a pinned TSA key, a present token is checked for internal consistency but is not reported as trusted.

The SDK validates signatures, signer keys, session commitments, allowlist integrity, sealing, revision chains, and any TSA records. It does not authorize participants, issue or consume one-time challenges, or decide whether a challenge is still active; those remain application-server responsibilities.

#### `buildSessionContextHash(context)`

The lower-level helper remains available when applications need to construct or compare the canonical context commitment directly:

```ts
import {
  buildSessionContextHash,
  hashContent,
  bytesToBase64,
} from "@majikah/majik-signature";

const policyHash = bytesToBase64(hashContent(canonicalPolicyBytes));
const sessionContextHash = buildSessionContextHash({
  sessionId,
  challengeId,
  policyHash,
});
```

#### `MajikSignature.v1.Signature.verifyDigest(hash, signature, publicKeys, options?)`

For digest-only workflows where the application has independently established the trusted document hash, `verifyDigest()` remains available. For detached file verification, prefer `verifySessionFile()` because it can recompute the digest from the supplied document bytes and verify all participants in the envelope.

Signature-scoped TSA digests are domain-separated and exclude the TSA field to avoid circular hashing. In SignRoom, the API should verify the participant signature first, generate the TSA token server-side, verify it against the trusted TSA public keys, attach it, and persist the timestamped envelope. TSA issuance and billing policy belong to the application service, not this library.

### Batch Signing & MajikSignatureMap API

#### `MajikSignature.v1.Signature.signBatchDetached(files, key, options?)`

Sign a batch of files (e.g. a folder or zip's contents) as detached envelopes.

- `files: { path: string; blob: Blob }[]` — every path must be unique within the batch
- `options?.mode?: "map" | "separate"` — `"map"` (default) produces one `MajikSignatureMap` covering the whole batch; `"separate"` produces one `.mjksig` Blob per file
- `options?.continueOnError?: boolean` — default `false` (abort the whole batch on the first failure); set `true` to collect failures per-file and continue

**Returns:**
```typescript
| { mode: "map"; map: MajikSignatureMap; mapBlob: Blob; failures: BatchSignFailure[] }
| { mode: "separate"; signatures: { path: string; blob: Blob }[]; failures: BatchSignFailure[] }
```

#### `MajikSignature.v1.Signature.signBatchDetachedStream(files, key, options?)`

Sign a batch of exact byte streams as detached envelopes without materializing each source file. Files are consumed sequentially, so memory use remains bounded by the configured hashing chunk size.

- `files: { path: string; source: StreamingByteSource; totalBytes?: number; mimeType?: string }[]`
- `source` accepts the same `Uint8Array`, `ArrayBuffer`, `Blob`, `ReadableStream`, or `AsyncIterable<Uint8Array>` inputs as `signStream()`.
- `totalBytes` optionally validates the exact stream length and detects truncation or overrun.
- `options?.mode` and `options?.continueOnError` behave like `signBatchDetached()`.
- `options?.streaming` supplies chunk size, threshold, maximum bytes, and cancellation settings shared by each file.
- `options?.onProgress` receives `{ index, totalFiles, path, bytesProcessed, totalBytes? }` updates.

This low-level streaming operation signs the exact bytes supplied by each source. It does not parse or remove an embedded signature envelope; supply canonical unsigned bytes when that is required.

The default chunk is 1 MiB. Supported overrides range from 64 KiB to 64 MiB; the default automatic streaming threshold remains 8 MiB.

**Returns:** The same `.mjksmap` or separate `.mjksig` result union as `signBatchDetached()`.

### Resource and untrusted-input limits

- Hash workers accept chunk sizes from **64 KiB to 64 MiB**. The default remains 1 MiB. The streaming hash API does not impose an implicit file-size ceiling; set `maxBytes` when the application needs one.
- MJKSMAP v2 CBOR payloads are capped at **16 MiB**; the JSON compatibility API allows up to **24 MiB** to account for Base64 expansion, while legacy v1 JSON containers retain the **16 MiB** wire limit. The manifest is capped at **10,000 entries**, and each original input path at **4,096 UTF-16 code units before normalization**. Traversal segments, control/bidirectional override characters, normalized-path collisions, malformed JSON/CBOR, trailing data, and nonzero reserved header values are rejected.
- MJKSMAP content hashes must be canonical Base64 SHA-256 digests. Optional sizes must be non-negative safe integers, MIME metadata is bounded and rejects control characters, and every embedded envelope is validated.
- Envelope JSON/CBOR and MJKSIG inputs retain the **16 MiB** parser ceiling. Builder methods validate the resulting envelope too, so malformed values cannot bypass parser checks by using a `with*()` method.

The deterministic stress suite hashes a virtual **32 MiB** source under several chunk sizes without creating a full-size allocation. An opt-in 10 GiB virtual-stream test is available for longer local stress runs:

```bash
npx vitest run test/streaming-stress.test.ts test/mjksmap-hardening.test.ts test/input-hardening.test.ts
MAJIK_RUN_LARGE_STRESS=1 MAJIK_STRESS_BYTES=10737418240 npx vitest run test/streaming-stress.test.ts
```

#### `MajikSignature.v1.Signature.verifyFilesFromMjksMap(map, files, publicKeys, options?)`
Verify a batch of extracted files against a `MajikSignatureMap`. Never throws per-file by default — every outcome (missing, tampered, relocated-but-valid, invalid, verified) is reported so you can render a full status table in one pass.

- `options?.expectedSignerId?: string`
- `options?.requireAllPresent?: boolean` — escalate a missing file to a thrown error instead of a per-file `"not_in_map"` result

**Returns:** `Promise<FileVerifyResult[]>`

```typescript
{
  path: string;
  status: "verified" | "invalid" | "tampered" | "not_in_map";
  results?: VerificationResult[];
  reason?: string;
  relocatedFrom?: string; // present only when found by content match at a different path
}
```

#### `MajikSignature.v1.Signature.verifyFilesFromMjksMapStream(map, files, publicKeys, options?)`

Verify files against a MJKSMAP manifest using one streaming pass per file.

- `files: { path: string; source: StreamingByteSource; totalBytes?: number }[]`
- Preserves the existing path-first resolution rules: a path match with a different digest is `tampered`; a missing path can resolve by digest as `relocated`.
- Validates every selected envelope signature against the streamed SHA-256 digest.
- `options?.expectedSignerId`, `options?.requireAllPresent`, and `options?.now` have the same meaning as buffered batch verification.
- `options?.streaming` sets the shared chunk and memory-limit policy; `options?.onProgress` reports per-file byte progress.

**Returns:** `Promise<FileVerifyResult[]>`.

#### `MajikSignature.v1.Signature.verifyFilesFromMjksMapWithKey(map, files, key, options?)`
Convenience overload — resolves public keys from a `MajikKey` instead of requiring `MajikSignerPublicKeys` directly.

#### `MajikSignature.v1.Signature.summarizeBatchVerification(results)`
One-glance pass/fail summary over a `FileVerifyResult[]`.

**Returns:** `{ total, verified, invalid, tampered, notInMap, allValid }`

---

#### `MajikSignatureMap`

The behavior-rich, immutable class backing `.mjksmap`. Keyed by **path**, not content hash alone — duplicate-content files across a batch are legitimate and must not collide.

**Lookup:** `getEntry(path)`, `hasEntry(path)`, `findEntry(path, file)` (hash-verified against stored bytes), `findEntriesByHash(file)`, `resolveEntry(path, file)` (relocation-tolerant — tries the given path first, falls back to content match), `getEnvelope(path)`, `getAllEnvelopes()`

**Builders (immutable):** `withEntry(entry)`, `withoutEntry(path)`

**Serialization:** `toJSON()`, `toMJKSMAP()` / `toMJKSMAPBytes()` / `MajikSignatureMap.fromMJKSMAP(input)`, `MajikSignatureMap.isMJKSMAP(input)`

**Creation / parsing:** `MajikSignatureMap.empty()`, `MajikSignatureMap.fromJSON(json)`, `MajikSignatureMap.from(input)` (accepts an instance, JSON, `.mjksmap` bytes, or Blob)

**Validation:** `validate()` (throws), `isValid()` (boolean)

`resolveEntry()`'s status values: `"path_match"` (found, content unchanged), `"path_tampered"` (found at that path, content no longer matches), `"relocated"` (not at the given path, but found elsewhere by content hash), `"not_found"`.

See [Binary Container Formats](#binary-container-formats-mjksig--mjksmap) for details on `.mjksmap`.

---

### Signature Order Verification API

Verifies that a set of expected signers signed in a required chronological sequence. TSA-attested timestamps (`tsa.payload.timestamp`) are preferred automatically over self-reported ones (`timestamp`); every result flags whether any comparison relied on a self-reported, non-attested clock.

#### `MajikSignature.v1.Signature.verifyFileOrder(file, expectedOrder, options?)`

- `expectedOrder: (MajikKey | ExpectedSigner)[]` — array position is the expected chronological position; `MajikKey` instances and `ExpectedSigner` objects can be mixed freely and are normalized internally
- `options?.strict?: boolean` — default `false`. When `true`, any signer present in the envelope but absent from `expectedOrder` fails the overall result

**Returns:** `Promise<SignatureOrderResult>`

```typescript
{
  valid: boolean;                  // true only if everyone expected signed, all valid, order respected (and, in strict mode, no extra signers)
  allExpectedSigned: boolean;
  allValid: boolean;
  orderRespected: boolean;
  strict: boolean;
  unexpectedSigners: string[];     // populated only when strict is true
  pendingSigners: string[];
  invalidSigners: string[];
  violations: OrderViolation[];    // { earlier, later, earlierTimestamp, laterTimestamp }
  usesUnattestedTimestamp: boolean;
  softTieWarnings: SoftTieWarning[]; // identical timestamps between two signers — order indistinguishable, doesn't fail `valid`
  signers: SignerOrderStatus[];
  reason?: string;
}
```

#### `MajikSignature.v1.Signature.verifyFileDetachedOrder(file, envelope, expectedOrder, options?)`
Same semantics as `verifyFileOrder()`, against a detached envelope (instance, JSON, `.mjksig` bytes, or Blob).

#### `MajikSignature.v1.Signature.normalizeExpectedOrder(expectedOrder)`
Normalizes a mixed array of `MajikKey` instances and/or `ExpectedSigner` objects into a plain `ExpectedSigner[]`. Exposed standalone in case you want to build and cache the normalized order ahead of time, without immediately verifying.

> Order comparisons only run between signers who **both** signed and **both** produced a valid signature — an invalid signature's timestamp isn't trustworthy, so it's excluded from the ordering check but still reported via `invalidSigners`. Order verification checks the relative sequence of your `expectedOrder` list; in non-strict mode it does not detect an unlisted signer signing *between* two expected signers — use `strict: true` if the presence of any signer outside your expected set must itself be treated as a failure.

---

### Chain Anchoring API (Experimental)

> ⚠️ **These APIs are explicitly marked experimental in source and are not yet API-stable.** Expect breaking changes across minor versions.

#### `MajikSignature.v1.Signature.canAnchor(file, options?)`
Checks whether a file is eligible for chain anchoring (requires the envelope to be sealed).

**Returns:** `Promise<{ permitted: boolean; reason?: string }>`

#### `MajikSignature.v1.Signature.buildChainAnchorMemo(sealHash)`
Builds the canonical, domain-separated memo string (`"majik-notary-v-1:" + sealHash`) intended to be submitted on-chain by an external integration layer. Does not talk to any chain itself.

#### `MajikSignature.v1.Signature.registerChainAnchor(file, anchor, options?)`
Embeds an **already-confirmed** `MajikChainAnchor` into the file's envelope. The caller is responsible for submitting and confirming the transaction beforehand (e.g. via a separate chain-integration product). Upserts by `anchor.id`, so retried registration doesn't produce duplicates.

**Returns:** `Promise<Blob>`

#### `MajikSignature.v1.Signature.getChainAnchors(file, options?)`
**Returns:** `Promise<MajikChainAnchor[]>` — empty array if none, or if the file has no envelope.

---

### File Versioning API

#### `MajikSignature.v1.Signature.signFile(file, key, options?)` — versioning-relevant options
- `options?.priorSignedFile?: Blob` — the file as received, before this signer's own visual change. Presence of this option is what makes the call a **revision** (2nd signer+) rather than a fresh signature: the prior file's embedded envelope is fully self-verified (commitment check, per §2.4 of the MJKSIG spec) before being extended.
- `options?.message?: string` — optional human-readable note stored on this revision's `FileVersion` entry.

Throws `MajikSignatureError` if `priorSignedFile` has no embedded envelope, or if any existing signature in it fails verification.

#### `MajikSignature.v1.Signature.verifyFileChain(file, options?)`
Self-contained (Tier 1) verification — no archived revisions required. Verifies the most recent signer fully against the file's current bytes, and every earlier signer via commitment-only verification (`verifyCommitment()`, recomputed from stored fields) plus a recomputed `versionChainHash` check against the current `fileVersions`.

**Returns:** `Promise<FileChainVerification>`
```typescript
{
  latest: VerificationResult;
  history: RevisionCommitmentResult[]; // VerificationResult & { commitmentOnly: true }
  chainValid: boolean;
}
```

#### `MajikSignature.v1.Signature.verifyFileRevisions(finalFile, revisions, options?)`
Archive-assisted (Tier 2) verification — full proof against retained revision bytes. `revisions` accepts any mix of `Blob`, `File`, `Uint8Array`, or `ArrayBuffer`; the final file is included automatically, no need to pass it twice.

- `options?.resolvePublicKeys?: (signerId: string) => MajikSignerPublicKeys | Promise<MajikSignerPublicKeys>` — defaults to trusting the envelope's embedded keys, same as `verify()`; pass a resolver to cross-check against an external registry instead.
- `options?.now?: Date`

**Returns:** `Promise<RevisionSetVerification>`
```typescript
{
  allValid: boolean;      // every fileVersions entry matched a supplied revision AND verified
  isCompleteSet: boolean; // the supplied revisions cover the whole chain, no gaps
  results: RevisionCheckResult[]; // per-version status: "verified" | "unmatched" | "chain_broken" | "signature_invalid"
}
```

#### `MajikSignature.v1.Signature.verifyCommitment(signature, publicKeys, now?)`
Verifies a signature's cryptographic commitment (Ed25519 + ML-DSA-87 over the recomputed canonical payload, plus expiry) **without requiring the original content bytes**. Used internally by `verifyFileChain()` for every signer but the latest; exposed directly for callers building their own chain-inspection tooling.

**Returns:** `RevisionCommitmentResult` — a `VerificationResult` with `commitmentOnly: true`.

---

### Image Stamping (Experimental)

> ⚠️ **These APIs are explicitly marked experimental in source and are not yet API-stable.** Expect breaking changes across minor versions.

`MajikSignature.v1.Signature.stampImage()`, `verifyStamp()`, `inspectStamp()`, and `isStamped()` implement compression-resistant signature embedding directly into image pixel/frequency data (as opposed to metadata), intended for cases where metadata may be stripped by re-compression. Consult the source directly before depending on this surface in production.

---

### Serialization

#### `signature.toJSON()` / `MajikSignature.v1.Signature.fromJSON(json)`
Full round-trip to/from the `MajikSignatureJSON` shape.

#### `signature.serialize()` / `MajikSignature.v1.Signature.deserialize(base64)`
Compact base64 transport format — useful for HTTP headers or database columns.

#### `envelope.toJSON()` / `MajikSignatureEnvelope.fromJSON(json)`
Full round-trip to/from the `MultiSigEnvelope` shape, including transparent promotion of legacy bare single-sig JSON.

#### `envelope.serialize()` / `MajikSignatureEnvelope.deserialize(base64)`
Base64 transport for a full multi-sig envelope.

#### `envelope.toMJKSIG()` / `MajikSignatureEnvelope.fromMJKSIG(input)`
Self-describing binary container for a detached envelope — see [Binary Container Formats](#binary-container-formats-mjksig--mjksmap).



```typescript
const signature = await MajikSignature.v1.Signature.sign(content, key);

const json = signature.toJSON();
await db.signatures.insert({ id: docId, sig: json });

const b64 = signature.serialize();
res.setHeader('X-Majik-Signature', b64);

const restored = MajikSignature.v1.Signature.fromJSON(json);
const restoredFromB64 = MajikSignature.v1.Signature.deserialize(b64);
```


#### `signature.toCBOR()` / `MajikSignature.v1.Signature.fromCBOR(bytes)`

Serialize a `MajikSignature` to CBOR bytes and restore a typed signature instance from CBOR. Use this when you want the CBOR representation directly, rather than JSON or the existing Base64 serialization format.

#### `envelope.toCBOR()` / `MajikSignatureEnvelope.fromCBOR(bytes)`

Serialize a `MajikSignatureEnvelope` to CBOR bytes and restore a typed envelope instance from CBOR. This is useful for binary transport, storage, and integrations that work directly with CBOR-encoded envelopes.

CBOR serialization is separate from `.mjksig` container serialization: a raw CBOR byte sequence does not, by itself, include the `.mjksig` magic bytes, container version, reserved byte, or length header.

```typescript

import {
  MajikSignature,
  MajikSignatureEnvelope,
} from '@majikah/majik-signature';

// Direct signature serialization
const signature = await MajikSignature.v1.Signature.sign(content, key);
const signatureCbor = signature.toCBOR();

const restoredSignature =
  MajikSignature.v1.Signature.fromCBOR(signatureCbor);

// Envelope serialization
const { envelope } = await MajikSignature.v1.Signature.signFileDetached(file, key);
const envelopeCbor = envelope.toCBOR();

const restoredEnvelope =
  MajikSignatureEnvelope.fromCBOR(envelopeCbor);

```

---

## Supported File Formats

Handlers are tried in order; the first one whose `canHandle()` matches wins. If nothing matches, the **universal trailer fallback** always applies — meaning *every* file type is signable, even ones with no dedicated handler.

| Format(s)                                     | Handler     | Embedding Mechanism                                                                                             |
| --------------------------------------------- | ----------- | --------------------------------------------------------------------------------------------------------------- |
| PDF                                           | PDF         | Binary trailer appended after the last `%%EOF` marker (PDF 1.7 §7.5.6 compliant)                                |
| PNG                                           | PNG         | `iTXt` metadata chunk                                                                                           |
| WAV                                           | WAV         | RIFF `LIST INFO` chunk, custom `ISIG` sub-chunk                                                                 |
| MP3                                           | MP3         | ID3v2 `TXXX` frame                                                                                              |
| MP4, MOV, M4A, M4V                            | MP4/MOV     | `moov/udta` box, custom `majk` box type                                                                         |
| DOCX, XLSX, PPTX, ODT, ODS, ODP               | Office      | Dedicated `majik-signature.json` entry inside the ZIP container                                                 |
| MKV, WebM                                     | MKV         | Custom Matroska metadata tag                                                                                    |
| JPEG, FLAC                                    | JPEG / FLAC | Native format metadata (non-destructive; same round-trip guarantees as other handlers)                          |
| HTML, Markdown, JSON, plain text, source code | Text        | Appended, format-appropriate metadata block                                                                     |
| Anything else                                 | Fallback    | Universal binary trailer: `[original][version-marked envelope payload][8-byte length][8-byte magic "MAJIKSIG"]` |


**Embedded-envelope encoding and compatibility:** File-format handlers retain their existing embedding mechanisms, but the envelope payload written by the SDK now uses a version-marked, Base64-wrapped CBOR representation. When reading a payload, the SDK recognizes this representation and decodes CBOR; legacy JSON-encoded embedded envelopes continue to be supported. The Office handler's `majik-signature.json` ZIP entry name is retained, but the entry's newly written payload should not be described as raw JSON—the envelope is stored using the versioned embedded-payload codec.

All handlers guarantee: files remain fully usable after signing (PDFs still open, videos still play, Office files stay editable), signing is idempotent (safe to re-sign), and `strip()` always reproduces exactly the bytes that were originally hashed — including deterministic ZIP re-canonicalization for Office formats (the ZIP is always rebuilt via a full unzip/rezip pass on `strip()`, even when no signature entry exists yet), so that identical content always strips to identical bytes regardless of when it was last re-zipped.

The MP4/MOV handler additionally preserves box order and byte-for-byte trailing/leftover data at every nesting level (top-level boxes, `moov` children, and `udta` children) rather than silently discarding anything it doesn't recognize — unparsed trailing bytes are always carried forward rather than dropped.

---

## Signature & Envelope Structure

The following JSON examples describe the legacy V1 wire model. V2 uses algorithm-indexed key and signature entries and its own versioned envelope contracts; see the [Current V2 API reference](#current-v2-api-reference).

A single V1 signer's record (`MajikSignatureJSON`):

```json
{
  "version": 1,
  "signerId": "base64-sha256-fingerprint-of-signer",
  "signerEdPublicKey": "base64-ed25519-public-key-32-bytes",
  "signerMlDsaPublicKey": "base64-ml-dsa-87-public-key-2592-bytes",
  "contentHash": "base64-sha256-of-content-44-chars",
  "contentType": "audio/wav",
  "timestamp": "2026-01-01T00:00:00.000Z",
  "edSignature": "base64-ed25519-signature-64-bytes",
  "mlDsaSignature": "base64-ml-dsa-87-signature-4627-bytes",
  "allowlistHash": "base64-sha256-of-allowlist-44-chars",
  "validUntil": "2027-01-01T00:00:00.000Z",
  "versionChainHash": "base64-sha256-of-version-chain-44-chars",
  "tsa": { "...": "optional MajikTimestamp, see below" }
}
```

`allowlistHash`, `validUntil`, `versionChainHash`, and `tsa` are only present when applicable — omitted entirely otherwise, never `null`.

What's actually embedded into a file (or produced detached) is a **`MultiSigEnvelope`**, wrapping one or more of the above — modeled at runtime by `MajikSignatureEnvelope`:

```json
{
  "version": 1,
  "signatures": [ /* MajikSignatureJSON[] */ ],
  "allowlist": [ /* ExpectedSigner[], optional */ ],
  "allowlistSignerId": "fingerprint-of-issuer",
  "sealHash": "128-hex-char-sha3-512-hash",
  "sealTimestamp": "2026-01-01T00:00:00.000Z",
  "sealedBy": "fingerprint-of-issuer",
  "chainAnchors": [ /* MajikChainAnchor[], optional */ ],
  "fileVersions": [ /* FileVersion[], optional — see File Versioning API */ ]
}
```

Files signed before multi-sig support existed contain a bare `MajikSignatureJSON` object at the root instead of this wrapper. The library detects and promotes this shape transparently — every public API always returns/accepts `MultiSigEnvelope` semantics, and old signatures continue to verify unmodified.

A batch manifest (`MjksMapJSON`, backing `MajikSignatureMap`) is a flat list of per-path entries, each carrying its own detached envelope:

```json
{
  "version": 1,
  "createdAt": "2026-01-01T00:00:00.000Z",
  "entries": [
    {
      "path": "docs/report.pdf",
      "contentHash": "base64-sha256-of-original-content",
      "size": 245678,
      "mimeType": "application/pdf",
      "envelope": { "...": "MultiSigEnvelope for this file" }
    }
  ]
}
```

**Approximate serialized sizes per signer**

The following estimates illustrate the storage difference for a typical single-signer envelope. Actual sizes depend on the envelope's fields and optional metadata.

| Format                        |   Approximate Size | Description                                            |
| ----------------------------- | -----------------: | ------------------------------------------------------ |
| **Raw CBOR**                  |        **~7.5 KB** | Binary envelope from `envelope.toCBOR()`               |
| `.mjksig` v2                  | ~7.5 KB + 12 bytes | CBOR payload with the standard container header        |
| Minified JSON                 |             ~10 KB | Readable JSON envelope                                 |
| Embedded CBOR payload         |    ~10 KB + prefix | CBOR encoded as Base64 with the embedded-format prefix |
| Existing Base64 serialization |             ~14 KB | Text-based serialization from `envelope.serialize()`   |

### Payload Size Comparison

The chart compares approximate payload sizes before adding any additional container or embedded-payload framing.

```mermaid
xychart-beta
    title "Approximate Envelope Payload Size per Signer"
    x-axis ["Raw CBOR", "Minified JSON", "Base64 Serialized"]
    y-axis "Size (KB)" 0 --> 15
    bar [7.5, 10, 14]
```

*Illustrative estimates, not benchmark results. Measure representative envelopes from the current SDK build for exact byte counts.*

### Why can CBOR be smaller?

The envelope contains relatively large cryptographic fields, particularly the ML-DSA-87 signature and public key. In JSON, binary data represented as Base64 strings takes more space than the corresponding raw bytes. CBOR can encode those fields as byte strings, reducing representation overhead while preserving the envelope's logical data.

### When should you use CBOR?

- **Use direct CBOR or `.mjksig` v2** when compact binary storage and transport are priorities. The `.mjksig` container also supplies a magic identifier, version, and payload-length header.
- **Use JSON** when human readability, manual inspection, or integration with JSON-based systems matters more than payload size.
- **Use the existing Base64 serialization** when you need a text-compatible representation for systems that cannot handle binary payloads directly.
- **For embedded signatures**, remember that the CBOR payload is Base64-wrapped to fit the existing handler interfaces. This increases its size compared with raw CBOR, so the full raw-CBOR size reduction does not carry over unchanged.

**Representation note:** The JSON examples above describe the logical signature, envelope, and manifest structures—not the exact bytes of every serialized representation. Direct CBOR serialization, `.mjksig` version 2, and `.mjksmap` version 2 use CBOR-native byte strings; `.mjksig` version 1 and `.mjksmap` version 1 remain readable as legacy JSON containers.

---

## Binary Container Formats (MJKSIG / MJKSMAP)
Two dedicated, versioned, self-identifying binary containers support out-of-band transport and on-disk storage. They are distinct from `serialize()` / `deserialize()`, which provide the SDK's existing Base64 serialization API.

Both containers use the same header layout:

`[magic bytes][1-byte version][1-byte reserved][4-byte big-endian payload length][payload]`

The payload encoding is selected by the container format and version.

| Format                        | Magic     | Magic Length | Header Length | Version | Payload Encoding             |
| ----------------------------- | --------- | -----------: | ------------: | ------- | ---------------------------- |
| `.mjksig` — detached envelope | `MJKSIG`  |      6 bytes |      12 bytes | `1`     | Legacy JSON                  |
| `.mjksig` — detached envelope | `MJKSIG`  |      6 bytes |      12 bytes | `2`     | CBOR — current writer format |
| `.mjksmap` — batch manifest   | `MJKSMAP` |      7 bytes |      13 bytes | `1`     | Legacy JSON — read-only      |
| `.mjksmap` — batch manifest   | `MJKSMAP` |      7 bytes |      13 bytes | `2`     | CBOR — current writer format |

**MJKSIG compatibility:** Newly generated `.mjksig` containers use version 2 with a CBOR payload. The reader supports both version 2 CBOR and version 1 JSON, allowing older detached-envelope files to remain usable.

**MJKSMAP compatibility:** New `.mjksmap` files use version 2 with a CBOR-native manifest. The reader supports both version 2 CBOR and version 1 JSON. The v2 adapter stores entry content hashes and all binary envelope fields as raw CBOR byte strings rather than Base64/hex text; paths, timestamps and MIME types remain text, and sizes remain integers. The logical JSON APIs and manifest schema version 1 remain unchanged.

The parser validates the magic bytes, supported version, and declared payload length before dispatching to the appropriate payload decoder. Depending on the format and version, that decoder parses CBOR or JSON. Truncated, corrupted, or unsupported containers fail with a typed `MajikSignatureSerializationError` rather than relying on an unhandled parsing exception.

### Usage

```typescript
// MJKSIG — new containers use version 2 / CBOR
const bytes = envelope.toMJKSIGBytes(); // Uint8Array
const blob = envelope.toMJKSIG();        // Blob

const restored = await MajikSignatureEnvelope.fromMJKSIG(blob);
const isMjksig = await MajikSignatureEnvelope.isMJKSIG(blob);
const version = await MajikSignatureEnvelope.getMJKSIGVersion(blob);

// MJKSMAP — new containers use version 2 / CBOR; version 1 JSON remains readable
const mapBytes = map.toMJKSMAPBytes();
const mapBlob = map.toMJKSMAP();

const restoredMap = await MajikSignatureMap.fromMJKSMAP(mapBlob);
const isMjksmap = await MajikSignatureMap.isMJKSMAP(mapBlob);
```

`MajikSignatureEnvelope.from(input)` and `MajikSignatureMap.from(input)` remain convenient entry points for normalizing their supported input shapes. Use the MJKSIG methods when you need the full versioned container, rather than raw CBOR bytes or a JSON/Base64 representation.

---

## Error Handling

Majik Signature throws a typed error hierarchy rather than generic `Error` objects, so you can catch precisely what you need:

| Error Class                        | Thrown when...                                                                                                                                                                                 |
| ---------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `MajikSignatureError`              | Base class; also thrown for general/unexpected failures (e.g. signing a sealed envelope, missing envelope on seal/anchor)                                                                      |
| `MajikSignatureKeyError`           | The key is locked, lacks signing keys, or isn't the required issuer                                                                                                                            |
| `MajikSignatureVerificationError`  | Verification fails unexpectedly (not the same as `valid: false`), including a failed TSA signature check                                                                                       |
| `MajikSignatureSerializationError` | JSON, Base64, CBOR, MJKSIG, or MJKSMAP parsing and encoding fails, including malformed container headers, unsupported versions, and invalid payload lengths.                                   |
| `MajikSignatureAllowlistError`     | A non-listed signer attempts to sign a restricted file                                                                                                                                         |
| `MajikSignatureValidationError`    | A structural shape check fails — malformed envelope, malformed batch manifest entry, empty/duplicate batch paths, empty allowlist, mismatched seal fields, invalid `expectedOrder` input, etc. |

Note the distinction: `verify()`/`verifyFile()` return `{ valid: false, reason }` for a signature that *fails cryptographic verification* — that's an expected, handled outcome, not an exception. Exceptions are reserved for misuse (locked keys, malformed envelopes, disallowed signers, sealed files, malformed batch input, etc.).

Order and batch verification methods follow the same philosophy: `SignatureOrderResult` and `FileVerifyResult` both report failure states (`pendingSigners`, `invalidSigners`, `violations`, `"tampered"`, `"not_in_map"`, etc.) as normal return values rather than throwing, since "this didn't pass" is an expected outcome you'll want to render in a UI — not an exceptional code path.

---

## Security Considerations

### What is Guaranteed

- **Content integrity** — any byte change to the content invalidates the signature
- **Signer binding** — the signature is cryptographically bound to a specific `MajikKey` fingerprint
- **Timestamp binding** — the signing timestamp cannot be altered after signing
- **Forgery resistance (classical)** — Ed25519 provides 128-bit classical security
- **Post-quantum component** — ML-DSA-87 is standardized in FIPS 204 with NIST Category 5 parameter-set security estimates; this is not a guarantee against unknown future attacks
- **Hybrid construction** — a break in one algorithm alone should not enable forgery while the other algorithm remains secure
- **Allowlist integrity** — tampering with a restricted file's allowlist invalidates the issuer's own signature
- **Seal integrity** — sealed envelopes reject all further signing attempts, including from the issuer
- **Embed integrity** — file embedding always signs original bytes; the container format is never part of what's signed
- **Detachment integrity** — detached verification always strips the target file first, so a stray embedded envelope never interferes with verifying against a separately-supplied envelope
- **Batch relocation lookup** — `MajikSignatureMap` can find files by content hash when a path lookup misses. The manifest's paths and mapping are not cryptographically signed by the per-file envelopes; protect the manifest with trusted storage/transport when its metadata matters
- **Order-check independence** — signing-order verification checks each expected signer against the public keys **you supplied**, not the keys self-asserted inside their own envelope entry, so a forged identity claim can't also forge its way into a valid order result
- **Revision chain integrity** — a signer's `versionChainHash` commits to the exact `fileVersions` state as of their turn. `verifyFileChain()` detects rewritten commitments without archived copies, but only retained historical bytes allow `verifyFileRevisions()` to prove that earlier content hashes matched actual files.

### What is Your Responsibility

- **Signer identity verification** — the library proves content was signed by a specific key. It does not prove who owns that key in the real world. Maintain the mapping between `signerId` and a real-world identity through your own means.
- **Byte-for-byte content consistency** — the same bytes must be passed to both `sign()` and `verify()`. For strings, both sides must use UTF-8; for JSON, both sides must use the same `JSON.stringify()` output.
- **Key upgrade** — legacy `MajikKey` accounts without signing keys must be re-imported via `importFromMnemonicBackup()` before signing. Check with `key.hasSigningKeys`.
- **TSA trust** — the library verifies a TSA token cryptographically, but you must pin a trusted TSA public-key fingerprint when authoritative TSA identity matters. Embedded keys alone do not establish trust.
- **Timestamp trust level in order verification** — a self-reported (non-TSA) timestamp is tamper-evident but not independently attested; a signer could set their local clock to anything. Always check `result.usesUnattestedTimestamp` before treating an order result as strong proof rather than a claim.
- **Chain anchor submission and confirmation** — this SDK never talks to a blockchain itself. Submit the memo from `buildChainAnchorMemo()`, independently confirm the transaction, and only then register the returned anchor metadata. `registerChainAnchor()` does not query or prove on-chain finality.
- **Revision archival, if full proof is needed** — `verifyFileChain()` proves every signer's commitment is genuine and the chain hasn't been rewritten, self-contained from the final file alone. It cannot independently prove an earlier `contentHash` ever corresponded to real bytes — that requires `verifyFileRevisions()` against retained copies of each revision, which your application is responsible for archiving if that stronger guarantee matters to your workflow.

### What NOT to Do

- ❌ **DON'T** trust `extractPublicKeys()` / extracted signer info without cross-checking `signerId` against a known trusted source
- ❌ **DON'T** sign a JSON object by passing it directly — always `JSON.stringify()` first
- ❌ **DON'T** transform file bytes (compress, transcode, re-encode) between signing and verification
- ❌ **DON'T** pass a locked key to `sign()` or `signFile()` — call `unlock()` first
- ❌ **DON'T** use `contentType` as a security mechanism — it is advisory only and not enforced
- ❌ **DON'T** assume a Tier-2 trailer signature survives re-muxing or re-encoding — use native-metadata formats where durability matters
- ❌ **DON'T** treat the experimental image-stamping APIs as stable in production
- ❌ **DON'T** treat a non-strict `verifyFileOrder()` pass as proof that *no one else* signed — use `strict: true` when the complete signer set matters, not just the relative order of the signers you named
- ❌ **DON'T** register a chain anchor before the corresponding transaction is actually confirmed externally — `registerChainAnchor()` trusts the `MajikChainAnchor` you pass it and does not itself verify on-chain state

### What TO Do

- ✅ **DO** verify `result.signerId` for every entry returned by `verifyFile()` against a known trusted fingerprint
- ✅ **DO** use `verifyWithKey()` / `verifyFile(key)` when you have the signer's `MajikKey` — it handles key extraction safely
- ✅ **DO** lock the key immediately after signing — `key.lock()` purges secret keys from memory
- ✅ **DO** use `signFile()` for media and documents to keep signature and content together, or `signFileDetached()` when the envelope needs to live and travel separately from the file
- ✅ **DO** use `isSigned()` as a fast guard before calling `verifyFile()` in hot paths
- ✅ **DO** use `canSign()` to give users a clear reason *before* they attempt to sign a restricted file
- ✅ **DO** use `CONTENT_TYPES` constants for standard content type labels
- ✅ **DO** use `signBatchDetached()` with `continueOnError: true` for large batches where a handful of unreadable files shouldn't block the rest — and inspect `failures` afterward
- ✅ **DO** check `result.softTieWarnings` even on a passing order-verification result — it's a legitimate caveat worth surfacing, not just a failure signal

---

---

## Related specifications

- [MJKSIG envelope format](./MJKSIG_SPEC.md) — detached signature envelope and container format.
- [MJKSMAP manifest format](./MJKSMAP_SPEC.md) — batch manifest structure, lookup, and verification semantics.
- [Security policy](./SECURITY.md) — security model, untrusted-input handling, and responsible disclosure.
- [V2 migration guide](./docs/MIGRATION_GUIDE.md) — root API changes and legacy compatibility.
- [Timestamp protocol](./docs/TSA_SPEC.md) — MajikTimestamp wire and verification model.
- [V3 protocol specification](./docs/V3_PROTOCOL_SPEC.md) — deterministic payloads, policy commitments, and authenticated seals.
- [V3 migration guide](./docs/MIGRATION_GUIDE.md) — V3-default 3.0.0 migration and safe legacy preservation.

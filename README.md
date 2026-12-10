# Majik Signature

[![Developed by Zelijah](https://img.shields.io/badge/Developed%20by-Zelijah-red?logo=github&logoColor=white&style=for-the-badge)](https://thezelijah.world) ![GitHub Sponsors](https://img.shields.io/github/sponsors/jedlsf?style=for-the-badge&label=Sponsors&link=https%3A%2F%2Fgithub.com%2Fsponsors%2Fjedlsf)


![npm](https://img.shields.io/npm/v/@majikah/majik-signature) ![npm downloads](https://img.shields.io/npm/dm/@majikah/majik-signature) [![Socket Badge](https://badge.socket.dev/npm/package/@majikah/majik-signature/2.0.1)](https://badge.socket.dev/npm/package/@majikah/majik-signature/2.0.1) [![License](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](https://opensource.org/licenses/Apache-2.0) ![TypeScript](https://img.shields.io/badge/TypeScript-Ready-blue)


[![Static Badge](https://img.shields.io/badge/IANA-vnd.majikah.mjksig-green?style=for-the-badge)](https://www.iana.org/assignments/media-types/application/vnd.majikah.mjksig) [![Static Badge](https://img.shields.io/badge/IANA-vnd.majikah.mjksmap-green?style=for-the-badge)](https://www.iana.org/assignments/media-types/application/vnd.majikah.mjksmap)

**Majik Signature** is a hybrid post-quantum content signing and verification library for the Majikah ecosystem. Built on top of [**Majik Key**](https://www.npmjs.com/package/@majikah/majik-key), it produces tamper-evident, forgery-resistant digital signatures for any content — plaintext, JSON, PDFs, audio, video, Office documents, or raw binary — using a crypto-agile signature-handler architecture. Its default profile combines classical **Ed25519** with post-quantum **ML-DSA-87** (FIPS 204), while applications can select any registered signature algorithms supported by Majik Key.

Beyond signing raw bytes, Majik Signature can **embed signatures directly into a file's native format** or produce **detached envelopes** that travel independently of the file. Envelopes can be represented as JSON, the existing Base64 serialization format, CBOR bytes, or a dedicated self-describing binary container (`.mjksig`). The current `.mjksig` writer uses **version 2 with CBOR**, while the reader retains support for legacy version 1 JSON containers. Newly embedded envelopes use a version-marked, Base64-wrapped CBOR representation, while existing files with legacy JSON-encoded embedded envelopes remain readable. New `.mjksmap` containers use **version 2 with CBOR-native byte strings** for content hashes and nested envelope cryptographic fields; the reader continues to accept legacy version 1 JSON manifests. The SDK also supports **multi-party signing**, **signing allowlists**, **envelope sealing**, **trusted timestamps (TSA)**, **batch/folder signing** via the `.mjksmap` manifest format, **chronological signing-order verification**, and **blockchain anchor registration**.


## Version 2.0 protocol API

Version 2.0 makes the algorithm-agile v2 protocol the default for new signing operations. The root `MajikSignature` facade exposes one unsuffixed API; those operations delegate to the latest protocol handler:

~~~ts
import { MajikSignature } from "@majikah/majik-signature";

const signature = await MajikSignature.sign(content, key);
const signer = MajikSignature.expectedSignerFromKey(key);
const result = await MajikSignature.verify(content, signature, signer);

const embedded = await MajikSignature.signFile(file, key);
const verified = await MajikSignature.verifyFile(embedded.blob, {
  expectedSigners: [signer],
});
~~~

Use `MajikSignature.v1` when a workflow must explicitly write or verify the legacy v1 format. The same method names are available on that handler:

~~~ts
import { MajikSignature } from "@majikah/majik-signature";

const legacySignature = await MajikSignature.v1.sign(content, key);
const legacyKeys = MajikSignature.v1.publicKeysFromMajikKey(key);
const legacyResult = MajikSignature.v1.verify(content, legacySignature, legacyKeys);

const legacyFile = await MajikSignature.v1.signFile(file, key);
const legacyFileResult = await MajikSignature.v1.verifyFile(
  legacyFile.blob,
  key,
);
~~~

The version-specific entry points provide direct access to the protocol handlers and their record models:

- `@majikah/majik-signature/v1`: `MajikSignatureV1` handler and `MajikSignatureRecordV1`
- `@majikah/majik-signature/v2`: `MajikSignatureV2` handler and `MajikSignatureRecordV2`
- `@majikah/majik-signature/experimental`: unstable experimental APIs, including image-stamp steganography

A handler instance implements the shared `ProtocolHandler` contract. Each version uses the same operation names while retaining its own strongly typed signature record, trusted-signer model, options, and results. The root facade does not expose version-suffixed methods such as `signFileV2`; use `MajikSignature.v2.signFile` for explicit version-specific calls.

Verification dispatches from the declared wire schema version. Unsupported or missing versions are rejected, and a failed v2 verification is never retried as v1. Migrating a v1 record normalizes its representation while preserving its original signed payload; it does not re-sign historical data.

Image-stamp steganography remains experimental and keeps its existing image wire format. It is intentionally excluded from the stable v2 protocol contract.

See [MIGRATION_V2.md](./MIGRATION_V2.md) for the complete migration guide and compatibility matrix.

> The API reference and examples below describe the legacy v1 surface. In 2.x, use `MajikSignature.v1` for common v1 operations and `MajikSignature.v1.Signature` for v1-only static helpers. New integrations should follow the unsuffixed v2 examples above.


---

## Table of Contents

- [Majik Signature](#majik-signature)
  - [Version 2.0 protocol API](#version-20-protocol-api)
  - [Table of Contents](#table-of-contents)
  - [Why Majik Signature](#why-majik-signature)
  - [Security Architecture](#security-architecture)
    - [1. Hybrid Dual-Algorithm Signing](#1-hybrid-dual-algorithm-signing)
    - [2. Canonical Payload Binding](#2-canonical-payload-binding)
    - [3. Content-Agnostic Hashing](#3-content-agnostic-hashing)
    - [4. File Embedding \& Detachment Integrity](#4-file-embedding--detachment-integrity)
    - [5. Multi-Party Signing, Allowlists \& Sealing](#5-multi-party-signing-allowlists--sealing)
    - [6. File Versioning for Visually-Mutating Multi-Sig Workflows](#6-file-versioning-for-visually-mutating-multi-sig-workflows)
    - [7. Trusted Timestamps (TSA)](#7-trusted-timestamps-tsa)
    - [8. Chain Anchoring](#8-chain-anchoring)
  - [Overview](#overview)
    - [What is a Majik Signature?](#what-is-a-majik-signature)
    - [Use Cases](#use-cases)
  - [Features](#features)
    - [Security \& Post-Quantum Readiness](#security--post-quantum-readiness)
    - [Multi-Party Signing](#multi-party-signing)
    - [Detached Signing \& Batch Workflows](#detached-signing--batch-workflows)
    - [Content Format Support](#content-format-support)
    - [Developer Experience](#developer-experience)
    - [Serialization \& Portability](#serialization--portability)
  - [Installation](#installation)
  - [Command-Line Interface](#command-line-interface)
    - [`mjksig` — Sign, Verify, Seal, Inspect](#mjksig--sign-verify-seal-inspect)
    - [Run with `npx`](#run-with-npx)
    - [CLI Documentation](#cli-documentation)
  - [Quick Start](#quick-start)
    - [Signing Raw Content](#signing-raw-content)
    - [File Embedding](#file-embedding)
    - [Detached Signing](#detached-signing)
    - [Multi-Signature Files \& Allowlists](#multi-signature-files--allowlists)
    - [Sealing an Envelope](#sealing-an-envelope)
    - [Trusted Timestamps (TSA)](#trusted-timestamps-tsa)
      - [Timestamp protocol documentation](#timestamp-protocol-documentation)
    - [Batch Signing a Folder](#batch-signing-a-folder)
    - [Verifying Signing Order](#verifying-signing-order)
    - [Chain Anchoring](#chain-anchoring)
    - [File Versioning \& Multi-Sig Revisions](#file-versioning--multi-sig-revisions)
  - [Current v2 API reference](#current-v2-api-reference)
    - [Core operations](#core-operations)
    - [Streaming inputs](#streaming-inputs)
    - [Versioned models and utilities](#versioned-models-and-utilities)
    - [Package entry points](#package-entry-points)
  - [Legacy v1 API reference](#legacy-v1-api-reference)
    - [Content Signing (bytes/strings)](#content-signing-bytesstrings)
      - [`MajikSignature.sign(content, key, options?)`](#majiksignaturesigncontent-key-options)
      - [`MajikSignature.verify(content, signature, publicKeys)`](#majiksignatureverifycontent-signature-publickeys)
      - [`MajikSignature.verifyWithKey(content, signature, key)`](#majiksignatureverifywithkeycontent-signature-key)
      - [`MajikSignature.publicKeysFromMajikKey(key)`](#majiksignaturepublickeysfrommajikkeykey)
      - [`signature.extractPublicKeys()` *(instance method)*](#signatureextractpublickeys-instance-method)
      - [`signature.validate()` / `signature.isValid()`](#signaturevalidate--signatureisvalid)
      - [`MajikSignature.fromJSON(json)` / `MajikSignature.deserialize(base64)`](#majiksignaturefromjsonjson--majiksignaturedeserializebase64)
    - [File Embedding API](#file-embedding-api)
      - [`MajikSignature.signFile(file, key, options?)`](#majiksignaturesignfilefile-key-options)
      - [`MajikSignature.verifyFile(file, keyOrPublicKeys, options?)`](#majiksignatureverifyfilefile-keyorpublickeys-options)
      - [`signature.embedIn(file, options?)` *(instance method)*](#signatureembedinfile-options-instance-method)
      - [`MajikSignature.extractFrom(file, options?)`](#majiksignatureextractfromfile-options)
      - [`MajikSignature.stripFrom(file, options?)`](#majiksignaturestripfromfile-options)
      - [`MajikSignature.isSigned(file, options?)`](#majiksignatureissignedfile-options)
    - [Detached Signing \& MajikSignatureEnvelope API](#detached-signing--majiksignatureenvelope-api)
      - [`MajikSignature.signFileDetached(file, key, options?)`](#majiksignaturesignfiledetachedfile-key-options)
      - [`MajikSignature.verifyFileDetached(file, envelope, keyOrPublicKeys, options?)`](#majiksignatureverifyfiledetachedfile-envelope-keyorpublickeys-options)
      - [`MajikSignatureEnvelope`](#majiksignatureenvelope)
    - [Multi-Signature \& Allowlist API](#multi-signature--allowlist-api)
      - [`MajikSignature.expectedSignerFromKey(key)`](#majiksignatureexpectedsignerfromkeykey)
      - [`MajikSignature.getAllowlist(file, options?)`](#majiksignaturegetallowlistfile-options)
      - [`MajikSignature.canSign(file, key, options?)`](#majiksignaturecansignfile-key-options)
      - [`MajikSignature.getSignatories(file, options?, filter?)`](#majiksignaturegetsignatoriesfile-options-filter)
      - [`MajikSignature.getIssuer(file, options?)`](#majiksignaturegetissuerfile-options)
      - [`MajikSignature.getEnvelopeInfo(file, options?)`](#majiksignaturegetenvelopeinfofile-options)
      - [`MajikSignature.isMultiSig(file, options?)`](#majiksignatureismultisigfile-options)
    - [Sealing API](#sealing-api)
      - [`MajikSignature.seal(file, key, options?)`](#majiksignaturesealfile-key-options)
      - [`MajikSignature.verifySeal(file, options?)`](#majiksignatureverifysealfile-options)
      - [`MajikSignature.getSealInfo(file, options?)`](#majiksignaturegetsealinfofile-options)
      - [`MajikSignature.isSealed(file, options?)`](#majiksignatureissealedfile-options)
    - [Trusted Timestamps API](#trusted-timestamps-api)
      - [`signature.buildTSARequestPayload()`](#signaturebuildtsarequestpayload)
      - [`MajikSignature.signTSA(request, key, tsa, options?)`](#majiksignaturesigntsarequest-key-tsa-options)
      - [`signature.addTSA(timestamp)`](#signatureaddtsatimestamp)
      - [`signature.verifyTSA()`](#signatureverifytsa)
      - [`signature.hasTSA`](#signaturehastsa)
    - [SignRoom Session-Bound Signing](#signroom-session-bound-signing)
      - [`MajikSignature.signSessionFile(file, key, options)`](#majiksignaturesignsessionfilefile-key-options)
      - [`MajikSignature.verifySessionFile(file, envelope, options)`](#majiksignatureverifysessionfilefile-envelope-options)
      - [`buildSessionContextHash(context)`](#buildsessioncontexthashcontext)
      - [`MajikSignature.verifyDigest(hash, signature, publicKeys, options?)`](#majiksignatureverifydigesthash-signature-publickeys-options)
    - [Batch Signing \& MajikSignatureMap API](#batch-signing--majiksignaturemap-api)
      - [`MajikSignature.signBatchDetached(files, key, options?)`](#majiksignaturesignbatchdetachedfiles-key-options)
      - [`MajikSignature.signBatchDetachedStream(files, key, options?)`](#majiksignaturesignbatchdetachedstreamfiles-key-options)
    - [Resource and untrusted-input limits](#resource-and-untrusted-input-limits)
      - [`MajikSignature.verifyFilesFromMjksMap(map, files, publicKeys, options?)`](#majiksignatureverifyfilesfrommjksmapmap-files-publickeys-options)
      - [`MajikSignature.verifyFilesFromMjksMapStream(map, files, publicKeys, options?)`](#majiksignatureverifyfilesfrommjksmapstreammap-files-publickeys-options)
      - [`MajikSignature.verifyFilesFromMjksMapWithKey(map, files, key, options?)`](#majiksignatureverifyfilesfrommjksmapwithkeymap-files-key-options)
      - [`MajikSignature.summarizeBatchVerification(results)`](#majiksignaturesummarizebatchverificationresults)
      - [`MajikSignatureMap`](#majiksignaturemap)
    - [Signature Order Verification API](#signature-order-verification-api)
      - [`MajikSignature.verifyFileOrder(file, expectedOrder, options?)`](#majiksignatureverifyfileorderfile-expectedorder-options)
      - [`MajikSignature.verifyFileDetachedOrder(file, envelope, expectedOrder, options?)`](#majiksignatureverifyfiledetachedorderfile-envelope-expectedorder-options)
      - [`MajikSignature.normalizeExpectedOrder(expectedOrder)`](#majiksignaturenormalizeexpectedorderexpectedorder)
    - [Chain Anchoring API (Experimental)](#chain-anchoring-api-experimental)
      - [`MajikSignature.canAnchor(file, options?)`](#majiksignaturecananchorfile-options)
      - [`MajikSignature.buildChainAnchorMemo(sealHash)`](#majiksignaturebuildchainanchormemosealhash)
      - [`MajikSignature.registerChainAnchor(file, anchor, options?)`](#majiksignatureregisterchainanchorfile-anchor-options)
      - [`MajikSignature.getChainAnchors(file, options?)`](#majiksignaturegetchainanchorsfile-options)
    - [File Versioning API](#file-versioning-api)
      - [`MajikSignature.signFile(file, key, options?)` — versioning-relevant options](#majiksignaturesignfilefile-key-options--versioning-relevant-options)
      - [`MajikSignature.verifyFileChain(file, options?)`](#majiksignatureverifyfilechainfile-options)
      - [`MajikSignature.verifyFileRevisions(finalFile, revisions, options?)`](#majiksignatureverifyfilerevisionsfinalfile-revisions-options)
      - [`MajikSignature.verifyCommitment(signature, publicKeys, now?)`](#majiksignatureverifycommitmentsignature-publickeys-now)
    - [Image Stamping (Experimental)](#image-stamping-experimental)
    - [Serialization](#serialization)
      - [`signature.toJSON()` / `MajikSignature.fromJSON(json)`](#signaturetojson--majiksignaturefromjsonjson)
      - [`signature.serialize()` / `MajikSignature.deserialize(base64)`](#signatureserialize--majiksignaturedeserializebase64)
      - [`envelope.toJSON()` / `MajikSignatureEnvelope.fromJSON(json)`](#envelopetojson--majiksignatureenvelopefromjsonjson)
      - [`envelope.serialize()` / `MajikSignatureEnvelope.deserialize(base64)`](#envelopeserialize--majiksignatureenvelopedeserializebase64)
      - [`envelope.toMJKSIG()` / `MajikSignatureEnvelope.fromMJKSIG(input)`](#envelopetomjksig--majiksignatureenvelopefrommjksiginput)
      - [`signature.toCBOR()` / `MajikSignature.fromCBOR(bytes)`](#signaturetocbor--majiksignaturefromcborbytes)
      - [`envelope.toCBOR()` / `MajikSignatureEnvelope.fromCBOR(bytes)`](#envelopetocbor--majiksignatureenvelopefromcborbytes)
  - [Supported File Formats](#supported-file-formats)
  - [Signature \& Envelope Structure](#signature--envelope-structure)
    - [Payload Size Comparison](#payload-size-comparison)
    - [Why can CBOR be smaller?](#why-can-cbor-be-smaller)
    - [When should you use CBOR?](#when-should-you-use-cbor)
  - [Binary Container Formats (MJKSIG / MJKSMAP)](#binary-container-formats-mjksig--mjksmap)
    - [Usage](#usage)
  - [Error Handling](#error-handling)
  - [Security Considerations](#security-considerations)
    - [What is Guaranteed](#what-is-guaranteed)
    - [What is Your Responsibility](#what-is-your-responsibility)
    - [What NOT to Do](#what-not-to-do)
    - [What TO Do](#what-to-do)
  - [The Majikah Ecosystem](#the-majikah-ecosystem)
  - [Related Projects](#related-projects)
    - [Majik Key](#majik-key)
    - [Majik Message](#majik-message)
  - [Contributing](#contributing)
  - [License](#license)
  - [Author](#author)
  - [Contact](#contact)


---

## Why Majik Signature

Most "digital signature" libraries only sign raw bytes and leave you to figure out storage, transport, and file compatibility yourself. Majik Signature is built to be dropped into a real application:

- **Hybrid post-quantum by default** — every signature is Ed25519 + ML-DSA-87, not an opt-in extra.
- **Signatures live inside the file, or travel detached** — embed directly into the file's native format, or produce a portable envelope as JSON, Base64, raw CBOR bytes, or a versioned `.mjksig` binary container. Legacy JSON representations remain supported for backward compatibility.
- **Multi-party signing is a first-class concept** — not bolted on. Allowlists, sealing, issuer semantics, and chronological order verification are part of the core envelope model.
- **Batch-aware** — sign or verify an entire folder or zip's contents against a single manifest (`.mjksmap`) instead of tracking one signature file per asset.
- **Deterministic by design** — canonical payload construction is deterministic for the same signer and signed metadata (including timestamp and optional policy fields) (see [Signature & Envelope Structure](#signature--envelope-structure)).
- **TypeScript-first API** — core workflows use JavaScript/TypeScript dependencies and Web-standard binary APIs; no native add-on is required for the core signing path. `cbor-x` may use optional platform-specific acceleration when available. The CLI runs on Node.js 22.12+.

---

## Security Architecture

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

Every Majik Signature is produced by **two independent signing algorithms** over the same canonical payload:

- **Ed25519** — classical elliptic curve signature (128-bit security, 64-byte signature)
- **ML-DSA-87 (FIPS-204)** — post-quantum lattice-based signature (NIST Category 5, ~4627-byte signature)

Verification requires **both** to pass. This means:
- A classical attacker breaking Ed25519 still cannot forge the ML-DSA-87 signature.
- A quantum attacker breaking ML-DSA-87 still cannot forge the Ed25519 signature.
- No single algorithmic break is sufficient to forge a valid signature.

### 2. Canonical Payload Binding

Both signatures cover a **domain-separated canonical payload**:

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

This binding means a valid signature cannot be reused on different content, transferred to a different signer, replayed with a modified timestamp, or forged without both private keys.

**Serialization compatibility note:** CBOR is used for encoding and transporting signature and envelope data; it does **not** replace or redefine the canonical payload used by the signing algorithms. The canonical signing payload remains domain-separated using `majik-signature-v1:` and the established canonical JSON representation. Container versions describe the serialization of the stored envelope, not a change to the underlying signing algorithms or signature schema. This separation allows the SDK to adopt CBOR while retaining verification compatibility with existing signatures.


### 3. Content-Agnostic Hashing

Content is never embedded in the envelope — only its SHA-256 hash is signed. Hashing remains linear in the number of input bytes. Once the SHA-256 digest is available, the hybrid signature operation works on that fixed-size digest, so its cryptographic cost does not grow with the original file size. Use the streaming APIs to bound memory while hashing large inputs.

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

`signFile()`'s `priorSignedFile` option handles this: pass the file as it was received (carrying the prior signer's envelope), and the library verifies that prior envelope is genuinely valid before extending it with a new `FileVersion` revision entry, cryptographically bound via `versionChainHash` — see [File Versioning & Multi-Sig Revisions](#file-versioning--multi-sig-revisions).

### 7. Trusted Timestamps (TSA)

A `MajikSignature` can optionally carry a `MajikTimestamp` signed by a timestamp authority over the `majikah-tsa-v-1:` canonical payload, which binds a digest, nonce, and TSA timestamp. Legacy/content-scoped tokens attest to the document `contentHash`; signature-scoped tokens use `buildTSARequestPayload("signature")` to attest to the specific unsigned signer record, including its keys and signed metadata. The TSA token is itself a hybrid Majik Signature. When TSA provenance matters, pass an independently trusted TSA public-key bundle to `addTSA()` and `verifyTSA()`; verification against the token's embedded key alone proves internal consistency, not authoritative TSA identity. TSA timestamps can support *attested* [signing-order verification](#verifying-signing-order).

### 8. Chain Anchoring

A sealed envelope's seal hash can be committed to an external blockchain (handled by a companion product, e.g. `majik-notary`) and the resulting confirmed anchor registered back into the envelope via `MajikChainAnchor` records. The SDK does not talk to any chain itself — it only builds the canonical memo to anchor (`buildChainAnchorMemo()`) and embeds/reads already-confirmed anchors. Anchoring requires the envelope to already be sealed.

---

## Overview

### What is a Majik Signature?

A Majik Signature is cryptographic evidence that a specific content digest was signed by the private keys corresponding to a specific **Majik Key**. It combines Ed25519 with the NIST-standardized post-quantum ML-DSA-87 algorithm. This hybrid design is intended to retain forgery resistance if one algorithm is weakened, provided the other remains secure; it cannot guarantee security against every future cryptanalytic advance.

Verification is fully **public** — anyone with the signer's public keys can verify. No private key is ever needed for verification.

### Use Cases

- **Content Provenance** — prove that music, art, a document, or a dataset was produced by a specific identity.
- **File Integrity** — detect any tampering or modification to distributed files.
- **API Payload Signing** — sign JSON requests/responses for non-repudiation.
- **Document Authentication** — certify contracts, legal records, or invoices, with support for multiple independent signers, chronological approval order, and a final seal.
- **Media Certification** — stamp audio, video, or image files as authentic originals, with the signature embedded directly in the file.
- **Software Distribution** — sign release artifacts to prove they come from the original author.
- **Identity-Bound Messaging** — bind signed content to a verifiable identity across the Majikah ecosystem.
- **Batch Asset Signing** — sign every file in a folder, project export, or zip archive against a single manifest, resilient to files being renamed or relocated afterward.
- **Approval Workflows** — verify not just *who* signed a contract, but that they signed it in the *required order* (e.g. legal before finance, requester before approver).

---

## Features

### Security & Post-Quantum Readiness

- **Hybrid signatures** — Ed25519 (classical) + ML-DSA-87 (post-quantum, FIPS-204, Category 5); both must verify
- **Tamper detection** — SHA-256 content hash is bound inside the signed payload; any byte change invalidates both signatures
- **Domain separation** — distinct prefixes for signing (`majik-signature-v1:`), sealing (`majik-seal-v1:`), TSA payloads (`majikah-tsa-v-1:`), signature-scoped TSA digests (`majik-signature-attestation-v1:`), SignRoom context hashes (`majik-signature-session-context-v1:`), and chain anchoring (`majik-notary-v-1:`) separate protocol purposes
- **Signer & timestamp binding** — both are part of the signed payload; neither can be altered or transferred after signing
- **No private key for verification** — pure public-key verification, safe to run anywhere

### Multi-Party Signing

- **Multi-signature envelopes** — any number of independent signers on one file, modeled by the immutable `MajikSignatureEnvelope` class
- **Signing allowlists** — restrict who may sign, enforced before any cryptographic operation
- **Cryptographically committed allowlists** — tampering with the allowlist invalidates the issuer's signature
- **Sealing** — the issuer can permanently lock an envelope against further signatures
- **Chronological order verification** — verify that signers signed in a required sequence, with TSA-attested timestamps preferred over self-reported ones, and a strict mode to reject unexpected extra signers
- **Status queries** — `getSignatories()`, `getIssuer()`, `getEnvelopeInfo()`, `canSign()` for building signing-status UI without manually walking the envelope

### Detached Signing & Batch Workflows

[![Static Badge](https://img.shields.io/badge/IANA-vnd.majikah.mjksig-green?style=for-the-badge)](https://www.iana.org/assignments/media-types/application/vnd.majikah.mjksig) [![Static Badge](https://img.shields.io/badge/IANA-vnd.majikah.mjksmap-green?style=for-the-badge)](https://www.iana.org/assignments/media-types/application/vnd.majikah.mjksmap)

- **Detached envelopes** — sign a file and receive the envelope separately, for external verification pipelines where payload and signature travel independently
- **Self-describing binary containers** — `.mjksig` for a single detached envelope, `.mjksmap` for a manifest covering an entire batch, each with magic bytes, a version header, and a length-prefixed payload
- **Batch signing** — sign every file in a folder or zip in one call, packaged as one `.mjksmap` manifest or as separate `.mjksig` files per asset
- **Relocation-tolerant batch verification** — a file renamed or moved after signing is still found and verified by content hash, not just by its original path
- **Per-file batch verification reporting** — `verified` / `invalid` / `tampered` / `not_in_map` status per file, plus a one-glance summary

### Content Format Support

- **Plain text, JSON, binary** — `Uint8Array` or `string`
- **PDF** — signature appended as a spec-compliant binary trailer after the file's `%%EOF`
- **PNG** — embedded in an `iTXt` metadata chunk
- **WAV** — embedded in a RIFF `LIST INFO` chunk
- **MP3** — embedded in an ID3v2 `TXXX` frame
- **MP4, MOV, M4A, M4V** — embedded in the `moov/udta` box, custom `majk` box type
- **DOCX, XLSX, PPTX, ODT, ODS, ODP** — embedded as a dedicated entry inside the ZIP container
- **MKV, WebM** — embedded via a custom Matroska metadata tag
- **JPEG, FLAC** — native format metadata, same round-trip guarantees as other handlers
- **HTML, Markdown, JSON, plain text, source code** — embedded as an appended, format-appropriate metadata block
- **Any other format** — universal binary trailer: `[original bytes][version-marked embedded-envelope payload][8-byte length][8-byte magic]`. New writes use the embedded CBOR codec; legacy JSON payloads remain supported when reading existing files.

See [Supported File Formats](#supported-file-formats) for the full handler table.

### Developer Experience

- **First-class TypeScript support** — full type definitions for every interface and class
- **Simple core API** — `sign()` / `verify()` for bytes and strings; `signFile()` / `verifyFile()` for embedded files; `signFileDetached()` / `verifyFileDetached()` for detached workflows
- **One-liner file signing** — `MajikSignature.signFile(blob, key)` signs and embeds in a single call
- **Format auto-detection** — MIME type and magic-byte sniffing, no manual format hints required in most cases
- **Idempotent re-signing** — safely re-sign or re-embed any file without accumulating stacked or orphaned envelopes
- **Immutable envelope model** — `MajikSignatureEnvelope` and `MajikSignatureMap` are both immutable; every mutation returns a new instance
- **Typed error hierarchy** — precise, catchable error classes instead of generic exceptions
- **Modern JavaScript runtimes** — the core APIs use standard byte/binary and Web APIs. Automated CI validates Node.js 22 and 24; browser, Tauri, Deno, and Bun integrations should be tested in their target host. No native binding is required for the core API; CBOR acceleration packages may be used optionally when available.

### Serialization & Portability

- **JSON serialization** — `toJSON()` / `fromJSON()` remain supported for signatures and envelopes, including legacy envelope shapes.
- **Base64 serialization** — `serialize()` / `deserialize()` remain available for the SDK's existing Base64 transport format.
- **CBOR serialization** — `toCBOR()` / `fromCBOR()` provide binary CBOR serialization for signatures and envelopes.
- **File-embedded envelopes** — newly written embedded envelopes use a version-marked, Base64-wrapped CBOR payload through the existing file-format handlers. Legacy JSON-encoded embedded envelopes remain readable.
- **Versioned `.mjksig` containers** — new containers use version 2 with CBOR; version 1 JSON containers remain supported for backward compatibility.
- **CBOR `.mjksmap` manifests** — new batch containers use version 2 and store SHA-256 hashes, public keys, signatures, and other binary envelope fields as raw CBOR byte strings; version 1 JSON manifests remain readable.
- **Self-contained envelopes** — envelopes carry the signer's public keys so verification can run without a separate key registry.
- **Portable binary containers** — `.mjksig` and `.mjksmap` support detached-envelope and batch-manifest storage as standalone files.

---

## Installation

```bash
npm install @majikah/majik-signature

# Optional: add this only when your application imports Majik Key directly
npm install @majikah/majik-key
```

The core API targets modern JavaScript runtimes that provide the standard binary and Web APIs used by the selected feature. The CLI is Node.js-only and requires Node.js 22.12 or newer. The CI matrix validates Node.js 22 and 24.

---

## Command-Line Interface

### `mjksig` — Sign, Verify, Seal, Inspect

Majik Signature includes a Node.js CLI for working with signed files and folders directly from your terminal. The CLI requires Node.js `>=22.12.0` and exposes the `mjksig` executable.

The CLI uses the algorithm-agile V2 protocol by default for signing, verification, and sealing. Use `--v1` only when you deliberately need the legacy V1 path; `--v2` remains available as an explicit selector. The default V2 signature profile is Ed25519 + ML-DSA-87, and V2 signing supports registered signature-algorithm and content-hash selection.

The `mjksig` CLI supports:

* Embedded and detached file signing
* Embedded and detached folder signing
* MJKSMAP folder manifests, verification, and co-signing
* Multi-signer allowlists and envelope sealing
* Signing-permission checks and read-only envelope inspection
* Machine-readable `--json` output and batch failure reporting
* Interactive and non-interactive signing-key passphrases
* Majik Key JSON backups (PNG restore is not supported by the npm CLI)

### Run with `npx`

No global installation is required. Pin the package version for reproducible use (the repository package version is `2.0.1`):

```bash
npx --yes @majikah/majik-signature@2.0.1 --help
npx --yes @majikah/majik-signature@2.0.1 sign report.pdf --key alice.json
npx --yes @majikah/majik-signature@2.0.1 verify report.pdf --key alice.json
```

Or install globally and use the `mjksig` command directly:

```bash
npm install --global @majikah/majik-signature
mjksig --help
mjksig --version
```

Signing-key passphrases can be supplied interactively or through `MAJIK_KEY_PASSPHRASE` for non-interactive automation. Use your CI provider's secret store rather than hard-coding a passphrase.

### CLI Documentation

For command syntax, options, V1/V2 behavior, key handling, output paths, TSA-token constraints, exit codes, and automation examples, see [CLI_README.md](./CLI_README.md).

[![CLIREADME](https://img.shields.io/badge/Read_the_CLI_Documentation_Here-EA7F05?style=for-the-badge&logoColor=ea7f05)](./CLI_README.md)


---

## Quick Start

### Signing Raw Content

```typescript
import { MajikKey } from '@majikah/majik-key';
import { MajikSignature, CONTENT_TYPES } from '@majikah/majik-signature';

// Step 1 — create and unlock a MajikKey
const mnemonic = MajikKey.generateMnemonic();
const key = await MajikKey.create(mnemonic, 'my-passphrase', 'My Signing Key');

// Step 2 — sign content
const document = 'This is the original content of my document.';
const signature = await MajikSignature.sign(document, key, {
  contentType: CONTENT_TYPES.TEXT,
});

console.log('Signer ID:', signature.signerId);
console.log('Content Hash:', signature.contentHash);
console.log('Timestamp:', signature.timestamp);

// Step 3 — serialize for storage or transport
const serialized = signature.serialize(); // base64 string

// Step 4 — verify (no private key needed)
const publicKeys = MajikSignature.publicKeysFromMajikKey(key);
const result = MajikSignature.verify(document, signature, publicKeys);
console.log('Valid:', result.valid);

// Shorthand — verify directly against a MajikKey (works even if locked)
const result2 = MajikSignature.verifyWithKey(document, signature, key);
```

---

### File Embedding

```typescript
import { MajikSignature } from '@majikah/majik-signature';

// Sign a file and embed the signature into it
const { blob: signedBlob } = await MajikSignature.signFile(file, key);
// signedBlob is the same format as file — PDF stays PDF, WAV stays WAV, etc.

// Verify — returns one VerificationResult PER SIGNER
const results = await MajikSignature.verifyFile(signedBlob, key);
const allValid = results.every((r) => r.valid);
console.log('All signatures valid:', allValid);
console.log('Signed by:', results.map((r) => r.signerId));

// Check if a file is signed, without verifying
const signed = await MajikSignature.isSigned(file);

// Extract embedded signatures as typed instances — always an array
const sigs = await MajikSignature.extractFrom(signedBlob);
for (const sig of sigs) {
  console.log(sig.signerId, sig.timestamp, sig.contentHash);
}

// Get the original clean file back (signature removed)
const originalBlob = await MajikSignature.stripFrom(signedBlob);
```

> **Note:** `verifyFile()` and `extractFrom()` return **arrays**, not single values — a file may carry more than one signature. Legacy single-signature files still return a one-item array, so existing call sites that only read `results[0]` continue to work.

---

### Detached Signing

Use detached signing when the signature envelope needs to travel independently of the file — for example, storing envelopes in a database while files sit in blob storage, or verification pipelines that never touch the original file storage layer.

```typescript
import { MajikSignature } from '@majikah/majik-signature';

// Sign — returns the clean file bytes AND the envelope, separately
const { blob, envelope, signature } = await MajikSignature.signFileDetached(file, aliceKey);

// The envelope can be stored/transported however you like:
const envelopeJson = envelope.toJSON();
const envelopeB64 = envelope.serialize();
const envelopeBinary = envelope.toMJKSIG(); // a portable .mjksig Blob

// Verify later, against the same clean file bytes + the detached envelope
const results = await MajikSignature.verifyFileDetached(blob, envelope, aliceKey);
console.log('Valid:', results.every((r) => r.valid));

// Multiple signers can be added to the same detached envelope before it's ever embedded
const { envelope: envelope2 } = await MajikSignature.signFileDetached(blob, bobKey, {
  existingEnvelope: envelope, // continue from Alice's envelope
});
```

You can attach a Trusted Timestamp to a detached signature in the same call:

```typescript
const { envelope, signature } = await MajikSignature.signFileDetached(file, aliceKey, {
  tsa: myTsaTimestamp,
});
console.log(signature.hasTSA); // true
```

---

### Multi-Signature Files & Allowlists

```typescript
import { MajikSignature } from '@majikah/majik-signature';

// Alice signs first and restricts who else may sign
const { blob: step1 } = await MajikSignature.signFile(file, aliceKey, {
  expectedSigners: [
    MajikSignature.expectedSignerFromKey(aliceKey),
    MajikSignature.expectedSignerFromKey(bobKey),
  ],
});

// Bob signs — allowed, he's on the allowlist
const { blob: step2 } = await MajikSignature.signFile(step1, bobKey);

// Someone not on the allowlist — rejected before any crypto runs
try {
  await MajikSignature.signFile(step2, eveKey);
} catch (err) {
  // MajikSignatureAllowlistError
}

// Check status without signing
const { permitted, reason } = await MajikSignature.canSign(step2, eveKey);

// Inspect who has signed and who is still pending
const { signed, pending } = await MajikSignature.getSignatories(step2);
console.log('Pending:', pending.map((s) => s.signerId));
```

---

### Sealing an Envelope

Only the issuer (the signer who established the allowlist) can seal a file, and only once every intended signer's status is where you want it to be.

```typescript
import { MajikSignature } from '@majikah/majik-signature';

// Alice (the issuer) seals the file — no further signatures accepted after this
const { blob: sealed, sealInfo } = await MajikSignature.seal(step2, aliceKey);
console.log('Sealed at:', sealInfo.sealTimestamp);

// Anyone can verify the seal itself (structural — not the individual signatures)
const sealResult = await MajikSignature.verifySeal(sealed);
console.log('Seal valid:', sealResult.valid, 'sealed by:', sealResult.sealedBy);

// Still verify the underlying cryptographic signatures separately
const sigResults = await MajikSignature.verifyFile(sealed, aliceKey);
```

---

### Trusted Timestamps (TSA)

TSA support works at the signature-object level, independent of file embedding. A TSA server signs a canonical payload binding either the document digest (legacy/content scope) or the canonical unsigned signer record (signature scope) to a nonce and TSA timestamp; you attach the resulting `MajikTimestamp` to your own signature.

```typescript
import { MajikSignature } from '@majikah/majik-signature';

// Client side — build the request payload from an existing signature
const signature = await MajikSignature.sign(document, key);
// Choose "signature" to bind this TSA token to the complete signer record.
const tsaRequest = signature.buildTSARequestPayload("signature");

// Send tsaRequest to your TSA server, receive back a MajikTimestamp...
// (server side, using a TSA-controlled MajikKey)
const timestamp = await MajikSignature.signTSA(
  tsaRequest,
  tsaKey,
  { id: 'tsa.majikah.solutions', signerFingerprint: tsaKey.fingerprint },
);

// Client pins the TSA to an independently trusted key before attaching it
const trustedTsaPublicKeys = MajikSignature.publicKeysFromMajikKey(tsaKey);
signature.addTSA(timestamp, trustedTsaPublicKeys); // checks token/digest and expected TSA fingerprint

console.log('Has TSA:', signature.hasTSA);
console.log('TSA still valid:', signature.verifyTSA().valid);
```

#### Timestamp protocol documentation

[![Static Badge](https://img.shields.io/badge/IETF_DRAFT-MajikTimestamp-orange?style=for-the-badge)](https://www.ietf.org/archive/id/draft-fabian-majiktimestamp-00.html)

MajikTimestamp has its own versioned, Majik-native timestamp-attestation format. Its V1 and V2 data models, canonical payloads, verification model, policy boundaries, and standards-interoperability notes are documented separately:

- [TSA_SPEC.md](./TSA_SPEC.md) — MajikTimestamp protocol specification.
- [TSA_POLICY.md](./TSA_POLICY.md) — public operational trust-policy baseline and current assurance gaps.
- [TSA_INTEROPERABILITY.md](./TSA_INTEROPERABILITY.md) — relationship to RFC 3161, RFC 5035, and RFC 5816.
- [TSA_IETF_SUBMISSION.md](./TSA_IETF_SUBMISSION.md) — preparation checklist for a possible RFC Editor Independent Submission.
- [TSA_TEST_VECTORS.md](./TSA_TEST_VECTORS.md) — canonical-preimage fixtures and future vector requirements.

The native MajikTimestamp format is **not** an RFC 3161 token and does not claim RFC 3161/RFC 5816 conformance. Optional interoperability can be implemented separately.

---

### Batch Signing a Folder

Sign every file in a folder, project export, or zip's contents in one call, packaged as a single manifest.

```typescript
import { MajikSignature } from '@majikah/majik-signature';

const result = await MajikSignature.signBatchDetached(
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


const results = await MajikSignature.verifyFilesFromMjksMap(
  map,
  extractedFiles, // { path, blob }[]
  publicKeys,
);

const summary = MajikSignature.summarizeBatchVerification(results);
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
const result = await MajikSignature.verifyFileOrder(signedBlob, [bobKey, daveKey]);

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
const strictResult = await MajikSignature.verifyFileOrder(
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
const { permitted, reason } = await MajikSignature.canAnchor(sealedBlob);

// 2. Build the canonical memo to submit on-chain (elsewhere, e.g. via majik-notary)
const memo = MajikSignature.buildChainAnchorMemo(sealInfo.sealHash);

// 3. Once the external chain integration confirms the transaction, register the anchor
const blob = await MajikSignature.registerChainAnchor(sealedBlob, confirmedAnchor);

// 4. Read anchors back later
const anchors = await MajikSignature.getChainAnchors(blob);
```

---

### File Versioning & Multi-Sig Revisions

Use this when signing also means visually stamping the file (drawn signatures, watermark overlays) — so each signer's turn changes the bytes, not just adds a detached signature.

```typescript
import { MajikSignature } from '@majikah/majik-signature';

// Issuer signs first — same as a normal first signature.
const { blob: signedV1 } = await MajikSignature.signFile(originalFile, aliceKey, {
  expectedSigners: [
    MajikSignature.expectedSignerFromKey(aliceKey),
    MajikSignature.expectedSignerFromKey(bobKey),
  ],
});

// Bob visually stamps the file (application-specific), THEN signs — passing
// priorSignedFile so the new revision correctly chains onto Alice's.
const stampedByBob = await applyVisualStamp(signedV1, bobKey);
const { blob: signedV2 } = await MajikSignature.signFile(stampedByBob, bobKey, {
  priorSignedFile: signedV1,
  message: 'Approved pending final review',
});

// Tier 1 — self-contained verification, no archived revisions needed.
// Proves every signer's commitment is genuine and the chain hasn't been
// rewritten, using only the final file.
const chainResult = await MajikSignature.verifyFileChain(signedV2);
console.log('Chain valid:', chainResult.chainValid);
console.log('Latest signer valid:', chainResult.latest.valid);

// Tier 2 — archive-assisted, full proof against retained revision bytes.
// Accepts Blob, File, Uint8Array, or ArrayBuffer for each prior revision.
const revisionResult = await MajikSignature.verifyFileRevisions(
  signedV2,
  [originalFile, signedV1],
);
console.log('All revisions valid:', revisionResult.allValid);
console.log('Complete set supplied:', revisionResult.isCompleteSet);
```


---

## Current v2 API reference

The package-root `MajikSignature` facade is the recommended entry point for new integrations. Its unsuffixed signing and file operations use protocol v2. The explicit `MajikSignature.v1` handler remains available for legacy workflows, and `MajikSignature.v2` exposes the current handler directly.

### Core operations

| API | Purpose |
| --- | --- |
| `MajikSignature.sign(content, key, options?)` | Create a v2 signature record for bytes or UTF-8 text using an unlocked `MajikKey`. |
| `MajikSignature.signStream(source, key, options?)` | Sign a supported byte stream without buffering the complete source. |
| `MajikSignature.verify(content, signature, expectedSigner, options?)` | Verify a v2 record against an application-supplied `ExpectedSignerV2`. |
| `MajikSignature.verifyStream(source, signature, expectedSigner, options?)` | Verify streamed content against a v2 record and trusted signer key set. |
| `MajikSignature.signFile(file, key, options?)` | Sign and embed a v2 envelope into a supported file format. |
| `MajikSignature.signFileDetached(file, key, options?)` | Return a clean file and a detached v2 envelope / `.mjksig` representation. |
| `MajikSignature.verifyFile(file, options?)` | Extract and verify the file's embedded envelope using the configured expected signers. |
| `MajikSignature.verifyFileDetached(file, envelope, options?)` | Verify file bytes against a separately supplied v2 envelope. |
| `MajikSignature.sealFile(file, sealedBy, options?)` | Add a v2 envelope integrity seal; this is not a replacement for verifying signer signatures. |
| `MajikSignature.signTSA(request, key, tsa, options?)` | Create a v2 timestamp token for a TSA service using its signing key. |
| `MajikSignature.signSessionFile(file, key, options)` | Create a detached, session-context-bound participant signature. |
| `MajikSignature.verifySessionFile(file, envelope, options)` | Verify session context, signer keys, policy, revision-chain, seal, and configured TSA requirements. |

A `MajikKey` must be unlocked for signing. Verification does not require private-key material. For v2, pass the complete expected signer key set as `ExpectedSignerV2`; do not treat public keys copied from an untrusted envelope as a trust source.

The root `verify()` and `verifyStream()` methods dispatch from the record's explicit schema version. Their v2 overloads accept `ExpectedSignerV2`; their legacy v1 overloads accept `MajikSignerPublicKeys`. The v1 overload of `verify()` retains its synchronous result, while v2 verification is asynchronous. Unsupported or missing versions are rejected, and a failed v2 verification is never retried as v1.

### Streaming inputs

The `StreamingByteSource` type accepts `Uint8Array`, `ArrayBuffer`, `Blob`, `ReadableStream<Uint8Array>`, and `AsyncIterable<Uint8Array>`. Streaming options let callers control chunk size, the one-shot threshold, maximum accepted bytes, declared total length, cancellation, and progress reporting. `maxBytes` is an upper bound; `totalBytes` asserts the complete source length. These options are distinct and should be selected according to the application's workload and trust boundary.

### Versioned models and utilities

The root export exposes `MajikSignatureEnvelopeV2`, `MajikSignatureMapV2`, `MajikSignatureRecordV2`, and their public data types. The facade also provides `MajikSignature.Envelope`, `MajikSignature.Map`, and `MajikSignature.Session` convenience references.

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
| `@majikah/majik-signature` | Stable root facade, public types, v1/v2 models, and low-level primitives. |
| `@majikah/majik-signature/v1` | Explicit legacy v1 protocol API. |
| `@majikah/majik-signature/v2` | Explicit current v2 protocol API. |
| `@majikah/majik-signature/utils` | Migration, artifact inspection, and MJKSMAP builder helpers. |
| `@majikah/majik-signature/cbor` | Low-level CBOR serialization helpers. |
| `@majikah/majik-signature/protocol-handler` | Generic, version-aware protocol handler contract types. |
| `@majikah/majik-signature/envelope-handler` | Generic versioned envelope handler contract types. |
| `@majikah/majik-signature/cli` | Command-line entry point. |
| `@majikah/majik-signature/experimental` and `/experimental/stamp` | Experimental APIs; not covered by the stable protocol contract. |

The package requires Node.js **22.12.0 or later**. Browser-facing consumers should use the supported browser APIs and bundler configuration for their target runtime.

---

## Legacy v1 API reference

The detailed API section below describes the legacy v1 class surface retained
for migration. In package 2.0.1, new integrations should use the root v2-default
facade shown above, or explicitly import the `/v2` entry point. For exact
method and return-type changes, see [MIGRATION_V2.md](./MIGRATION_V2.md).


### Content Signing (bytes/strings)

#### `MajikSignature.sign(content, key, options?)`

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

#### `MajikSignature.verify(content, signature, publicKeys)`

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

#### `MajikSignature.verifyWithKey(content, signature, key)`
Convenience wrapper — verifies directly against a `MajikKey` instance. Works even if the key is locked, since only public keys are needed.

#### `MajikSignature.publicKeysFromMajikKey(key)`
Extracts `{ signerId, edPublicKey, mlDsaPublicKey }` from a `MajikKey` for use with `verify()`. Works on locked keys.

#### `signature.extractPublicKeys()` *(instance method)*
Extracts `{ signerId, edPublicKey, mlDsaPublicKey }` **from the signature envelope itself**, rather than from a `MajikKey`. Useful when you only have a serialized signature and need its embedded public keys — for example, to independently verify a TSA token via `verifyTSA()`. Validates key lengths before returning.

> ⚠️ Keys extracted this way are **self-asserted by the envelope** — always cross-check the returned `signerId` against a trusted source before relying on the result. See [Security Considerations](#security-considerations).

#### `signature.validate()` / `signature.isValid()`
`validate()` re-runs structural validation on the signature's own JSON shape and throws on failure; `isValid()` is the non-throwing boolean wrapper. Useful as a cheap sanity check after deserializing from untrusted storage, before running full cryptographic verification.

#### `MajikSignature.fromJSON(json)` / `MajikSignature.deserialize(base64)`
Reconstruct a `MajikSignature` instance from stored JSON or a base64 string.

---

### File Embedding API

These methods sign or verify files with the signature envelope embedded directly in the file. Format is auto-detected from magic bytes and MIME type.

#### `MajikSignature.signFile(file, key, options?)`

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

#### `MajikSignature.verifyFile(file, keyOrPublicKeys, options?)`

Verify every signature embedded in a file. Accepts a `MajikKey` or raw `MajikSignerPublicKeys`.

- `options?.expectedSignerId?: string` — verify only one specific signer
- `options?.mimeType?: string`

**Returns:** `Promise<VerificationResult[]>` — one result per signer in the envelope; legacy single-sig files return a one-item array.

---

#### `signature.embedIn(file, options?)` *(instance method)*
Embed an already-computed `MajikSignature` into a file. The signature must have been created from the file's original bytes *before* embedding — use `signFile()` if you want signing and embedding together in one step.

**Returns:** `Promise<Blob>`

#### `MajikSignature.extractFrom(file, options?)`
Extract every embedded signature as typed `MajikSignature` instances.

**Returns:** `Promise<MajikSignature[]>` — empty array if the file has no envelope.

#### `MajikSignature.stripFrom(file, options?)`
Return a clean copy of the file with the embedded envelope removed — exactly the bytes that were originally signed.

**Returns:** `Promise<Blob>`

#### `MajikSignature.isSigned(file, options?)`
Structural presence check — does the file contain an envelope at all? Does not verify. Use as a fast guard before calling `verifyFile()`.

**Returns:** `Promise<boolean>`

---

### Detached Signing & MajikSignatureEnvelope API

#### `MajikSignature.signFileDetached(file, key, options?)`

Sign a file and return the resulting envelope **detached** — the returned `blob` is the clean, stripped file; the envelope travels separately.

- `options?.existingEnvelope?: MajikSignatureEnvelope | MajikSignatureEnvelopeJSON | Uint8Array | Blob` — continue signing an envelope that started out-of-band (any of: an instance, its JSON shape, raw `.mjksig` bytes, or a `.mjksig` Blob)
- `options?.expectedSigners?: ExpectedSigner[]` — same allowlist-establishing semantics as `signFile()`
- `options?.tsa?: MajikTimestamp` — attach a Trusted Timestamp to this signer's entry before it's added to the envelope

**Returns:** `Promise<{ blob: Blob; envelope: MajikSignatureEnvelope; signature: MajikSignature; handler: string; mimeType: string }>`

#### `MajikSignature.verifyFileDetached(file, envelope, keyOrPublicKeys, options?)`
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

#### `MajikSignature.expectedSignerFromKey(key)`
Builds an `ExpectedSigner` entry (`{ signerId, edPublicKey, mlDsaPublicKey }`) from a `MajikKey`, for use in `signFile()`'s / `signFileDetached()`'s `expectedSigners` option. The key does not need to be unlocked.

#### `MajikSignature.getAllowlist(file, options?)`
**Returns:** `Promise<ExpectedSigner[] | null>` — `null` for open-signing or unsigned files.

#### `MajikSignature.canSign(file, key, options?)`
Checks whether a key is permitted to add a signature — accounts for seal status and full three-field allowlist membership (`signerId` + both public keys).

**Returns:** `Promise<{ permitted: boolean; reason?: string }>`

#### `MajikSignature.getSignatories(file, options?, filter?)`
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

#### `MajikSignature.getIssuer(file, options?)`
Returns the signatory who established the allowlist (or, for open-signing files, the first signer). **Returns:** `Promise<SignatoryInfo | null>`

#### `MajikSignature.getEnvelopeInfo(file, options?)`
One call, full picture — `isMultiSig`, `isSealed`, `issuer`, `signatories`, `allowlist`, `signatureCount`, and `sealInfo` when sealed. Built for rendering a signing-status UI without multiple round trips.

**Returns:** `Promise<EnvelopeInfo | null>`

#### `MajikSignature.isMultiSig(file, options?)`
`true` only when the file has a **restricted** multi-sig envelope (an allowlist with more than one expected signer). `false` for unsigned, open-signing, or single-signer files.

---

### Sealing API

#### `MajikSignature.seal(file, key, options?)`
Only the issuer may seal, and only once. Computes a SHA3-512 hash over all current signatories plus a seal timestamp — this is a hash-based integrity lock, not a new cryptographic signature.

**Returns:** `Promise<{ blob: Blob; sealInfo: SealInfo; handler: string; mimeType: string }>`

#### `MajikSignature.verifySeal(file, options?)`
Recomputes and compares the seal hash. Does **not** verify individual signer signatures — call `verifyFile()` for that.

**Returns:** `Promise<SealVerificationResult>`

#### `MajikSignature.getSealInfo(file, options?)`
**Returns:** `Promise<SealInfo | null>` — `{ sealHash, sealTimestamp, sealedBy }`, without performing verification.

#### `MajikSignature.isSealed(file, options?)`
Structural check only. **Returns:** `Promise<boolean>`

---

### Trusted Timestamps API

#### `signature.buildTSARequestPayload()`
Builds a `MajikTSARequest` from an existing signature. The default `content` scope retains legacy behavior; the `signature` scope hashes the canonical unsigned signer record, including both hybrid signatures and signed metadata, while excluding the TSA property itself.

#### `MajikSignature.signTSA(request, key, tsa, options?)`
**Server-side.** Signs a TSA payload and returns a complete `MajikTimestamp`, including a server-generated nonce and timestamp.

#### `signature.addTSA(timestamp)`
Attaches and validates a `MajikTimestamp` on an existing signature instance. Signature-scoped timestamps are checked against the canonical unsigned signature record. When supplied, `trustedTsaPublicKeys` validates the attestation against the authoritative TSA signer identity and both public keys. A TSA, once attached, cannot be replaced.

#### `signature.verifyTSA()`
Re-verifies the attached TSA's digest and hybrid signature. Supply `MajikSignature.publicKeysFromMajikKey(trustedTsaKey)` to pin verification to the authoritative TSA public keys.

#### `signature.hasTSA`
`boolean` getter.

---

### SignRoom Session-Bound Signing

SignRoom can bind each participant to a session ID, a server-issued one-time challenge ID, and an immutable policy hash. For detached document workflows, prefer the session-aware file APIs below: they build the context commitment internally and preserve the normal detached envelope and revision-chain behavior.

#### `MajikSignature.signSessionFile(file, key, options)`

Sign one detached document for a SignRoom participant. A session context is required; the method computes its canonical commitment and includes it in both the Ed25519 and ML-DSA-87 signing payloads.

```ts
const sessionContext = {
  sessionId,
  challengeId,
  policyHash, // base64 SHA-256 digest of the immutable session policy
};

const signed = await MajikSignature.signSessionFile(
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
const next = await MajikSignature.signSessionFile(stampedDocument, participantKey, {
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

#### `MajikSignature.verifySessionFile(file, envelope, options)`

Verify the detached document and every participant's session-bound signature. Verification fails closed unless callers supply both the authoritative session context and trusted signing public keys for every signer. The maps are keyed by signer fingerprint because each participant has a distinct one-time challenge.

```ts
const verification = await MajikSignature.verifySessionFile(
  documentBlob,
  sidecar, // .mjksig Blob, envelope JSON, or MajikSignatureEnvelope
  {
    expectedSessionContexts: {
      [issuerKey.fingerprint]: issuerSessionContext,
      [participantKey.fingerprint]: participantSessionContext,
    },
    expectedSignerPublicKeys: {
      [issuerKey.fingerprint]: MajikSignature.publicKeysFromMajikKey(issuerKey),
      [participantKey.fingerprint]: MajikSignature.publicKeysFromMajikKey(participantKey),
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

#### `MajikSignature.verifyDigest(hash, signature, publicKeys, options?)`

For digest-only workflows where the application has independently established the trusted document hash, `verifyDigest()` remains available. For detached file verification, prefer `verifySessionFile()` because it can recompute the digest from the supplied document bytes and verify all participants in the envelope.

Signature-scoped TSA digests are domain-separated and exclude the TSA field to avoid circular hashing. In SignRoom, the API should verify the participant signature first, generate the TSA token server-side, verify it against the trusted TSA public keys, attach it, and persist the timestamped envelope. TSA issuance and billing policy belong to the application service, not this library.

### Batch Signing & MajikSignatureMap API

#### `MajikSignature.signBatchDetached(files, key, options?)`

Sign a batch of files (e.g. a folder or zip's contents) as detached envelopes.

- `files: { path: string; blob: Blob }[]` — every path must be unique within the batch
- `options?.mode?: "map" | "separate"` — `"map"` (default) produces one `MajikSignatureMap` covering the whole batch; `"separate"` produces one `.mjksig` Blob per file
- `options?.continueOnError?: boolean` — default `false` (abort the whole batch on the first failure); set `true` to collect failures per-file and continue

**Returns:**
```typescript
| { mode: "map"; map: MajikSignatureMap; mapBlob: Blob; failures: BatchSignFailure[] }
| { mode: "separate"; signatures: { path: string; blob: Blob }[]; failures: BatchSignFailure[] }
```

#### `MajikSignature.signBatchDetachedStream(files, key, options?)`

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

#### `MajikSignature.verifyFilesFromMjksMap(map, files, publicKeys, options?)`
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

#### `MajikSignature.verifyFilesFromMjksMapStream(map, files, publicKeys, options?)`

Verify files against a MJKSMAP manifest using one streaming pass per file.

- `files: { path: string; source: StreamingByteSource; totalBytes?: number }[]`
- Preserves the existing path-first resolution rules: a path match with a different digest is `tampered`; a missing path can resolve by digest as `relocated`.
- Validates every selected envelope signature against the streamed SHA-256 digest.
- `options?.expectedSignerId`, `options?.requireAllPresent`, and `options?.now` have the same meaning as buffered batch verification.
- `options?.streaming` sets the shared chunk and memory-limit policy; `options?.onProgress` reports per-file byte progress.

**Returns:** `Promise<FileVerifyResult[]>`.

#### `MajikSignature.verifyFilesFromMjksMapWithKey(map, files, key, options?)`
Convenience overload — resolves public keys from a `MajikKey` instead of requiring `MajikSignerPublicKeys` directly.

#### `MajikSignature.summarizeBatchVerification(results)`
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

#### `MajikSignature.verifyFileOrder(file, expectedOrder, options?)`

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

#### `MajikSignature.verifyFileDetachedOrder(file, envelope, expectedOrder, options?)`
Same semantics as `verifyFileOrder()`, against a detached envelope (instance, JSON, `.mjksig` bytes, or Blob).

#### `MajikSignature.normalizeExpectedOrder(expectedOrder)`
Normalizes a mixed array of `MajikKey` instances and/or `ExpectedSigner` objects into a plain `ExpectedSigner[]`. Exposed standalone in case you want to build and cache the normalized order ahead of time, without immediately verifying.

> Order comparisons only run between signers who **both** signed and **both** produced a valid signature — an invalid signature's timestamp isn't trustworthy, so it's excluded from the ordering check but still reported via `invalidSigners`. Order verification checks the relative sequence of your `expectedOrder` list; in non-strict mode it does not detect an unlisted signer signing *between* two expected signers — use `strict: true` if the presence of any signer outside your expected set must itself be treated as a failure.

---

### Chain Anchoring API (Experimental)

> ⚠️ **These APIs are explicitly marked experimental in source and are not yet API-stable.** Expect breaking changes across minor versions.

#### `MajikSignature.canAnchor(file, options?)`
Checks whether a file is eligible for chain anchoring (requires the envelope to be sealed).

**Returns:** `Promise<{ permitted: boolean; reason?: string }>`

#### `MajikSignature.buildChainAnchorMemo(sealHash)`
Builds the canonical, domain-separated memo string (`"majik-notary-v-1:" + sealHash`) intended to be submitted on-chain by an external integration layer. Does not talk to any chain itself.

#### `MajikSignature.registerChainAnchor(file, anchor, options?)`
Embeds an **already-confirmed** `MajikChainAnchor` into the file's envelope. The caller is responsible for submitting and confirming the transaction beforehand (e.g. via a separate chain-integration product). Upserts by `anchor.id`, so retried registration doesn't produce duplicates.

**Returns:** `Promise<Blob>`

#### `MajikSignature.getChainAnchors(file, options?)`
**Returns:** `Promise<MajikChainAnchor[]>` — empty array if none, or if the file has no envelope.

---

### File Versioning API

#### `MajikSignature.signFile(file, key, options?)` — versioning-relevant options
- `options?.priorSignedFile?: Blob` — the file as received, before this signer's own visual change. Presence of this option is what makes the call a **revision** (2nd signer+) rather than a fresh signature: the prior file's embedded envelope is fully self-verified (commitment check, per §2.4 of the MJKSIG spec) before being extended.
- `options?.message?: string` — optional human-readable note stored on this revision's `FileVersion` entry.

Throws `MajikSignatureError` if `priorSignedFile` has no embedded envelope, or if any existing signature in it fails verification.

#### `MajikSignature.verifyFileChain(file, options?)`
Self-contained (Tier 1) verification — no archived revisions required. Verifies the most recent signer fully against the file's current bytes, and every earlier signer via commitment-only verification (`verifyCommitment()`, recomputed from stored fields) plus a recomputed `versionChainHash` check against the current `fileVersions`.

**Returns:** `Promise<FileChainVerification>`
```typescript
{
  latest: VerificationResult;
  history: RevisionCommitmentResult[]; // VerificationResult & { commitmentOnly: true }
  chainValid: boolean;
}
```

#### `MajikSignature.verifyFileRevisions(finalFile, revisions, options?)`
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

#### `MajikSignature.verifyCommitment(signature, publicKeys, now?)`
Verifies a signature's cryptographic commitment (Ed25519 + ML-DSA-87 over the recomputed canonical payload, plus expiry) **without requiring the original content bytes**. Used internally by `verifyFileChain()` for every signer but the latest; exposed directly for callers building their own chain-inspection tooling.

**Returns:** `RevisionCommitmentResult` — a `VerificationResult` with `commitmentOnly: true`.

---

### Image Stamping (Experimental)

> ⚠️ **These APIs are explicitly marked experimental in source and are not yet API-stable.** Expect breaking changes across minor versions.

`MajikSignature.stampImage()`, `verifyStamp()`, `inspectStamp()`, and `isStamped()` implement compression-resistant signature embedding directly into image pixel/frequency data (as opposed to metadata), intended for cases where metadata may be stripped by re-compression. Consult the source directly before depending on this surface in production.

---

### Serialization

#### `signature.toJSON()` / `MajikSignature.fromJSON(json)`
Full round-trip to/from the `MajikSignatureJSON` shape.

#### `signature.serialize()` / `MajikSignature.deserialize(base64)`
Compact base64 transport format — useful for HTTP headers or database columns.

#### `envelope.toJSON()` / `MajikSignatureEnvelope.fromJSON(json)`
Full round-trip to/from the `MultiSigEnvelope` shape, including transparent promotion of legacy bare single-sig JSON.

#### `envelope.serialize()` / `MajikSignatureEnvelope.deserialize(base64)`
Base64 transport for a full multi-sig envelope.

#### `envelope.toMJKSIG()` / `MajikSignatureEnvelope.fromMJKSIG(input)`
Self-describing binary container for a detached envelope — see [Binary Container Formats](#binary-container-formats-mjksig--mjksmap).



```typescript
const signature = await MajikSignature.sign(content, key);

const json = signature.toJSON();
await db.signatures.insert({ id: docId, sig: json });

const b64 = signature.serialize();
res.setHeader('X-Majik-Signature', b64);

const restored = MajikSignature.fromJSON(json);
const restoredFromB64 = MajikSignature.deserialize(b64);
```


#### `signature.toCBOR()` / `MajikSignature.fromCBOR(bytes)`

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
const signature = await MajikSignature.sign(content, key);
const signatureCbor = signature.toCBOR();

const restoredSignature =
  MajikSignature.fromCBOR(signatureCbor);

// Envelope serialization
const { envelope } = await MajikSignature.signFileDetached(file, key);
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

A single signer's envelope (`MajikSignatureJSON`):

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

## The Majikah Ecosystem

This repository contains the **TypeScript SDK**, not the standalone desktop/web application or Majikah's hosted services. Separate products in the ecosystem may use this SDK as one of their cryptographic components. Their application features, account entitlements, online services, and quotas are outside this package and are documented by the respective products.

- **[Majik Signature](https://majikah.solutions/products/majik-signature)** — standalone desktop/web application built on the SDK.
- **Majik Buwiz** — invoicing and financial-management product in the Majikah ecosystem.
- **[Majik Message](https://message.majikah.solutions)** — messaging product in the Majikah ecosystem.
- **Majik Universal ID** — identity and credential product in the Majikah ecosystem.

## Related Projects

### [Majik Key](https://www.npmjs.com/package/@majikah/majik-key)
Seed phrase/key-management library — installed automatically as a runtime dependency. Install it directly only when your application imports Majik Key itself.

### [Majik Message](https://message.majikah.solutions)
Secure messaging platform using Majik Keys and Majik Signatures for identity-bound communication.

---

## Contributing

If you want to contribute or help extend support to more platforms or file formats, reach out via email. All contributions are welcome!

---

## License

[Apache-2.0](LICENSE) — free for personal and commercial use.

---

## Author

Developed by **Josef Elijah Fabian (Zelijah)** | [Majikah Solutions OPC](https://majikah.solutions/about)

**Developer**: [Josef Elijah Fabian](https://github.com/jedlsf)
**GitHub**: [https://github.com/Majikah](https://github.com/Majikah)
**Project Repository**: [https://github.com/Majikah/majik-signature](https://github.com/Majikah/majik-signature)

---

## Contact

- **Business Email**: [business@majikah.solutions](mailto:business@majikah.solutions)
- **Official Website**: [https://www.thezelijah.world](https://www.thezelijah.world)
- **Majikah Ecosystem**: [https://majikah.solutions](https://majikah.solutions)
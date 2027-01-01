# Majik Signature

[![Developed by Zelijah](https://img.shields.io/badge/Developed%20by-Zelijah-red?logo=github&logoColor=white&style=for-the-badge)](https://thezelijah.world) ![GitHub Sponsors](https://img.shields.io/github/sponsors/jedlsf?style=for-the-badge&label=Sponsors&link=https%3A%2F%2Fgithub.com%2Fsponsors%2Fjedlsf)

![npm](https://img.shields.io/npm/v/@majikah/majik-signature) ![npm downloads](https://img.shields.io/npm/dm/@majikah/majik-signature) [![Socket Badge](https://badge.socket.dev/npm/package/@majikah/majik-signature)](https://badge.socket.dev/npm/package/@majikah/majik-signature) [![License](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](https://opensource.org/licenses/Apache-2.0) ![TypeScript](https://img.shields.io/badge/TypeScript-Ready-blue)

[![IANA MJKSIG](https://img.shields.io/badge/IANA-vnd.majikah.mjksig-green?style=for-the-badge)](https://www.iana.org/assignments/media-types/application/vnd.majikah.mjksig) [![IANA MJKSMAP](https://img.shields.io/badge/IANA-vnd.majikah.mjksmap-green?style=for-the-badge)](https://www.iana.org/assignments/media-types/application/vnd.majikah.mjksmap)

**Majik Signature** is an algorithm-agile TypeScript SDK for signing and verifying content. Its V3 protocol combines classical **Ed25519** with post-quantum **ML-DSA-87 (FIPS 204)** by default, while allowing applications to select other registered signature algorithms. V1 and V2 remain available for historical artifacts and compatibility; V3 adds separately versioned SDK protocols for MJKSMAP, batch signing, SignRoom, timestamp attestations, revision chains, signing-order attestations, and authenticated external-chain anchor requests.

Sign raw content or streams, embed signatures into supported file formats, or keep them in portable detached envelopes. V3 provides issuer-bound co-signing, policy commitments, participant-authenticated seals, request-bound timestamp tokens, caller-controlled algorithm lifecycle policy, authenticated MJKSMAP manifests, batch signing, context-bound SignRoom sessions, revision chains, signing-order attestations, and seal-bound anchor requests. The explicit V2 handler continues to read and write historical V2 formats without reinterpreting them as V3.

[![Click here for the full API reference](https://img.shields.io/badge/Click_here_for_the_full_API_reference-EA7F05?style=for-the-badge)](./API_REFERENCE.md)

[![Majik Signature](https://github.com/user-attachments/assets/8b5df018-b42a-465c-919a-c72e3663a11f)](https://majikah.solutions/products/majik-signature)



---

## Overview

The package-root `MajikSignature` facade uses **V3 by default** for new raw records, single-file signing and verification, authenticated seals, TSA issuance, SignRoom file workflows, and MJKSMAP/batch signing and verification. The root `Map`, `Batch`, and `Session` properties retain the original V3 class references; explicit `MapV2`, `BatchV2`, `SessionV2`, `MajikSignature.v2`, and `...V2` root APIs retain historical V2 classes and workflows. The implementation registry separately exposes normalized named-input workflow adapters under each descriptor's `capabilities` property. The V2 handler preserves V2 MJKSMAP, batch, SignRoom, TSA-token, archive revision/order, and chain-anchor formats; V1/V2 timestamp tokens remain available through their matching legacy protocol handlers. Record parsing and verification dispatch from the declared version (V1, V2, or V3) and never retry a failed verification as another protocol. V1 and V2 payload bytes and seal semantics remain unchanged.

The versioned implementation contracts and V1/V2/V3 registry are documented in [Versioned implementation contracts](./docs/architecture/versioned-implementation-contracts.md). The public contracts and registry are also available through the `@majikah/majik-signature/implementations` and `@majikah/majik-signature/implementations/contracts` package subpaths.

| Capability | What it provides |
| --- | --- |
| **Content signing** | Sign UTF-8 text, binary data, or supported streams. |
| **File signing** | Embed envelopes into supported formats or produce detached signatures. |
| **Multi-party workflows** | V3 policy-bound co-signing, participant-authenticated seals, context-bound SignRoom, and signed signing-order attestations; V2 historical workflows remain available. |
| **Batch workflows** | V3 authenticated MJKSMAP and batch SDK APIs; V2 folder/CLI workflows and historical manifests remain supported. |
| **Crypto agility** | Ed25519 + ML-DSA-87 by default, with registered signature and hash algorithms available to V3 and V2 workflows. |
| **Portable formats** | JSON, Base64, and CBOR representations; V2/V3 `.mjksig` and V2/V3 `.mjksmap` containers use CBOR transport while legacy V1 JSON containers remain readable. |


### Supported signature algorithms

V3 and V2 let an application select one or more signature algorithms for a signer. All selected algorithms sign the same versioned payload, and verification checks every signature in the record. A record does not silently drop an algorithm or fall back to another one.

The registry in this release has 29 standalone signing algorithms. The expanded set includes the classical algorithms introduced by Majik Key 1.6.0. Majik Signature also exposes raw-byte primitives for dependent standards packages without taking a dependency on X.509 or PAdES. You can combine these standalone algorithms in one signer profile when the supplied Majik Key contains every corresponding private key. The three RFC 10073 algorithm-level composites are documented in the canonical IETF workspace; each is selected as one composite algorithm, not as two standalone component algorithms. The V2 format allows up to 32 unique algorithm entries per signer record; that is a defensive format limit, not a claim that 32 implementations are currently available. The complete set currently implemented by this SDK is:

| Majik Key ID | Algorithm | Standard / lineage | Status |
| --- | --- | --- | --- |
| classic:ed25519 | Ed25519 | RFC 8032 | Stable |
| classic:ed448 | Ed448 | RFC 8032 / RFC 8410 | Stable |
| classic:ecdsa-p256 | ECDSA P-256 | FIPS 186-5 / RFC 5480 | Stable |
| classic:ecdsa-p384 | ECDSA P-384 | FIPS 186-5 / RFC 5480 | Stable |
| classic:ecdsa-p521 | ECDSA P-521 | FIPS 186-5 / RFC 5480 | Stable |
| classic:ecdsa-secp256k1 | ECDSA secp256k1 | SEC 2 | Experimental |
| classic:ecdsa-brainpool-p256r1 | ECDSA brainpoolP256r1 | RFC 5639 | Experimental |
| classic:ecdsa-brainpool-p384r1 | ECDSA brainpoolP384r1 | RFC 5639 | Experimental |
| classic:ecdsa-brainpool-p512r1 | ECDSA brainpoolP512r1 | RFC 5639 | Experimental |
| classic:rsa-2048 | RSA-2048 | RFC 8017 | Experimental |
| classic:rsa-3072 | RSA-3072 | RFC 8017 | Experimental |
| classic:rsa-4096 | RSA-4096 | RFC 8017 | Experimental |
| pq:ml-dsa-44 | ML-DSA-44 | FIPS 204 | Stable |
| pq:ml-dsa-65 | ML-DSA-65 | FIPS 204 | Stable |
| pq:ml-dsa-87 | ML-DSA-87 | FIPS 204 | Stable |
| pq:slh-dsa-sha2-128s | SLH-DSA-SHA2-128s | FIPS 205 | Stable |
| pq:slh-dsa-sha2-128f | SLH-DSA-SHA2-128f | FIPS 205 | Stable |
| pq:slh-dsa-sha2-192s | SLH-DSA-SHA2-192s | FIPS 205 | Stable |
| pq:slh-dsa-sha2-192f | SLH-DSA-SHA2-192f | FIPS 205 | Stable |
| pq:slh-dsa-sha2-256s | SLH-DSA-SHA2-256s | FIPS 205 | Stable |
| pq:slh-dsa-sha2-256f | SLH-DSA-SHA2-256f | FIPS 205 | Stable |
| pq:slh-dsa-shake-128s | SLH-DSA-SHAKE-128s | FIPS 205 | Stable |
| pq:slh-dsa-shake-128f | SLH-DSA-SHAKE-128f | FIPS 205 | Stable |
| pq:slh-dsa-shake-192s | SLH-DSA-SHAKE-192s | FIPS 205 | Stable |
| pq:slh-dsa-shake-192f | SLH-DSA-SHAKE-192f | FIPS 205 | Stable |
| pq:slh-dsa-shake-256s | SLH-DSA-SHAKE-256s | FIPS 205 | Stable |
| pq:slh-dsa-shake-256f | SLH-DSA-SHAKE-256f | FIPS 205 | Stable |
| pq:falcon-512 | Falcon-512 (padded Round 3) | NIST PQC Round 3; not FIPS 206 | Experimental |
| pq:falcon-1024 | Falcon-1024 (padded Round 3) | NIST PQC Round 3; not FIPS 206 | Experimental |

Falcon entries use the existing padded NIST PQC Round 3 Falcon implementation. They are experimental and are not FN-DSA / FIPS 206. Reserved or unsupported identifiers such as FN-DSA and LMS are not currently usable signing algorithms. Key-encapsulation algorithms such as ML-KEM are not signature algorithms and are not part of this table.


The namespaced `classic:x448` KeyId is a key-agreement key, not a signature algorithm; it is intentionally unavailable from the signature registry. RSA, secp256k1, and Brainpool retain their experimental registry status. RSA key generation in Majik Key uses JavaScript BigInt and is not constant-time or FIPS 140 validated.

### Raw-byte primitives for standards integrations

`MajikSignature.signBytes()` and `MajikSignature.verifyBytes()` expose one-algorithm raw message signing and verification without creating an MJKSIG record. They are intended for dependent packages such as MajikX509 and MajikPAdES. `publicKeyFromMajikKey()` returns a detached public-key copy. ECDSA helpers convert the internal fixed-width `r || s` signature to and from DER for X.509/CMS interoperability.

Certificate/CSR and PDF/PAdES workflows remain in their respective dependent packages. See [Format integration architecture](./docs/format-integration.md) for the dependency graph and practical examples.

### Algorithm-level composite signatures

Majik Signature includes RFC 10073 composite handlers as distinct algorithm IDs. The canonical standards guide contains the registered profiles, message construction, key/signature layouts, MajikPAdES integration, and independent reference vectors: [RFC 10073 composite handler guide](./docs/ietf/composite-ml-dsa-65-ed25519.md).

**Your Majik Key determines which combinations you can use.** Every selected algorithm needs its corresponding private key in the supplied Majik Key, and the key must be unlocked. A new Majik Key always includes Ed25519 and ML-DSA-87; the other signing keys are optional. For an imported account, the available algorithms are the keypairs that were included when it was created or restored. Check with `key.hasKeys(algorithms)` before signing. Add missing keypairs with Majik Key's `addKeys()` workflow when you have the original recovery phrase and account passphrase.

The default signature profile is **Hybrid Standard** (Ed25519 + ML-DSA-87). Four recommended presets are exported: Hybrid Standard, Hybrid Light (Ed25519 + ML-DSA-44), PQ Hybrid Compact (ML-DSA-87 + SLH-DSA-SHA2-128s), and Maximum PQ (ML-DSA-87 + SLH-DSA-SHAKE-256s). These are conveniences, not restrictions: select any non-empty, unique combination supported by both this SDK and the supplied key.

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

const signature = await MajikSignature.sign("The exact content", key, {
  algorithms,
});

const trustedSigner = MajikSignature.expectedSignerFromKey(key, algorithms);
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


Verification is public-key-only; it does not require a private key. For V2 and V3 verification, supply the expected signer's public-key set from a source your application trusts. Public keys embedded in an envelope are not, by themselves, proof of signer identity.

## Installation

```bash
npm install @majikah/majik-signature

# Add this directly only if your application imports Majik Key.
npm install @majikah/majik-key
```

The SDK uses standard JavaScript binary and Web APIs for its core workflows. The package declares Node.js `>=22.12.0`; the `mjksig` CLI requires Node.js 22.12 or newer.

## Quick Start

The root facade uses V3. This example creates a key, signs content, and verifies it against an expected signer key set.

```typescript
import { MajikKey } from "@majikah/majik-key";
import { MajikSignature } from "@majikah/majik-signature";

// Create and unlock a signing key.
// Store real recovery phrases and passphrases securely; do not hard-code them.
const mnemonic = await MajikKey.generateMnemonic();
const key = await MajikKey.create(mnemonic, "<your-passphrase>", "Example key");

const content = "This is the original content.";
const signature = await MajikSignature.sign(content, key);

// Build the trusted signer descriptor from the key's public keys.
const expectedSigner = MajikSignature.expectedSignerFromKey(key);
const result = await MajikSignature.verify(content, signature, expectedSigner);

if (!result.valid) {
  throw new Error(result.reason ?? "Signature verification failed");
}
```

### Sign and verify a file

```typescript
const { blob: signedFile } = await MajikSignature.signFile(file, key);

const verification = await MajikSignature.verifyFile(signedFile, {
  expectedSigners: [expectedSigner],
});

// Supplying expectedSigners makes the caller's public-key set the trust
// source; verification fails if the signature does not match it.
console.log("Valid:", verification.valid);

For workflows that require an authenticated signing sequence, use the V3
signing-order attestation together with the original content bytes and
caller-trusted descriptors for every participant. Envelope array order alone
is not proof of who signed first. See the [V3 protocol specification](./docs/V3_PROTOCOL_SPEC.md).
```

### Detached signing

Use detached signing when the envelope should be stored or transported separately from the file.

```typescript
const { blob, envelope } = await MajikSignature.signFileDetached(file, key);

const detachedVerification = await MajikSignature.verifyFileDetached(
  blob,
  envelope,
  { expectedSigners: [expectedSigner] },
);

console.log("Valid:", detachedVerification.valid);
```

### V3 TSA, SignRoom, and batch workflows

The root facade uses V3 for these operations. A V2 artifact should be handled through `MajikSignature.v2` or its explicit root `...V2` compatibility method.

```typescript
// Issue a V3 timestamp for an existing V3 signature record.
const request = signature.buildTSARequestPayload("signature");
const timestamp = await MajikSignature.signTSA(request, tsaKey, {
  id: "tsa.example",
  signerFingerprint: tsaKey.fingerprint,
});

// Sign a file with participant-specific SignRoom context (detached).
const sessionContext = {
  version: 3 as const,
  sessionId: "session-123",
  challengeId: "participant-challenge-456",
  policyHash: sessionPolicyHash.toJSON(),
};
const sessionResult = await MajikSignature.signSessionFile(file, key, {
  context: sessionContext,
});
const sessionVerification = await MajikSignature.verifySessionFile(
  file,
  sessionResult.envelope,
  {
    expectedSessionContexts: { [key.fingerprint]: sessionContext },
    expectedSigners: [expectedSigner],
    requireTrustedSigners: true,
  },
);

// Buffered V3 batch: each file gets a detached envelope and the set gets
// an issuer-authenticated MJKSMAP manifest.
const batch = await MajikSignature.signBatchDetached(
  [{ path: "contracts/contract.pdf", file }],
  key,
);
const batchVerification = await MajikSignature.verifyFilesFromMjksMap(
  batch.manifest,
  [{ path: "contracts/contract.pdf", file }],
  { expectedSigners: [expectedSigner], requireTrustedSigners: true },
);
```

For streamed batches, `signBatchDetachedStream()` and `verifyFilesFromMjksMapStream()` consume one-shot sources. Supply exact unsigned bytes; stream workflows do not perform format-aware embedded-metadata stripping.

For session-bound file signing, request-bound V3 timestamp issuance, authenticated buffered/streaming batch workflows, serialization, and explicit V1/V2 compatibility methods, see the [full API reference](./API_REFERENCE.md).

## Command-Line Interface

The `mjksig` executable signs and verifies files and folders, creates and verifies MJKSMAP manifests, seals envelopes, checks signing permissions, and inspects signature metadata.

```bash
# Run without a global install
npx --yes @majikah/majik-signature@latest --help
npx --yes @majikah/majik-signature@latest sign ./report.pdf --key ./alice.json
npx --yes @majikah/majik-signature@latest verify ./report.pdf

# Or install globally
npm install --global @majikah/majik-signature
mjksig --help
```

The CLI uses V3 by default for single-file signing, verification, authenticated sealing, and V3 timestamp request/attachment. V3 MJKSMAP, batch, SignRoom, revision-chain, signing-order, and anchor capabilities are SDK APIs; dedicated CLI commands for those V3 workflows are not included in 3.0.0. The CLI continues to route folder/MJKSMAP/batch, SignRoom, legacy V2 TSA-token input, and signing-order operations through `--v2`; `--v1` is reserved for legacy V1 workflows. See [CLI_README.md](./CLI_README.md) for the exact command boundary.

[![Full CLI guide](https://img.shields.io/badge/Read_the_Full_CLI_Guide-EA7F05?style=for-the-badge)](./CLI_README.md)

## Documentation

The root retains the primary project entry points. Detailed guides, architecture notes, and standards material are organized under `docs/`; start with the [documentation index](./docs/INDEX.md).

- [V3 protocol specifications](./docs/V3_PROTOCOL_SPEC.md) — versioned V3 signature records, authenticated envelopes, MJKSMAP, SignRoom, revision chains, signing order, and chain-anchor workflows.
- [MJKSIG format](./MJKSIG_SPEC.md) — signature-record transport and historical container framing.
- [MJKSMAP format](./MJKSMAP_SPEC.md) — batch-manifest transport, logical schema, lookup, and verification semantics.

| Document | Covers |
| --- | --- |
| [Installation and developer guide](./docs/INSTALLATION_GUIDE.md) | Copy-ready Node.js and TypeScript setup, key preparation and persistence, signing, verification, file workflows, and CLI use. |
| [API reference](./API_REFERENCE.md) | Complete V3, V2, and V1 API contracts, options, types, serialization, formats, and error semantics. |
| [CLI guide](./CLI_README.md) | Complete `mjksig` command reference, protocol routing, and automation guidance. |
| [Migration guide](./docs/MIGRATION_GUIDE.md) | V1/V2/V3 migration guidance and safe preservation of historical artifacts. |
| [Compatibility matrix](./docs/COMPATIBILITY_MATRIX.md) | V2 preservation, V3 compatibility boundaries, and release coverage. |
| [V3 protocol specification](./docs/V3_PROTOCOL_SPEC.md) | V3 deterministic payloads, policy commitments, authenticated seals, SignRoom, MJKSMAP, revisions, signing order, and anchors. |
| [Timestamp protocol](./docs/TSA_SPEC.md) | MajikTimestamp request, token, serialization, and verification model. |
| [Timestamp policy and test vectors](./docs/TSA_POLICY_AND_TEST_VECTORS.md) | Timestamp-service trust policy, assurance boundaries, and canonical test inputs. |
| [Trust and evidence preservation](./docs/TRUST_AND_EVIDENCE.md) | Caller-owned signer trust, lifecycle evaluation, trusted-time evidence, and long-term archival responsibilities. |
| [Security assurance](./docs/SECURITY_ASSURANCE.md) | Parser fuzzing, coverage thresholds, dependency auditing, SBOM artifacts, CodeQL, and release-publishing controls. |
| [Cryptographic agility notes](./docs/CRYPTO_AGILITY_V2.md) | Historical V2 algorithm and hash-agility design. |
| [Versioned implementation contracts](./docs/architecture/versioned-implementation-contracts.md) | Shared protocol contracts, implementation descriptors, and registry architecture. |
| [Format integration architecture](./docs/format-integration.md) | Integration boundaries with dependent file-format packages. |
| [IETF workspace](./docs/ietf/README.md) | RFC 10073 composite signatures, timestamp interoperability, standards references, and submission material. |
| [Repository instructions](./AGENTS.md) | Repository-specific instructions for maintainers and coding agents. |
| [Contributing](./CONTRIBUTING.md) | Development setup, contribution workflow, and pull-request expectations. |
| [Security policy](./SECURITY.md) | Security model, untrusted-input handling, key trust, and vulnerability reporting. |
| [Changelog](./CHANGELOG.md) | Release history and notable changes. |
| [Documentation index](./docs/INDEX.md) | Directory of developer guides, protocol specifications, architecture notes, and standards material. |

---

## The Majikah Ecosystem


[![Majik Signature](https://github.com/user-attachments/assets/b52e1732-d5a5-41ce-bcc7-a74555899b90)](https://majikah.solutions/products/majik-signature/download)

This repository contains the **TypeScript SDK**, not the standalone desktop/web application or Majikah's hosted services. Separate products in the ecosystem may use this SDK as one of their cryptographic components. Their application features, account entitlements, online services, and quotas are outside this package and are documented by the respective products.

- **[Majik Signature](https://majikah.solutions/products/majik-signature)** — standalone desktop/web application built on the SDK.
- **Majik Buwiz** — invoicing and financial-management product in the Majikah ecosystem.
- **[Majik Message](https://message.majikah.solutions)** — messaging product in the Majikah ecosystem.
- **Majik Universal ID** — identity and credential product in the Majikah ecosystem.

## Related Projects

### [Majik Signature for Rust](https://github.com/Majikah/majik-signature-rs)

[![Crates.io](https://img.shields.io/crates/v/majik-signature?logo=rust)](https://crates.io/crates/majik-signature) ![crates downloads](https://img.shields.io/crates/d/majik-signature?logo=rust&color=D34516&label=Downloads) [![Socket Badge](https://badge.socket.dev/cargo/package/majik-signature/1.6.0)](https://badge.socket.dev/cargo/package/majik-signature/1.6.0) [![Documentation](https://docs.rs/majik-signature/badge.svg)](https://docs.rs/majik-signature) [![License](https://img.shields.io/badge/License-Apache_2.0-D34516.svg)](./LICENSE.md) ![Rust](https://img.shields.io/badge/Rust-1.88%2B-D34516)

A Rust SDK for applications built with Rust. It is designed to stay aligned with the TypeScript SDK's protocol behavior and core signing and verification capabilities, while exposing an idiomatic Rust API. See the [Rust SDK README](https://github.com/Majikah/majik-signature-rs#readme) and [API reference](https://github.com/Majikah/majik-signature-rs/blob/master/API_REFERENCE.md).

### [Majik Key](https://www.npmjs.com/package/@majikah/majik-key)
Seed phrase/key-management library — installed automatically as a runtime dependency. Install it directly only when your application imports Majik Key itself.

### [Majik Message](https://message.majikah.solutions)
Secure messaging platform using Majik Keys and Majik Signatures for identity-bound communication.

---

## Contributing

Contributions are welcome. Start with [CONTRIBUTING.md](./CONTRIBUTING.md) for the development setup and pull-request process. Please report security vulnerabilities using the private process in [SECURITY.md](./SECURITY.md), not a public issue.

---

## License

[Apache-2.0](LICENSE) — free for personal and commercial use.

---

## Author

Developed by **Josef Elijah Fabian (Zelijah)** | [Majikah Solutions OPC](https://majikah.solutions/about)

- **Developer**: [Josef Elijah Fabian](https://github.com/jedlsf)
- **GitHub**: [https://github.com/Majikah](https://github.com/Majikah)
- **Project Repository**: [https://github.com/Majikah/majik-signature](https://github.com/Majikah/majik-signature)

---

## Contact

- **Business Email**: [business@majikah.solutions](mailto:business@majikah.solutions)
- **Official Website**: [https://www.thezelijah.world](https://www.thezelijah.world)
- **Majikah Ecosystem**: [https://majikah.solutions](https://majikah.solutions)

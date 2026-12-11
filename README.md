# Majik Signature

[![Developed by Zelijah](https://img.shields.io/badge/Developed%20by-Zelijah-red?logo=github&logoColor=white&style=for-the-badge)](https://thezelijah.world) ![GitHub Sponsors](https://img.shields.io/github/sponsors/jedlsf?style=for-the-badge&label=Sponsors&link=https%3A%2F%2Fgithub.com%2Fsponsors%2Fjedlsf)

![npm](https://img.shields.io/npm/v/@majikah/majik-signature) ![npm downloads](https://img.shields.io/npm/dm/@majikah/majik-signature) [![Socket Badge](https://badge.socket.dev/npm/package/@majikah/majik-signature/2.0.1)](https://badge.socket.dev/npm/package/@majikah/majik-signature) [![License](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](https://opensource.org/licenses/Apache-2.0) ![TypeScript](https://img.shields.io/badge/TypeScript-Ready-blue)

[![IANA MJKSIG](https://img.shields.io/badge/IANA-vnd.majikah.mjksig-green?style=for-the-badge)](https://www.iana.org/assignments/media-types/application/vnd.majikah.mjksig) [![IANA MJKSMAP](https://img.shields.io/badge/IANA-vnd.majikah.mjksmap-green?style=for-the-badge)](https://www.iana.org/assignments/media-types/application/vnd.majikah.mjksmap)

**Majik Signature** is an algorithm-agile TypeScript SDK for signing and verifying content. Its V2 protocol combines classical **Ed25519** with post-quantum **ML-DSA-87 (FIPS 204)** by default, while allowing applications to select other registered signature algorithms.

Sign raw content or streams, embed signatures into supported file formats, or keep them in portable detached envelopes. The SDK also provides multi-party signing, signer policies, envelope sealing, revision chains, batch manifests, and optional trusted-timestamp integration.

[![Click here for the full API reference](https://img.shields.io/badge/Click_here_for_the_full_API_reference-EA7F05?style=for-the-badge)](./API_REFERENCE.md)

<a href="https://majikah.solutions/products/majik-signature">
<img width="3840" height="2160" alt="MajikSignature_Store_Promo_v3Artboard-1" src="https://github.com/user-attachments/assets/8b5df018-b42a-465c-919a-c72e3663a11f" />
</a>

---

## Overview

The package-root `MajikSignature` facade uses **V2 for new signing operations**. Use `MajikSignature.v1` or the `/v1` package entry point only when a workflow explicitly needs legacy V1 behavior. Verification dispatches from the record's declared protocol version and never retries a failed V2 verification as V1.

| Capability | What it provides |
| --- | --- |
| **Content signing** | Sign UTF-8 text, binary data, or supported streams. |
| **File signing** | Embed envelopes into supported formats or produce detached signatures. |
| **Multi-party workflows** | Signer policies, allowlists, sealing, signing-order checks, and file revisions. |
| **Batch workflows** | Sign and verify folders with portable `.mjksmap` manifests, including content-hash lookup after relocation. |
| **Crypto agility** | Ed25519 + ML-DSA-87 by default, with registered signature and hash algorithms available to V2 workflows. |
| **Portable formats** | JSON, Base64, and CBOR representations; V2 `.mjksig` and `.mjksmap` containers use CBOR while legacy V1 JSON containers remain readable. |

Verification is public-key-only; it does not require a private key. For V2 verification, supply the expected signer's public-key set from a source your application trusts. Public keys embedded in an envelope are not, by themselves, proof of signer identity.

## Installation

```bash
npm install @majikah/majik-signature

# Add this directly only if your application imports Majik Key.
npm install @majikah/majik-key
```

The SDK uses standard JavaScript binary and Web APIs for its core workflows. The package declares Node.js `>=22.12.0`; the `mjksig` CLI requires Node.js 22.12 or newer.

## Quick Start

The root facade uses V2. This example creates a key, signs content, and verifies it against an expected signer key set.

```typescript
import { MajikKey } from "@majikah/majik-key";
import { MajikSignature } from "@majikah/majik-signature";

// Create and unlock a signing key.
// Store real recovery phrases and passphrases securely; do not hard-code them.
const mnemonic = MajikKey.generateMnemonic();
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

console.log("Valid:", verification.valid);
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

For stream handling, multi-signer policies, session-bound signing, batch operations, timestamps, serialization, and legacy V1 methods, see the [full API reference](./API_REFERENCE.md).

## Command-Line Interface

The `mjksig` executable signs and verifies files and folders, creates and verifies MJKSMAP manifests, seals envelopes, checks signing permissions, and inspects signature metadata.

```bash
# Run without a global install
npx --yes @majikah/majik-signature@2.0.2 --help
npx --yes @majikah/majik-signature@2.0.2 sign ./report.pdf --key ./alice.json
npx --yes @majikah/majik-signature@2.0.2 verify ./report.pdf

# Or install globally
npm install --global @majikah/majik-signature
mjksig --help
```

The CLI uses V2 by default. Use `--v1` only when you intentionally need a legacy V1 workflow. For full command syntax, options, passphrase handling, JSON output, exit codes, TSA inputs, and CI recipes, see [CLI_README.md](./CLI_README.md).

[![Full CLI guide](https://img.shields.io/badge/Read_the_Full_CLI_Guide-EA7F05?style=for-the-badge)](./CLI_README.md)

## Documentation

| Document | Covers |
| --- | --- |
| [API_REFERENCE.md](./API_REFERENCE.md) | V2 and legacy V1 APIs, workflow examples, streaming, serialization, formats, and error semantics. |
| [CLI_README.md](./CLI_README.md) | Complete `mjksig` command reference and automation guidance. |
| [MIGRATION_V2.md](./MIGRATION_V2.md) | Moving from the legacy V1 API to the V2-default facade. |
| [V2_COMPATIBILITY_MATRIX.md](./V2_COMPATIBILITY_MATRIX.md) | Pre-2.0.0 feature preservation, V2 parity, and tracked remaining V2 work. |
| [SECURITY.md](./SECURITY.md) | Security model, untrusted-input handling, key trust, and vulnerability reporting. |
| [MJKSIG_SPEC.md](./MJKSIG_SPEC.md) | Detached signature envelope and `.mjksig` container specification. |
| [MJKSMAP_SPEC.md](./MJKSMAP_SPEC.md) | Batch manifest schema, binary format, lookup, and verification semantics. |
| [TSA_SPEC.md](./TSA_SPEC.md) | MajikTimestamp protocol, canonical payloads, and verification model. |
| [TSA_POLICY.md](./TSA_POLICY.md) | Timestamp service trust-policy baseline and assurance boundaries. |
| [TSA_INTEROPERABILITY.md](./TSA_INTEROPERABILITY.md) | Relationship to RFC 3161, RFC 5035, and RFC 5816. |
| [CHANGELOG.md](./CHANGELOG.md) | Release history and notable changes. |

---

## The Majikah Ecosystem


<a href="https://majikah.solutions/products/majik-signature/download">
<img width="3840" height="2160" alt="MajikSignature_Store_Promo_v3Artboard-10" src="https://github.com/user-attachments/assets/b52e1732-d5a5-41ce-bcc7-a74555899b90" />
</a>

This repository contains the **TypeScript SDK**, not the standalone desktop/web application or Majikah's hosted services. Separate products in the ecosystem may use this SDK as one of their cryptographic components. Their application features, account entitlements, online services, and quotas are outside this package and are documented by the respective products.

- **[Majik Signature](https://majikah.solutions/products/majik-signature)** — standalone desktop/web application built on the SDK.
- **Majik Buwiz** — invoicing and financial-management product in the Majikah ecosystem.
- **[Majik Message](https://message.majikah.solutions)** — messaging product in the Majikah ecosystem.
- **Majik Universal ID** — identity and credential product in the Majikah ecosystem.

## Related Projects

### [Majik Signature for Rust](https://github.com/Majikah/majik-signature-rs)

[![Crates.io](https://img.shields.io/crates/v/majik-signature?logo=rust)](https://crates.io/crates/majik-signature) ![Downloads](https://img.shields.io/crates/dv/majik-signature?label=Downloads) [![Socket Badge](https://badge.socket.dev/cargo/package/majik-signature/1.6.0)](https://badge.socket.dev/cargo/package/majik-signature/1.6.0) [![Documentation](https://docs.rs/majik-signature/badge.svg)](https://docs.rs/majik-signature) [![License](https://img.shields.io/badge/License-Apache_2.0-D34516.svg)](./LICENSE) ![Rust](https://img.shields.io/badge/Rust-1.88%2B-D34516)

A Rust SDK for applications built with Rust. It is designed to stay aligned with the TypeScript SDK's protocol behavior and core signing and verification capabilities, while exposing an idiomatic Rust API. See the [Rust SDK README](https://github.com/Majikah/majik-signature-rs#readme) and [API reference](https://github.com/Majikah/majik-signature-rs/blob/master/API_REFERENCE.md).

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

# Majik Signature

[![npm version](https://img.shields.io/npm/v/@majikah/majik-signature)](https://www.npmjs.com/package/@majikah/majik-signature)
[![npm downloads](https://img.shields.io/npm/dm/@majikah/majik-signature)](https://www.npmjs.com/package/@majikah/majik-signature)
[![License: Apache 2.0](https://img.shields.io/badge/License-Apache--2.0-blue.svg)](./LICENSE.md)
[![TypeScript](https://img.shields.io/badge/TypeScript-ready-blue.svg)](https://www.typescriptlang.org/)
[![IANA MJKSIG](https://img.shields.io/badge/IANA-MJKSIG-green.svg)](https://www.iana.org/assignments/media-types/application/vnd.majikah.mjksig)
[![IANA MJKSMAP](https://img.shields.io/badge/IANA-MJKSMAP-green.svg)](https://www.iana.org/assignments/media-types/application/vnd.majikah.mjksmap)

**Majik Signature** is a TypeScript SDK for signing content and verifying that it has not changed. It supports classical, post-quantum, and hybrid signature algorithms, with versioned formats designed to keep older signed records readable as the SDK evolves.

The package-root API uses **V3** for new signing and supported file workflows. V1 and V2 remain available through explicit compatibility APIs for existing records. The default hybrid signature profile combines **Ed25519** and **ML-DSA-87 (FIPS 204)**.

## What you can build

- **Sign data:** create verifiable signatures for text, binary content, and supported streams.
- **Sign files:** embed signatures in supported file formats or create detached signature files.
- **Verify safely:** verify signatures against public keys your application obtains from a trusted source.
- **Coordinate signers:** use issuer-authenticated policies, co-signing, quorum rules, and context-bound SignRoom sessions.
- **Sign batches:** create authenticated MJKSMAP manifests for collections of signed files.
- **Preserve history:** use versioned timestamp tokens, revision commitments, signing-order attestations, and external chain-anchor requests.
- **Choose algorithms:** use supported classical and post-quantum algorithms through explicit profiles and algorithm selection.

The SDK does not decide whether a public key belongs to a trusted person or organization. Your application supplies the expected signer keys or a caller-configured trust provider when verifying.

## Install

Requires Node.js **22.12.0 or newer**.

```bash
npm install @majikah/majik-signature @majikah/majik-key
```

Majik Key is installed as a runtime dependency. Install it directly when your application imports it, as in the example below.

## Quick start

This complete ESM example creates a key, signs a message, and verifies the result against the expected signer key set.

Save it as `example.mjs`:

```js
import { MajikKey } from "@majikah/majik-key";
import { MajikSignature } from "@majikah/majik-signature";

const passphrase = process.env.MAJIK_KEY_PASSPHRASE;
if (!passphrase) {
  throw new Error("Set MAJIK_KEY_PASSPHRASE before running this example.");
}

const recoveryPhrase = await MajikKey.generateMnemonic();
// Back up the phrase using a secure recovery process.
// Never commit it to source control or write it to application logs.
const key = await MajikKey.create(
  recoveryPhrase,
  passphrase,
  "Example signing key",
);

const message = "The exact content that will be signed.";
const signature = await MajikSignature.sign(message, key);

// For this local example, the key just created is the expected signer.
// For remote verification, resolve expected public keys independently.
const expectedSigner = MajikSignature.expectedSignerFromKey(key);
const result = await MajikSignature.verify(
  message,
  signature,
  expectedSigner,
);

if (!result.valid) {
  throw new Error(result.reason ?? "Signature verification failed.");
}

console.log("Signature is valid.");
```

Run it:

```bash
# PowerShell
$env:MAJIK_KEY_PASSPHRASE = "replace-with-a-strong-secret"
node example.mjs
```

The example creates a fresh key when it runs. In a real application, use Majik Key's documented import, storage, unlock, and recovery lifecycle to reuse the same protected key. Do not create a new signing identity for each document unless that is intentional.

## Sign and verify a file

```js
import { readFile, writeFile } from "node:fs/promises";

// Reuse an unlocked key and expectedSigner from your key-management layer.
const source = new Uint8Array(await readFile("./report.pdf"));
const { blob: signedBlob } = await MajikSignature.signFile(source, key);

await writeFile(
  "./report.signed.pdf",
  new Uint8Array(await signedBlob.arrayBuffer()),
);

const signedBytes = new Uint8Array(await readFile("./report.signed.pdf"));
const verification = await MajikSignature.verifyFile(signedBytes, {
  expectedSigners: [expectedSigner],
});

if (!verification.valid) {
  throw new Error(verification.reason ?? "File verification failed.");
}
```

For detached signatures, use `signFileDetached()` and `verifyFileDetached()`. The original file remains separate from the signature envelope. The full workflow, including sidecar storage, is in the [installation guide](./docs/INSTALLATION_GUIDE.md).

## Command-line use

The `mjksig` command is installed with the package:

```bash
npx @majikah/majik-signature --help
npx @majikah/majik-signature sign ./report.pdf --key ./alice.json
npx @majikah/majik-signature verify ./report.pdf
```

The CLI defaults to V3 for supported single-file signing, verification, authenticated sealing, and V3 timestamp request/attachment. Dedicated V3 commands for batch/MJKSMAP, SignRoom, revision-chain, signing-order, and anchor workflows are not included in 3.0.0; the CLI retains explicit V2 routes for the historical folder and batch workflows. See the [CLI guide](./CLI_README.md) for exact command coverage.

## Documentation

| Guide | What it covers |
| --- | --- |
| [Installation and developer guide](./docs/INSTALLATION_GUIDE.md) | Copy-ready setup, key creation, signing, verification, file workflows, and compatibility use. |
| [API reference](./API_REFERENCE.md) | Exported classes, methods, types, options, and result shapes. |
| [CLI guide](./CLI_README.md) | Commands, options, exit codes, and automation. |
| [Documentation index](./docs/README.md) | Complete map of guides, protocol specifications, and architecture notes. |
| [Migration guide](./docs/MIGRATION_GUIDE.md) | Moving existing V1/V2 integrations to the V3-default API. |
| [Compatibility matrix](./docs/COMPATIBILITY_MATRIX.md) | Historical V2 preservation and V3 compatibility boundaries. |
| [Security policy](./SECURITY.md) | Security model, limitations, and vulnerability reporting. |
| [Changelog](./CHANGELOG.md) | Version history and release notes. |

### Protocol specifications

- [MJKSIG specification](./MJKSIG_SPEC.md) — signature records and container framing.
- [MJKSMAP specification](./MJKSMAP_SPEC.md) — manifests and batch-file mapping, including logical schema V3.
- [V3 protocol guide](./docs/V3_PROTOCOL_SPEC.md) — authenticated envelopes, SignRoom, revision chains, signing order, and external anchors.
- [Timestamp protocol](./docs/TSA_SPEC.md) — timestamp requests, tokens, and verification.

## Security notes

- A signature proves that a particular key signed a particular byte sequence. It does not, by itself, prove who controls that key.
- Do not trust keys merely because they are included in an envelope. Verify using expected public keys or a trust provider obtained from an independent, authenticated source.
- Verification does not rewrite the original signed content. Preserve original bytes when long-term evidence matters.
- The SDK is not a certified cryptographic module, and its automated tests are not a substitute for an independent security audit.

Read [SECURITY.md](./SECURITY.md) before using the SDK to protect sensitive or legally significant records.

## Project and license

Majik Signature is part of the [Majikah](https://majikah.solutions) software ecosystem and is maintained by [Zelijah](https://thezelijah.world).

Licensed under [Apache-2.0](./LICENSE.md).

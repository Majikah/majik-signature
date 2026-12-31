# Installation and Developer Guide

This guide takes you from a new Node.js project to a working signature and verification flow. The examples use plain JavaScript modules so you can copy them into a file and run them without a separate TypeScript runner. The package also includes TypeScript declarations for editor hints and compile-time checking.

## 1. Before you start

You need:

- Node.js **22.12.0 or newer**.
- npm.
- A project that can use ES modules.
- A passphrase and a safe way to store the generated recovery phrase.

Majik Signature uses V3 by default for new root-facade signing and supported single-file workflows. V1 and V2 remain available for older records. The package does not decide whether a signer is a person or organization you trust; your application supplies that trust information during verification.

## 2. Install the packages

In your project folder, run:

```bash
npm install @majikah/majik-signature @majikah/majik-key
```

Majik Key is a runtime dependency of Majik Signature. Install it directly as well when your application imports it, as the examples below do.

The package is published as an ES module and includes TypeScript type declarations. In a JavaScript project, save examples as `.mjs` files. In a TypeScript project, use the same imports in a `.ts` file.

## 3. Create a signing key

Majik Key creates and unlocks the signing key used by Majik Signature. The following short example creates a new key for learning and testing:

```js
import { MajikKey } from "@majikah/majik-key";

const passphrase = process.env.MAJIK_KEY_PASSPHRASE;
if (!passphrase) {
  throw new Error("Set MAJIK_KEY_PASSPHRASE before running this example.");
}

const recoveryPhrase = await MajikKey.generateMnemonic();

// Back up this phrase using your organization's secure recovery process.
// Never commit it to source control or paste it into logs.
const key = await MajikKey.create(
  recoveryPhrase,
  passphrase,
  "Example signing key",
);

console.log("Signing key created:", key.fingerprint);
```

Set the environment variable before running the script:

```bash
# macOS / Linux
export MAJIK_KEY_PASSPHRASE="replace-with-a-strong-secret"

# PowerShell
$env:MAJIK_KEY_PASSPHRASE = "replace-with-a-strong-secret"
```

This example creates a new key each time it runs. For a real application, follow Majik Key's documented key import, storage, unlock, and recovery lifecycle so the same protected key can be used across application runs. Do not generate a new key for every document unless that is the intended key lifecycle.

### Save an encrypted key and reuse it

A real application normally creates a signing key once, stores the encrypted account file, and unlocks that same key when signing is needed. The passphrase is not stored in the account file; keep it in a secret manager or a protected environment variable.

```js
import { readFile, writeFile } from "node:fs/promises";
import { MajikKey } from "@majikah/majik-key";
import { MajikSignature } from "@majikah/majik-signature";

// Save the encrypted account, not the recovery phrase or plaintext private keys.
await writeFile("./alice.encrypted.json", key.toString(true));
key.lock();

// Later, load the encrypted account. Imported accounts start locked.
const savedAccount = await readFile("./alice.encrypted.json", "utf8");
const restoredKey = MajikKey.fromJSON(savedAccount);
await restoredKey.unlock(passphrase);

const expectedSigner = MajikSignature.expectedSignerFromKey(restoredKey);
const message = "This message is signed with the stored identity.";

try {
  const signature = await MajikSignature.sign(message, restoredKey);
  const verification = await MajikSignature.verify(
    message,
    signature,
    expectedSigner,
  );

  if (!verification.valid) {
    throw new Error(verification.reason ?? "Signature verification failed.");
  }

  console.log("Stored key signed and verified the message.");
} finally {
  restoredKey.lock();
}
```

Keep the encrypted account file private and back up the recovery phrase separately. The encrypted file still needs its passphrase to unlock.

## 4. Sign and verify a message

Create `sign-and-verify.mjs`:

```js
import { MajikKey } from "@majikah/majik-key";
import { MajikSignature } from "@majikah/majik-signature";

const passphrase = process.env.MAJIK_KEY_PASSPHRASE;
if (!passphrase) {
  throw new Error("Set MAJIK_KEY_PASSPHRASE before running this example.");
}

const recoveryPhrase = await MajikKey.generateMnemonic();
const key = await MajikKey.create(
  recoveryPhrase,
  passphrase,
  "Example signing key",
);

const message = "This is the exact content that will be signed.";

// Create a V3 signature record.
const signature = await MajikSignature.sign(message, key);

// Resolve the expected signer from a key your application already trusts.
// For remote signers, load this public-key information from your trusted
// directory or another authenticated source instead.
const expectedSigner = MajikSignature.expectedSignerFromKey(key);

// Verify the exact same message against the expected public keys.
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
node sign-and-verify.mjs
```

The same byte sequence must be supplied to verification. A changed character, line ending, file byte, or encoding produces a different content digest and should fail verification.

## 5. Sign and verify a file

Majik Signature accepts binary inputs as well as text. The example below reads a file, signs it, writes the signed result, and verifies it.

Create `sign-file.mjs`:

```js
import { readFile, writeFile } from "node:fs/promises";
import { MajikKey } from "@majikah/majik-key";
import { MajikSignature } from "@majikah/majik-signature";

const passphrase = process.env.MAJIK_KEY_PASSPHRASE;
if (!passphrase) {
  throw new Error("Set MAJIK_KEY_PASSPHRASE before running this example.");
}

const recoveryPhrase = await MajikKey.generateMnemonic();
const key = await MajikKey.create(
  recoveryPhrase,
  passphrase,
  "Example file-signing key",
);
const expectedSigner = MajikSignature.expectedSignerFromKey(key);

const originalBytes = new Uint8Array(await readFile("./report.pdf"));
const { blob: signedBlob } = await MajikSignature.signFile(originalBytes, key);

await writeFile(
  "./report.signed.pdf",
  new Uint8Array(await signedBlob.arrayBuffer()),
);

const signedBytes = new Uint8Array(await readFile("./report.signed.pdf"));
const verification = await MajikSignature.verifyFile(signedBytes, {
  expectedSigners: [expectedSigner],
});

if (!verification.valid) {
  throw new Error(verification.reason ?? "File signature verification failed.");
}

console.log("File signature is valid.");
```

The SDK embeds a signature envelope when a supported file handler is available. For formats or workflows where you should keep the signature separately, use detached signing.

## 6. Create a detached signature

A detached signature keeps the original file unchanged and returns a separate envelope. This is useful when your application stores the original document and signature sidecar in different places.

```js
import { readFile, writeFile } from "node:fs/promises";

// Reuse the unlocked key and expectedSigner created in the previous example.
const originalBytes = new Uint8Array(await readFile("./report.pdf"));
const { blob, mjksig } = await MajikSignature.signFileDetached(
  originalBytes,
  key,
);

// `blob` contains the canonical unsigned file bytes.
await writeFile(
  "./report.pdf",
  new Uint8Array(await blob.arrayBuffer()),
);

// `mjksig` is the ready-to-store detached MJKSIG sidecar.
await writeFile(
  "./report.mjksig",
  new Uint8Array(await mjksig.arrayBuffer()),
);
```

Verify the detached envelope:

```js
import { readFile } from "node:fs/promises";

const originalBytes = new Uint8Array(await readFile("./report.pdf"));
const sidecar = new Uint8Array(await readFile("./report.mjksig"));

const verification = await MajikSignature.verifyFileDetached(
  originalBytes,
  sidecar,
  { expectedSigners: [expectedSigner] },
);

if (!verification.valid) {
  throw new Error(verification.reason ?? "Detached signature verification failed.");
}
```

The signature file is data, not a trust source. The verifier still needs the expected signer public keys from an independent source.

## 7. Verify another person's signature

For verification of a signature received from someone else, do not automatically trust public keys copied from the signature envelope. Obtain the signer's expected public-key set from a source your application trusts, such as an authenticated account directory, a previously pinned key, or an authenticated key-exchange process.

Then pass that expected signer to `MajikSignature.verify()`, `verifyFile()`, or `verifyFileDetached()`. Your application should define how identities are enrolled, how key changes are approved, and how revoked or retired keys affect old records.

For applications that need identity lookup or lifecycle checks at verification time, the V3 API also supports caller-configured trust providers. See [Trust, verification, and evidence preservation](./TRUST_AND_EVIDENCE.md).

## 8. Work with older V1 and V2 records

The root API uses V3 for new records. Existing records keep their declared protocol version and must be verified through the matching version implementation.

Use the explicit compatibility surface when you need V2 behavior:

```js
const v2Signature = await MajikSignature.v2.sign(message, key);
const v2ExpectedSigner = MajikSignature.expectedSignerFromKeyV2(key);
const v2Result = await MajikSignature.v2.verify(
  message,
  v2Signature,
  v2ExpectedSigner,
);
```

Do not treat a V2 example as a V3 example by changing only the type name. The record formats and verification rules are versioned. See the [migration guide](./MIGRATION_GUIDE.md) for changes between versions.

## 9. Use the command-line tool

The package installs the `mjksig` command:

```bash
# Show commands
npx @majikah/majik-signature --help

# Sign a file using a key file supported by the CLI
npx @majikah/majik-signature sign ./report.pdf --key ./alice.json

# Verify a file
npx @majikah/majik-signature verify ./report.pdf
```

The CLI defaults to V3 for supported single-file signing, verification, authenticated sealing, and V3 timestamp request/attachment. Dedicated V3 commands for batch, MJKSMAP, SignRoom, revision-chain, signing-order, and anchor workflows are not part of the 3.0.0 CLI. The CLI's folder/MJKSMAP/batch and legacy workflow boundaries are documented in [CLI_README.md](../CLI_README.md).

## 10. Where to go next

- [API reference](../API_REFERENCE.md) — exported methods, types, options, and result shapes.
- [CLI guide](../CLI_README.md) — command syntax, exit codes, and automation.
- [Protocol specifications](./V3_PROTOCOL_SPEC.md) — V3 wire formats and verification rules.
- [MJKSIG container specification](../MJKSIG_SPEC.md) — signature container framing.
- [MJKSMAP specification](../MJKSMAP_SPEC.md) — batch manifest formats, including logical schema V3.
- [Security policy](../SECURITY.md) — trust boundaries and vulnerability reporting.
- [Migration guide](./MIGRATION_GUIDE.md) — moving V1/V2 applications to V3.

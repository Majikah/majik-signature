# Majik Signature Installation and Developer Guide

This guide is for developers adding signing and verification to a Node.js or
TypeScript application. It uses plain language and examples you can adapt
directly. The package-root API creates V2 signatures by default. V1 is kept for
reading and intentionally producing older signatures.

- Package: **@majikah/majik-signature**
- Documented release: **2.3.0**
- Runtime: Node.js **22.12.0** or newer
- Key management: **@majikah/majik-key**

For method signatures and exported types, see [API_REFERENCE.md](./API_REFERENCE.md).
For shell commands, see [CLI_README.md](./CLI_README.md). For trust and security
boundaries, read [SECURITY.md](./SECURITY.md).

## 1. Install the packages

Install Majik Signature. Install Majik Key as a direct dependency when your
application imports it to create, restore, or manage signing keys.

~~~bash
npm install @majikah/majik-signature @majikah/majik-key
~~~

The examples below use ES modules and TypeScript. They also work in modern
JavaScript after removing TypeScript-only type annotations. In Node.js
22.12+, Blob, ReadableStream, and the other Web APIs used by the SDK are
available in the runtime.

## 2. Create or restore a Majik Key

A Majik Key is the account that stores the private keys used by the signer.
Creating one returns an unlocked account. Keep the recovery phrase and
passphrase out of source control, logs, client-side telemetry, and error
messages. Production applications should obtain secrets from a secure user
flow or secret manager.

~~~ts
import { MajikKey } from "@majikah/majik-key";

const mnemonic = await MajikKey.generateMnemonic();
const passphrase = process.env.MAJIK_KEY_PASSPHRASE;

if (!passphrase) {
  throw new Error("Set MAJIK_KEY_PASSPHRASE before running this example");
}

const key = await MajikKey.create(mnemonic, passphrase, "My application key");

// create() returns the account unlocked and ready to sign.
if (key.isLocked) {
  throw new Error("The Majik Key must be unlocked before signing");
}
~~~

### Restore a mnemonic backup

A mnemonic backup can be restored with the Majik Key import method. You can
also request extra keypairs during the restore; this re-derives those keys from
the recovery material rather than copying secret bytes from an untrusted
source.

~~~ts
import { readFile } from "node:fs/promises";
import { MajikKey, KeyId } from "@majikah/majik-key";

const passphrase = process.env.MAJIK_KEY_PASSPHRASE;
if (!passphrase) throw new Error("Missing MAJIK_KEY_PASSPHRASE");

const backup = JSON.parse(await readFile("./account.mnemonic.json", "utf8"));
const key = await MajikKey.fromMnemonicJSON(
  backup,
  passphrase,
  "Restored application key",
  {
    keys: [KeyId.ML_DSA_44, KeyId.SLH_DSA_SHA2_128S],
  },
);
~~~

A regular encrypted account JSON backup can contain additional stored
keypairs too. Use the Majik Key restore/import APIs appropriate to the backup
format; do not assume that a key exists just because the current Majik Key
library knows its identifier.

## 3. Choose the algorithms your application needs

V2 defaults to **Ed25519 + ML-DSA-87**. It can also use one algorithm or any
other non-empty combination registered by this SDK. The table below lists all
18 signing algorithms implemented in this release.

| Majik Key ID | Algorithm | Standard / lineage | Status |
| --- | --- | --- | --- |
| classic:ed25519 | Ed25519 | RFC 8032 | Stable |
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

Falcon is experimental and is not FN-DSA / FIPS 206. Reserved FN-DSA IDs and
unsupported LMS are not usable. ML-KEM is a key-encapsulation algorithm, not
a signature algorithm.

### The keys available in an account determine the combinations it can sign

Every selected algorithm requires its private key to be present in the
specific Majik Key supplied to the signing operation. New Majik Keys contain
the core signing pair Ed25519 and ML-DSA-87; the other algorithms are optional.
A key imported from a backup may have a different set.

Check the account before signing:

~~~ts
import { KeyId } from "@majikah/majik-key";
import { MajikSignature } from "@majikah/majik-signature";

const algorithms = [
  KeyId.ED25519,
  KeyId.ML_DSA_87,
  KeyId.SLH_DSA_SHA2_128S,
] as const;

const missing = key.missingKeys(algorithms);
if (missing.length > 0) {
  throw new Error("Majik Key is missing signing keys: " + missing.join(", "));
}

// This describes the public keys for exactly the selected algorithms.
const expectedSigner = MajikSignature.expectedSignerFromKey(key, algorithms);
~~~

To add an optional algorithm to an existing account, Majik Key requires the
original recovery phrase and the current passphrase. The recovery phrase is
used to derive the missing key; the passphrase protects the existing vault.

~~~ts
const added = await key.addKeys(
  [KeyId.SLH_DSA_SHA2_128S, KeyId.ML_DSA_44],
  mnemonic,
  passphrase,
);

console.log("Added key IDs:", added);
~~~

You can request extra algorithms when creating a new account or restoring a
mnemonic backup by passing them in the keys option. The account itself is the
source of truth: key.hasKeys(selectedAlgorithms) must be true before you try
to sign with that full set.

### Recommended presets

The package exports four immutable combinations:

| Preset | Algorithms |
| --- | --- |
| Hybrid Standard (default) | Ed25519 + ML-DSA-87 |
| Hybrid Light | Ed25519 + ML-DSA-44 |
| PQ Hybrid Compact | ML-DSA-87 + SLH-DSA-SHA2-128s |
| Maximum PQ | ML-DSA-87 + SLH-DSA-SHAKE-256s |

Presets are not a limit. You can combine other supported IDs, up to 32 unique
algorithm entries per signer record. All 18 currently registered algorithms
can be selected together when the supplied Majik Key contains every one of
those private keypairs. Only 18 handlers are currently registered in this
release. The explicit set is sorted into a canonical order by the SDK.
No default algorithm is added when you pass your own list.

## 4. Sign and verify text or bytes

Use the record API when you need to sign a message, a payload, or bytes that
are not being embedded into a file.

~~~ts
import { KeyId } from "@majikah/majik-key";
import { MajikSignature } from "@majikah/majik-signature";

const content = new TextEncoder().encode("The exact bytes to sign");
const algorithms = [KeyId.ED25519, KeyId.ML_DSA_87] as const;

const signature = await MajikSignature.sign(content, key, {
  algorithms,
  contentType: "text/plain",
});

const trustedSigner = MajikSignature.expectedSignerFromKey(key, algorithms);
const result = await MajikSignature.verify(
  content,
  signature,
  trustedSigner,
  { requiredAlgorithms: algorithms },
);

if (!result.valid) {
  throw new Error(result.reason ?? "The signature is not valid");
}
~~~

The verifier needs the original content and trusted public keys. It does not
need the signer's private key. requiredAlgorithms is an application rule:
it makes verification fail unless the record uses the algorithm set your
application requires.

## 5. Sign a file and embed its signature

Embedded signing places the signature envelope inside the supported file.
The original file content is what gets signed; the envelope is removed again
before the file's content is checked.

The following Node.js example reads a PDF, signs it, writes the signed copy,
then verifies it against a public-key descriptor obtained from a trusted key
source.

~~~ts
import { readFile, writeFile } from "node:fs/promises";
import { KeyId } from "@majikah/majik-key";
import { MajikSignature } from "@majikah/majik-signature";

const inputBytes = new Uint8Array(await readFile("./contract.pdf"));
const pdf = new Blob([inputBytes], { type: "application/pdf" });
const algorithms = [KeyId.ED25519, KeyId.ML_DSA_87] as const;

if (!key.hasKeys(algorithms)) {
  throw new Error("The signing key does not contain the selected algorithms");
}

const signed = await MajikSignature.signFile(pdf, key, {
  algorithms,
  contentType: "application/pdf",
});

await writeFile(
  "./contract.signed.pdf",
  new Uint8Array(await signed.blob.arrayBuffer()),
);

const trustedSigner = MajikSignature.expectedSignerFromKey(key, algorithms);
const verification = await MajikSignature.verifyFile(signed.blob, {
  expectedSigners: [trustedSigner],
});

if (!verification.valid) {
  throw new Error("PDF verification failed: " + (verification.reason ?? "unknown reason"));
}
~~~

signFile() returns the signed file Blob and the structured envelope and
signature as well. Preserve the original file separately when your workflow
requires an immutable source copy.

## 6. Use a detached signature

A detached signature is a separate .mjksig artifact. It is useful when the
document must remain unchanged, when files are stored in object storage, or
when the signature is kept in a separate database record.

~~~ts
import { readFile, writeFile } from "node:fs/promises";
import { MajikSignature } from "@majikah/majik-signature";

const bytes = new Uint8Array(await readFile("./contract.pdf"));
const pdf = new Blob([bytes], { type: "application/pdf" });

const detached = await MajikSignature.signFileDetached(pdf, key, {
  contentType: "application/pdf",
});

await writeFile(
  "./contract.mjksig",
  new Uint8Array(await detached.mjksig.arrayBuffer()),
);

// Keep the clean document and its sidecar evidence together.
const verified = await MajikSignature.verifyFileDetached(
  pdf,
  detached.mjksig,
  {
    expectedSigners: [
      MajikSignature.expectedSignerFromKey(key),
    ],
  },
);

if (!verified.valid) {
  throw new Error("Detached signature verification failed");
}
~~~

You can store the envelope JSON or serialized representation instead of the
Blob. For a portable binary sidecar, use the returned mjksig Blob.

## 7. Multi-signer files and signer allowlists

A multi-signer workflow lets several people add their own signatures to the
same file envelope. The first signer establishes the policy. The example
below allows only Alice and Bob to sign, while permitting each signer to use
their own supported algorithm set.

~~~ts
import { KeyId } from "@majikah/majik-key";
import { MajikSignature } from "@majikah/majik-signature";

const aliceAlgorithms = [KeyId.ED25519, KeyId.ML_DSA_87] as const;
const bobAlgorithms = [KeyId.ML_DSA_87] as const;

const aliceSigner = MajikSignature.expectedSignerFromKey(aliceKey, aliceAlgorithms);
const bobSigner = MajikSignature.expectedSignerFromKey(bobKey, bobAlgorithms);

const first = await MajikSignature.signFile(contractPdf, aliceKey, {
  algorithms: aliceAlgorithms,
  policy: {
    signers: {
      mode: "allowlist",
      allowedSigners: [aliceSigner, bobSigner],
    },
    algorithms: { mode: "open" },
  },
  contentType: "application/pdf",
});

const second = await MajikSignature.signFile(first.blob, bobKey, {
  algorithms: bobAlgorithms,
  contentType: "application/pdf",
});

const result = await MajikSignature.verifyFile(second.blob, {
  expectedSigners: [aliceSigner, bobSigner],
});

if (!result.valid) {
  throw new Error("Multi-signer verification failed: " + (result.reason ?? "unknown reason"));
}
~~~

This example uses two separate controls:

- The signer allowlist determines **who** may append a signature.
- The algorithm rule determines **which signature algorithms** those signers may use.

The default algorithm rule is issuer-exact: later signers must use the same
algorithm set as the first signer. Use algorithms mode open when each
approved signer may choose a different supported set. To restrict all
participants to a known list of algorithms, use algorithms mode allowlist
with allowedAlgorithms. Later signers may use permitted subsets. The issuer's
policy is committed into its signature, so it cannot be changed without
invalidating that commitment.

### Detached multi-signer workflow

The same policy can be used for detached signatures. Each later signer
receives the current clean file and the envelope created by the prior signer.

~~~ts
const aliceDetached = await MajikSignature.signFileDetached(contractPdf, aliceKey, {
  policy: {
    signers: { mode: "allowlist", allowedSigners: [aliceSigner, bobSigner] },
    algorithms: { mode: "open" },
  },
});

const bobDetached = await MajikSignature.signFileDetached(aliceDetached.blob, bobKey, {
  existingEnvelope: aliceDetached.envelope,
  algorithms: bobAlgorithms,
});

const detachedResult = await MajikSignature.verifyFileDetached(
  bobDetached.blob,
  bobDetached.mjksig,
  { expectedSigners: [aliceSigner, bobSigner] },
);

if (!detachedResult.valid) throw new Error("Detached multi-signer verification failed");
~~~

## 8. Verify a strict signing order

Some workflows require specific people to sign in a specific order. Your
application should hand the current file to each signer in sequence; the
verification method then checks the resulting signer sequence and timestamps.
The SDK's order verifier detects an incorrect order after the signatures have
been added. It is not a network lock or an access-control service.

~~~ts
import { KeyId } from "@majikah/majik-key";
import { MajikSignature } from "@majikah/majik-signature";

const aliceSigner = MajikSignature.expectedSignerFromKey(
  aliceKey,
  [KeyId.ED25519, KeyId.ML_DSA_87],
);
const bobSigner = MajikSignature.expectedSignerFromKey(
  bobKey,
  [KeyId.ML_DSA_87],
);

// The application passes the updated file to Bob only after Alice completes.
const aliceSigned = await MajikSignature.signFile(contractPdf, aliceKey);
const bobSigned = await MajikSignature.signFile(aliceSigned.blob, bobKey);

const order = await MajikSignature.verifyFileOrder(
  bobSigned.blob,
  [aliceSigner, bobSigner],
  { strict: true },
);

if (!order.valid) {
  throw new Error(order.reason ?? "The required signing order was not satisfied");
}
~~~

With strict mode enabled, any additional signer not in the expected sequence
causes the order check to fail. The verifier also reports missing signers,
invalid signatures, and chronological-order violations. A signer-written
timestamp is self-reported. When trusted chronology matters, configure a
Trusted Timestamp Authority and pass its independently trusted public-key
descriptor through trustedTsaSigners. A TSA token is not trusted merely
because it is present in the envelope.

## 9. Sign very large content with a stream

For large content, use signStream() and verifyStream() instead of reading the
complete file into memory. These methods sign a streaming content digest and
return/verify a signature record; they do not embed an envelope into a file.
The input can be a Uint8Array, ArrayBuffer, Blob, ReadableStream, or
AsyncIterable of byte chunks. A Node.js file stream is an AsyncIterable.

The example below creates a fresh stream for verification because reading a
stream consumes it. It also sets the expected file length so that truncated
or overlong input is rejected.

~~~ts
import { createReadStream } from "node:fs";
import { stat } from "node:fs/promises";
import { KeyId } from "@majikah/majik-key";
import { MajikSignature } from "@majikah/majik-signature";

async function* fileBytes(path: string): AsyncGenerator<Uint8Array> {
  for await (const chunk of createReadStream(path)) {
    yield new Uint8Array(chunk);
  }
}

const path = "./large-archive.bin";
const byteLength = (await stat(path)).size;
const algorithms = [KeyId.ED25519, KeyId.ML_DSA_87] as const;

const signature = await MajikSignature.signStream(fileBytes(path), key, {
  algorithms,
  contentType: "application/octet-stream",
  streaming: {
    chunkSize: 1024 * 1024,
    totalBytes: byteLength,
    maxBytes: byteLength,
    onProgress: ({ bytesProcessed, totalBytes }) => {
      console.log("Signed", bytesProcessed, "of", totalBytes ?? "unknown", "bytes");
    },
  },
});

const expectedSigner = MajikSignature.expectedSignerFromKey(key, algorithms);
const verification = await MajikSignature.verifyStream(
  fileBytes(path),
  signature,
  expectedSigner,
  {
    streaming: {
      chunkSize: 1024 * 1024,
      totalBytes: byteLength,
      maxBytes: byteLength,
    },
  },
);

if (!verification.valid) {
  throw new Error("Stream verification failed");
}
~~~

totalBytes means the stream must contain exactly that many bytes.
maxBytes is an upper safety limit. They are different checks. For an
untrusted or remote stream, set a workload-appropriate maxBytes and use an
AbortSignal when your application needs cancellation.

For a browser File, the equivalent input can be file.stream(). For a
one-shot stream, create a new stream for each independent operation.

## 10. Stream a batch of large files into an MJKSMAP

When an application signs many files, signBatchDetachedStream() processes
one-shot sources sequentially and writes one MJKSMAP manifest or separate
MJKSIG files. Each source is consumed once.

~~~ts
import { createReadStream } from "node:fs";
import { stat, writeFile } from "node:fs/promises";
import { KeyId } from "@majikah/majik-key";
import { MajikSignature } from "@majikah/majik-signature";

async function* fileBytes(path: string): AsyncGenerator<Uint8Array> {
  for await (const chunk of createReadStream(path)) {
    yield new Uint8Array(chunk);
  }
}

const path = "./records/large-record.bin";
const byteLength = (await stat(path)).size;

const batch = await MajikSignature.signBatchDetachedStream(
  [
    {
      path: "records/large-record.bin",
      source: fileBytes(path),
      totalBytes: byteLength,
      mimeType: "application/octet-stream",
    },
  ],
  key,
  {
    mode: "map",
    algorithms: [KeyId.ED25519, KeyId.ML_DSA_87],
    onProgress: (progress) => {
      console.log(
        progress.path,
        progress.bytesProcessed,
        "bytes; file",
        progress.index + 1,
        "of",
        progress.totalFiles,
      );
    },
  },
);

if (batch.mode !== "map") {
  throw new Error("Expected MJKSMAP output");
}

await writeFile(
  "./records/signatures.mjksmap",
  new Uint8Array(await batch.mapBlob.arrayBuffer()),
);

if (batch.failures.length > 0) {
  throw new Error("Some files could not be signed: " + JSON.stringify(batch.failures));
}
~~~

Set mode to separate to receive one detached sidecar per input file instead of
a single manifest. For a stream batch, provide each file's exact source
bytes, a unique normalized relative path, and optionally its expected byte
length and MIME type.

## 11. Use a different content-hash algorithm

The signature algorithm and content-hash algorithm are separate choices.
Signature algorithms determine which private-key operations sign the
canonical payload. The content-hash algorithm determines how the input bytes
are summarized before signing.

V2 supports SHA-256 (the default), SHA-384, SHA-512, SHA3-256, and SHA3-512.
Select a hash separately from the signature algorithms:

~~~ts
const signed = await MajikSignature.signFile(contractPdf, key, {
  algorithms: [KeyId.ED25519, KeyId.ML_DSA_87],
  hashAlgorithm: "hash:sha3-512",
});
~~~

## 12. Preserve and verify file revisions

V2 file envelopes can track revisions when each new signer signs an updated
file. Pass the previous envelope using existingEnvelope. Keep the prior
signed file if you need to prove the actual bytes of each historical version.

~~~ts
const revisionOne = await MajikSignature.signFile(firstDraft, aliceKey);
const revisionTwo = await MajikSignature.signFile(updatedDraft, bobKey, {
  existingEnvelope: revisionOne.envelope,
});

const revisionCheck = await MajikSignature.verifyFileRevisions(
  revisionTwo.blob,
  [revisionOne.blob],
  {
    expectedSigners: [
      MajikSignature.expectedSignerFromKey(aliceKey),
      MajikSignature.expectedSignerFromKey(bobKey),
    ],
  },
);

if (!revisionCheck.allValid || !revisionCheck.isCompleteSet) {
  throw new Error("The supplied revision archive is incomplete or invalid");
}
~~~

Ordinary file verification checks the latest bytes and historical signed
commitments. That is not the same as supplying every historical file. Use the
archive-assisted revision method above when the historical bytes themselves
must be checked.

## 13. Seal a completed envelope

A seal records an integrity commitment to the envelope state and prevents
further signatures from being appended. It does not replace cryptographic
verification of each signer's signature or prove real-world identity.

~~~ts
import { writeFile } from "node:fs/promises";

const sealed = await MajikSignature.sealFile(
  revisionTwo.blob,
  aliceKey.fingerprint,
);

await writeFile(
  "./contract.sealed.pdf",
  new Uint8Array(await sealed.blob.arrayBuffer()),
);
~~~

Keep the returned sealed artifact and verify the signatures and seal when
consuming it. See the API reference for seal inspection and verification
helpers.

## 14. Keep V1 compatibility when required

The package root uses V2 for new signing. Choose V1 explicitly only when an
existing integration must continue producing legacy V1 records:

~~~ts
const legacySignature = await MajikSignature.v1.sign(content, key);
const legacyFile = await MajikSignature.v1.signFile(file, key);
~~~

A V2 verifier can dispatch from an artifact's declared version, but writing
legacy V1 signatures should be an intentional compatibility decision. Do not
switch to V1 simply because a V2 verification failed.

## 15. Store or transport a signature record

A raw V2 signature record can be serialized as Base64 JSON or CBOR. A file
signature can also be exported as a portable MJKSIG Blob.

~~~ts
// V2 raw record:
const encoded = signature.serialize();
const restored = MajikSignature.deserialize(encoded);
const cbor = signature.toCBOR();
const restoredFromCbor = MajikSignature.fromCBOR(cbor);

// File signing:
const detachedFile = await MajikSignature.signFileDetached(file, key);
const portableSidecar = detachedFile.mjksig;
~~~

Parsing checks the record's structure. It does not establish signer identity.
Always perform cryptographic verification against public keys obtained from a
trusted source after loading an artifact.

## 16. Common integration mistakes

- **Using an algorithm the account does not contain.** Check key.hasKeys()
  or key.missingKeys() for the entire selected set before signing.
- **Assuming the verifier should trust embedded public keys.** Obtain the
  expected signer key set from an authenticated source and pass it in
  expectedSigners or ExpectedSignerV2.
- **Mixing hash and signature algorithm selection.** algorithms selects
  signature keys; hashAlgorithm selects the content digest.
- **Reusing a consumed stream.** Create a new stream for each sign or verify
  operation.
- **Assuming strict order checking controls the signing UI.** It verifies the
  final signer sequence; your application must control the hand-off process.
- **Treating signer timestamps as trusted time.** Verify TSA tokens using
  separately trusted TSA keys when time attestation is required.
- **Treating an MJKSMAP root hash as a signature.** Verify each nested
  signature against independently trusted signer keys.

## 17. Next references

- [Supported algorithms and security boundaries](./SECURITY.md)
- [Complete API contracts and method details](./API_REFERENCE.md)
- [CLI install and command examples](./CLI_README.md)
- [V1-to-V2 migration notes](./MIGRATION_V2.md)
- [MJKSIG container format](./MJKSIG_SPEC.md)
- [MJKSMAP manifest format](./MJKSMAP_SPEC.md)

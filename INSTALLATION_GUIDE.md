# Majik Signature Installation and Developer Guide

This guide is for developers adding signing and verification to a Node.js or
TypeScript application. It uses plain language and examples you can adapt
directly. The package-root API creates V3 signatures for new raw-record and
single-file workflows. V1 and V2 remain available for historical artifacts.
V3 also has separately versioned SDK APIs for authenticated MJKSMAP/batch,
SignRoom, TSA, revision chains, signing-order attestations, and chain-anchor
requests; historical V2 versions remain available through the V2 handler.
The CLI exposes a narrower V3 surface, as described in [CLI_README.md](./CLI_README.md).

- Package: **@majikah/majik-signature**
- Documented release: **3.0.0**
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

V3 is the default for new raw-record and single-file workflows. Its default
**Hybrid Standard** profile combines Ed25519 with ML-DSA-87. V3 also supports
the registered classical, post-quantum, and RFC 10073 composite algorithms
listed in the [README algorithm registry](./README.md#supported-signature-algorithms).
The detailed composite profiles, contexts, and key/signature layouts are in
the [canonical RFC 10073 guide](./ietf/composite-ml-dsa-65-ed25519.md).
V2 retains its historical algorithm set for existing artifacts and V2-only
workflows.

The algorithms selected for signing must all exist in the specific Majik Key
being used. New Majik Keys contain Ed25519 and ML-DSA-87; optional algorithms
must be added when the key is created or restored, or derived later using the
original recovery phrase and current passphrase.

~~~ts
import { KeyId } from "@majikah/majik-key";
import { MajikSignature } from "@majikah/majik-signature";

const algorithms = [KeyId.ED25519, KeyId.ML_DSA_87] as const;
const missing = key.missingKeys(algorithms);
if (missing.length > 0) {
  throw new Error("Majik Key is missing signing keys: " + missing.join(", "));
}

// A V3 trust descriptor binds the fingerprint to the selected public keys.
const expectedSigner = MajikSignature.expectedSignerFromKey(key, algorithms);
~~~

To add an optional algorithm to an existing account, Majik Key requires the
original recovery phrase and the current passphrase:

~~~ts
const added = await key.addKeys(
  [KeyId.SLH_DSA_SHA2_128S, KeyId.ML_DSA_44],
  mnemonic,
  passphrase,
);

console.log("Added key IDs:", added);
~~~

The SDK exports four common profile presets:

| Preset | Algorithms |
| --- | --- |
| Hybrid Standard (default) | Ed25519 + ML-DSA-87 |
| Hybrid Light | Ed25519 + ML-DSA-44 |
| PQ Hybrid Compact | ML-DSA-87 + SLH-DSA-SHA2-128s |
| Maximum PQ | ML-DSA-87 + SLH-DSA-SHAKE-256s |

Presets are conveniences, not restrictions. You can select any non-empty,
unique combination supported by the protocol version and the supplied key.
The SDK canonicalizes algorithm ordering; it does not silently add a default
algorithm when you pass an explicit list.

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

## 8. Verify historical V2 order and authenticated V3 signing order

For a historical V2 envelope, use the explicit `MajikSignature.v2` handler
and version-matched V2 signer descriptors. The V3 SDK uses a separate
`MajikSignatureOrderV3` artifact signed by an issuer and bound to the envelope
policy hash and exact signer sequence. It is not a V2 order record rewritten
as V3. See the [V3 API reference](./API_REFERENCE.md#v3-signing-order-attestations)
and [protocol specification](./V3_REVISION_ORDER_ANCHOR_SPEC.md#2-authenticated-signing-order)
for V3 creation and verification. The following example intentionally shows
the legacy V2 workflow.

Some workflows require specific people to sign in a specific order. Your
application should hand the current file to each signer in sequence; the
verification method then checks the resulting signer sequence and timestamps.
The SDK's order verifier detects an incorrect order after the signatures have
been added. It is not a network lock or an access-control service.

~~~ts
import { KeyId } from "@majikah/majik-key";
import { MajikSignature } from "@majikah/majik-signature";

const aliceSigner = MajikSignature.v2.expectedSignerFromKey(
  aliceKey,
  [KeyId.ED25519, KeyId.ML_DSA_87],
);
const bobSigner = MajikSignature.v2.expectedSignerFromKey(
  bobKey,
  [KeyId.ML_DSA_87],
);

// The application passes the updated file to Bob only after Alice completes.
const aliceSigned = await MajikSignature.v2.signFile(contractPdf, aliceKey);
const bobSigned = await MajikSignature.v2.signFile(aliceSigned.blob, bobKey);

const order = await MajikSignature.v2.verifyFileOrder(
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

## 10. Stream a batch of large files into an MJKSMAP (V2)

When an application signs many files, the V2-only
`MajikSignature.v2.signBatchDetachedStream()` method processes one-shot
sources sequentially and writes one MJKSMAP manifest or separate MJKSIG files.
Each source is consumed once.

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

const batch = await MajikSignature.v2.signBatchDetachedStream(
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

V3 and V2 support SHA-256 (the default), SHA-384, SHA-512, SHA3-256, and SHA3-512.
Select a hash separately from the signature algorithms:

~~~ts
const signed = await MajikSignature.signFile(contractPdf, key, {
  algorithms: [KeyId.ED25519, KeyId.ML_DSA_87],
  hashAlgorithm: "hash:sha3-512",
});
~~~

## 12. Preserve and verify file revisions

V2 file envelopes can track revisions when each new signer signs an updated
file. This is a V2-only workflow in 3.0.0. Use the explicit `MajikSignature.v2`
handler and pass the previous envelope using existingEnvelope. Keep the prior
signed file if you need to prove the actual bytes of each historical version.

~~~ts
const revisionOne = await MajikSignature.v2.signFile(firstDraft, aliceKey);
const revisionTwo = await MajikSignature.v2.signFile(updatedDraft, bobKey, {
  existingEnvelope: revisionOne.envelope,
});

const revisionCheck = await MajikSignature.v2.verifyFileRevisions(
  revisionTwo.blob,
  [revisionOne.blob],
  {
    expectedSigners: [
      MajikSignature.v2.expectedSignerFromKey(aliceKey),
      MajikSignature.v2.expectedSignerFromKey(bobKey),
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

A V3 seal is an authenticated signature from an eligible envelope participant
covering the envelope state; it prevents later modifications. Verify it using
an independently trusted sealer descriptor when the sealer's identity matters.
V2 hash-based integrity seals remain available through `MajikSignature.v2.sealFile()`.

~~~ts
import { writeFile } from "node:fs/promises";

const signedV3 = await MajikSignature.signFile(contractPdf, aliceKey);
const sealed = await MajikSignature.sealFile(signedV3.blob, aliceKey);
const sealVerification = await MajikSignature.verifySeal(sealed.blob, {
  expectedSealer: MajikSignature.expectedSignerFromKey(aliceKey),
});

if (!sealVerification.valid) {
  throw new Error("The V3 authenticated seal is not valid");
}

await writeFile(
  "./contract.sealed.pdf",
  new Uint8Array(await sealed.blob.arrayBuffer()),
);
~~~

Keep the returned sealed artifact and verify the signatures and seal when
consuming it. See the API reference for seal inspection and verification
helpers.

## 14. Keep V1 and V2 compatibility when required

The package root uses V3 for new raw-record and single-file signing. Choose
V2 explicitly for historical V2 artifacts and V2-only capabilities; choose
V1 only when an existing integration must continue producing legacy V1 records:

~~~ts
const v2Signature = await MajikSignature.v2.sign({ content, key });
const v2File = await MajikSignature.v2.signFile(file, key);

const legacySignature = await MajikSignature.v1.sign({ content, key });
const legacyFile = await MajikSignature.v1.signFile(file, key);
~~~

The root verifier dispatches V1, V2, or V3 from the artifact's declared version.
Writing legacy signatures should be an intentional compatibility decision.
Do not retry a failed verification under a different protocol.

## 15. Store or transport a signature record

A raw V3 or V2 signature record can be serialized as Base64 JSON or CBOR. A
file signature can also be exported as a portable MJKSIG Blob.

~~~ts
// V3 raw record:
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
  expectedSigners or a version-matched ExpectedSignerV2 / ExpectedSignerV3 descriptor.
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
- [V2-to-V3 / 3.0.0 migration notes](./MIGRATION_V3.md)
- [MJKSIG container format](./MJKSIG_SPEC.md)
- [MJKSMAP manifest format](./MJKSMAP_SPEC.md)

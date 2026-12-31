# Migrating to Majik Signature V3

Majik Signature 3.0.0 makes V3 the default for new raw signature records and single-file embedded/detached workflows. V1 and V2 artifacts remain versioned and verifiable; the SDK does not rewrite historical records or retry a failed verification under another protocol.

## What changes in 3.0.0

| Area | 3.0.0 default | Existing V1/V2 route |
| --- | --- | --- |
| Raw content signing | V3 via `MajikSignature.sign()` | `MajikSignature.v1` or `MajikSignature.v2` |
| Streaming signing | V3 via `MajikSignature.signStream()` | `MajikSignature.v2.signStream()` |
| Embedded and detached files | V3 via root file methods | `MajikSignature.v2` or the V2-suffixed root methods |
| Authenticated file seal | V3 participant-authenticated seal | `MajikSignature.sealV2()` / `MajikSignature.v2.seal()` |
| Parsing and verification | Dispatch by declared V1/V2/V3 version | Explicit handlers remain available |
| MJKSMAP and batch workflows | V3 via root `Map`, `Batch`, `signBatchDetached()`, and `verifyFilesFromMjksMap()` methods | `MajikSignature.v2`, `MapV2`, `BatchV2`, and explicit root `...V2` methods |
| Streaming batch workflows | V3 via `signBatchDetachedStream()` and `verifyFilesFromMjksMapStream()`; input sources contain exact unsigned bytes | `MajikSignature.v2` streaming methods and `...V2` root methods |
| SignRoom file sessions | V3 via root `signSessionFile()` / `verifySessionFile()`; embedded signing via `signSessionFileEmbedded()` | `signSessionFileV2()`, `verifySessionFileV2()`, or `MajikSignature.v2` |
| Timestamp authorities | V3 token issuance via root `signTSA()` and V3 request/attachment APIs | V2 via `signTSAV2()` or `MajikSignature.v2`; V1/V2 tokens remain version-specific |
| Revision chains and signing order | V3 SDK commitments/attestations; V2 historical workflows remain supported | Versioned V3 APIs or explicit V2 APIs |
| External chain anchors | V3 seal-bound request/evidence API; V2/V1 helper formats remain supported | Versioned V3 API or explicit legacy handler |
| CLI single-file workflows | V3 by default | `--v2` or `--v1` |

## Raw content signing

New root calls create V3 records and V3 expected-signer descriptors:

~~~ts
import { MajikKey } from "@majikah/majik-key";
import { MajikSignature } from "@majikah/majik-signature";

const key = await MajikKey.create(mnemonic, passphrase, "Signing key");
const content = "The exact content to sign";

const signature = await MajikSignature.sign(content, key);
const expectedSigner = MajikSignature.expectedSignerFromKey(key);
const result = await MajikSignature.verify(content, signature, expectedSigner);

if (!result.valid) {
  throw new Error(result.reason ?? "Signature verification failed");
}
~~~

V3 records require a policy commitment. The root raw-record helper creates an open-signer policy using the selected issuer algorithm set. Use `MajikSignature.v3.createEnvelope()` when the workflow needs an allowlist, required signer set, or quorum.

To continue producing V2 raw records, select the V2 handler explicitly:

~~~ts
const v2Record = await MajikSignature.v2.sign({
  content,
  key,
  options: { algorithms: [KeyId.ED25519, KeyId.ML_DSA_87] },
});
const v2Signer = MajikSignature.v2.expectedSignerFromKey({ key });
const v2Result = await MajikSignature.verify(content, v2Record, v2Signer);
~~~

The root verification methods dispatch from the record's declared version, so the same `verify()`, `verifyCommitment()`, `verifyDigest()`, and `verifyWithKey()` methods can verify V1, V2, and V3 records using their version-specific trust inputs.

## Embedded and detached files

The unsuffixed single-file methods now create and process V3 files:

~~~ts
const signed = await MajikSignature.signFile(file, key);
const signer = MajikSignature.expectedSignerFromKey(key);

const verified = await MajikSignature.verifyFile(signed.blob, {
  expectedSigners: [signer],
  requireTrustedSigners: true,
});

const detached = await MajikSignature.signFileDetached(file, key);
const detachedVerified = await MajikSignature.verifyFileDetached(
  detached.blob,
  detached.envelope,
  { expectedSigners: [signer], requireTrustedSigners: true },
);
~~~

Use the explicit V2 handler or the V2-suffixed root helpers when working with V2 file artifacts or when a workflow needs V2-only revision/compatibility behavior:

~~~ts
const signedV2 = await MajikSignature.signFileV2(file, key);
const verifiedV2 = await MajikSignature.verifyFileV2(signedV2.blob, {
  expectedSigners: [MajikSignature.expectedSignerFromKeyV2(key)],
});
~~~

V3 file APIs intentionally reject V1/V2 envelope payloads rather than rewriting them. Select the matching historical handler for those artifacts.

## Issuer policy and co-signing

A V3 issuer commits the signer-admission and algorithm rules before the first signature. Every participant signs the same policy hash:

~~~ts
const issuerDescriptor = MajikSignature.v3.expectedSignerFromKey(issuerKey);
const signerDescriptor = MajikSignature.v3.expectedSignerFromKey(coSignerKey);

const envelope = await MajikSignature.v3.createEnvelope(fileBytes, issuerKey, {
  signers: {
    mode: "allowlist",
    allowedSigners: [issuerDescriptor, signerDescriptor],
  },
  algorithms: { mode: "issuer" },
  requiredSigners: [issuerKey.fingerprint, coSignerKey.fingerprint],
  quorum: { minimumSigners: 2 },
});

const completed = await MajikSignature.v3.coSign(fileBytes, envelope, coSignerKey);
~~~

An envelope rejects a participant that is not authorized by the issuer policy, a participant using a different committed algorithm set, duplicate signer identities, or signatures that do not authenticate the same policy hash.

## Authenticated seals

V3 seals are signatures from an envelope participant over a domain-separated envelope snapshot. A sealing key must satisfy the V3 participant policy:

~~~ts
const sealed = await MajikSignature.sealFile(signed.blob, key);
const sealResult = await MajikSignature.verifySeal(sealed.blob, {
  expectedSealer: signer,
});
~~~

A valid cryptographic seal does not independently establish the sealer's real-world identity. Supply an independently trusted `ExpectedSignerV3` descriptor when sealer trust is required.

V2 hash-based integrity seals and envelope extraction remain available through `MajikSignature.sealFileV2()`, `MajikSignature.extractEnvelopeV2()`, `MajikSignature.sealV2()`, and `MajikSignature.v2`. The unsuffixed `sealFile()` and `extractEnvelope()` methods use V3; `sealFileV3()` and `extractEnvelopeV3()` are explicit aliases.

## Root-facade workflow migration

The generic root methods now use V3. The previous V2 implementations remain reachable through explicit V2 methods:

~~~ts
// V3 batch and summary
const batch = await MajikSignature.signBatchDetached([{ path: "docs/a.pdf", file }], key);
const results = await MajikSignature.verifyFilesFromMjksMap(
  batch.manifest,
  [{ path: "docs/a.pdf", file }],
  { expectedSigners: [trustedSigner], requireTrustedSigners: true },
);
const summary = MajikSignature.summarizeBatchVerification(results.files);

// Historical V2 workflows remain explicit.
const oldBatch = await MajikSignature.signBatchDetachedV2(v2Files, key);
const oldSeal = await MajikSignature.sealFileV2(v2File, v2SealedBy);
const oldEnvelope = await MajikSignature.extractEnvelopeV2(v2File);
~~~

The same rule applies to `signBatchDetachedStream()`, `verifyFilesFromMjksMapStream()`, `verifyFilesFromMjksMapWithKey()`, `signSessionFile()`, `verifySessionFile()`, and `signTSA()`: their root forms are V3. Use their explicit `...V2` counterparts or `MajikSignature.v2` for historical V2 data.

## CLI migration

The CLI defaults to V3 for single-file signing, verification, detached signatures, and authenticated sealing:

~~~sh
mjksig sign ./report.pdf --key ./signer.json
mjksig verify ./report.pdf --trusted-signer ./trusted-signer.json --require-trusted
mjksig seal ./report.pdf --key ./participant.json
~~~

Select `--v2` for V2 MJKSMAP/folder/batch workflows, TSA input, signing-order checks, and historical V2 operations. Select `--v1` only when a workflow explicitly requires V1 output or V1-only verification. The selectors are mutually exclusive. See [CLI_README.md](./CLI_README.md) for the complete command reference.

## Preserve historical artifacts

Do not change a legacy record's version field or reconstruct an old signature using V3 canonical bytes. Preserve its exact bytes:

~~~ts
import {
  preserveLegacyArtifactForV3,
  verifyLegacyArtifactEvidenceV3,
} from "@majikah/majik-signature";

const evidence = preserveLegacyArtifactForV3(originalMjksigBytes, {
  sourceVersion: 2,
  sourceEncoding: "mjksig",
});

const bytePreservation = verifyLegacyArtifactEvidenceV3(evidence);
// A successful result checks only that the preserved bytes match their digest.
~~~

Call the V1 or V2 verifier for the preserved artifact. The preservation helper does not reissue, migrate, or verify the old signature.

## Versioned protocols retained for compatibility

The V2 implementations remain available through `MajikSignature.v2` for existing V2 records, manifests, sessions, timestamp tokens, revision histories, signing-order checks, anchors, and hash-based seals. V3 provides distinct SDK schemas for authenticated MJKSMAP/batch, SignRoom context, request-bound TSA tokens, revision chains, signing-order attestations, and seal-bound anchor requests. No old V2 artifact is rewritten, automatically upgraded, or verified under V3.

The 3.0.0 CLI does not expose dedicated V3 commands for every SDK protocol. Its folder/MJKSMAP/batch, SignRoom, and signing-order commands remain on V2; V3 single-file and TSA request/attachment commands are documented in [CLI_README.md](./CLI_README.md).

## Protocol and security invariants

- V1, V2, and V3 artifacts remain distinct wire formats.
- V1/V2 canonical payloads, signature bytes, timestamps, and seal semantics are unchanged.
- Parsing and verification dispatch from the declared version; no downgrade retry is permitted.
- Embedded keys prove cryptographic consistency, not signer identity.
- Caller-trusted signer and sealer keys are required when an application needs identity assurance.
- V3 migration evidence confirms exact-byte preservation only; it does not verify historical signatures.

See [V3_COMPATIBILITY_MATRIX.md](./V3_COMPATIBILITY_MATRIX.md), [V2_COMPATIBILITY_MATRIX.md](./V2_COMPATIBILITY_MATRIX.md), and [SECURITY.md](./SECURITY.md) for the complete compatibility and security contract.

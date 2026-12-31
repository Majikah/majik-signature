# Migrating from V1/V2 to Majik Signature V3

V3 is the planned protocol for the **3.0.0** major release. During the implementation period, the published package version and package-root signing default remain on V2. Use the explicit V3 handler and package subpath to evaluate the new protocol without changing current V1/V2 production behavior.

## Explicit V3 entry point

~~~ts
import { MajikSignature } from "@majikah/majik-signature";

const expectedSigner = MajikSignature.v3.expectedSignerFromKey(key);
const envelope = await MajikSignature.v3.createEnvelope(content, key, {
  signers: { mode: "open" },
  algorithms: { mode: "issuer" },
});

const verified = await MajikSignature.verify(content, envelope.signatures[0], expectedSigner);
~~~

The V3 package entry point is `@majikah/majik-signature/v3`. The `MajikSignature.v3` handler and `V3` namespace expose the same protocol-specific models and operations.

## Create an issuer policy and co-sign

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

const completed = await MajikSignature.v3.coSign(
  fileBytes,
  envelope,
  coSignerKey,
);
~~~

Each V3 signature includes the same mandatory `policyHash`. The envelope rejects co-signatures that do not authenticate the issuer's exact policy commitment.

## Embedded and detached file workflows

~~~ts
const signed = await MajikSignature.v3.signFile(file, issuerKey, {
  policy: {
    signers: { mode: "open" },
    algorithms: { mode: "issuer" },
  },
});

const result = await MajikSignature.v3.verifyFile(signed.blob, {
  expectedSigners: [issuerDescriptor],
  requireTrustedSigners: true,
});
~~~

For a detached sidecar, use `signFileDetached()` and `verifyFileDetached()`. V3 verification hashes the actual file bytes after the format adapter strips its embedded metadata.

## Authenticated seal

~~~ts
const sealed = await MajikSignature.v3.sealFile(signed.blob, issuerKey);
const sealResult = await MajikSignature.v3.verifySealFile(sealed.blob, {
  expectedSealer: issuerDescriptor,
});
~~~

The V3 seal contains a V3 signature over a domain-separated seal payload. An embedded key may prove cryptographic consistency, but the application must supply an independently trusted sealer descriptor to establish signer trust.

## Preserve V1/V2 artifacts

Do not change a legacy record's version field or reconstruct an old signature using V3 canonical bytes. Preserve its exact bytes:

~~~ts
import {
  preserveLegacyArtifactForV3,
  verifyLegacyArtifactEvidenceV3,
} from "@majikah/majik-signature/v3";

const evidence = preserveLegacyArtifactForV3(originalMjksigBytes, {
  sourceVersion: 2,
  sourceEncoding: "mjksig",
});

const bytePreservation = verifyLegacyArtifactEvidenceV3(evidence);
// A successful result checks only that the preserved bytes match their digest.
~~~

Call the V1 or V2 verifier for the preserved artifact. The preservation helper does not reissue, migrate, or verify the old signature.

## Compatibility and scope

The V3 implementation leaves historical V1/V2 signature payloads, hash domains, seals, and default verification behavior untouched. Root record verification dispatches by the explicit record version. V3 parsing does not fall back to a different protocol after failure.

V3 support in this implementation covers records, envelopes, policy-bound co-signatures, quorum evaluation, authenticated seals, deterministic CBOR/MJKSIG, supported-format embedded/detached files, and legacy byte-preservation evidence. V3 MJKSMAP batch, SignRoom, TSA, archive-revision, anchor, and CLI workflows are not yet switched to V3. The package root and CLI remain V2-default until the 3.0.0 release gate is complete.

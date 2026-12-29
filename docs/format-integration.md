# Format integration architecture

Majik Signature is the shared signing-primitive layer. It must not depend on
MajikX509 or MajikPAdES. The format packages depend on Majik Signature and
Majik Key, and translate their standards-defined structures into the exact
bytes that are passed to the primitive signer.

## Dependency direction

```text
@majikah/majik-key
        |
        v
@majikah/majik-signature
        |                         |
        v                         v
@majikah/majik-x509         @majikah/majik-pades
```

There is no dependency between MajikX509 and MajikPAdES. Both consume the same
algorithm registry, key-custody adapter, raw-byte primitives, and ECDSA
encoding helpers from Majik Signature.

## Naming and ownership

Use format-specific names in the format packages:

- `MajikX509.signCertificate()` and `MajikX509.verifyCertificate()` create
  and verify X.509 certificates. CSR operations should have explicit names
  such as `createCertificateSigningRequest()` and
  `verifyCertificateSigningRequest()`; a CSR is not an issued certificate.
- `MajikPAdES.signPAdES()` and `MajikPAdES.verifyPAdES()` operate on PDF
  documents and their PAdES signature structures.
- Do not add `signX509()`, `signCertificate()`, `signPAdES()`, or similar
  format workflows to Majik Signature. Those methods would make the primitive
  package own ASN.1 certificate semantics or PDF/CMS profile rules.

## Shared primitives

`MajikSignature.signBytes(message, key, { keyId })` signs the exact supplied
bytes with one registered algorithm and returns raw signature bytes.
`MajikSignature.verifyBytes(message, signature, publicKey, { keyId })`
verifies those bytes using a caller-supplied public key. Trust decisions remain
with the caller. `MajikSignature.publicKeyFromMajikKey(key, keyId)` returns a
detached public-key copy.

The primitive registry uses fixed-width compact `r || s` ECDSA signatures.
X.509 and CMS require the DER-encoded ASN.1 `Ecdsa-Sig-Value` structure.
Use `MajikSignature.encodeEcdsaDerSignature()` and
`MajikSignature.decodeEcdsaDerSignature()` at that boundary. These helpers
cover P-256, P-384, P-521, secp256k1, and the registered Brainpool curves.
They do not create SubjectPublicKeyInfo or certificate AlgorithmIdentifier
structures.

The `MajikKeySignatureAdapter` remains available for custody integrations.
It validates that a requested KeyId is an enabled signature key, binds
references to the Majik Key account fingerprint, gives callbacks a temporary
private-key copy, and wipes that copy after the operation.

## Majik Key composite keypair semantics

Majik Key 1.6.0 also exposes `composeKeypair()` for packaging multiple
available keypairs into an ordered, length-delimited MJKC bundle. This is a
key-container utility, not a registered `KeyId`, a cryptographic composite
signature algorithm, or an implicit AND/OR signature policy.

Do not pass a generic composed bundle to `signBytes()` as though it were one
algorithm, and do not infer a signature combiner from its `cmp:` label.
Consumers should select a concrete component KeyId when the target format
defines one signature algorithm. Where a standard or application protocol
requires multi-algorithm signatures, the dependent format package must define
the exact signed-message construction, component ordering, algorithm
identifiers, signature container, and all-components verification policy.
Registered RFC 10073 composite algorithms remain separate single-KeyId
handlers with their own construction rules.

## Algorithm mapping and format parameters

Majik Key 1.6.0 adds namespaced classical KeyIds. Majik Signature registers
Ed448, ECDSA P-256/P-384/P-521, secp256k1, Brainpool P-256/P-384/P-512, and
RSA-2048/3072/4096. X448 is deliberately excluded from the signature registry:
it is a key-agreement algorithm.

RSA KeyIds identify modulus size, not a padding/hash tuple. Raw signing APIs
accept explicit `rsa` options for RSA-PSS or PKCS#1 v1.5 and SHA-256/384/512.
The default is RSA-PSS with SHA-256 and a digest-length salt. Format adapters
must encode the exact matching algorithm parameters into their certificate
or CMS structures, and pass the same parameters to verification.

The versioned Majik Signature record currently has no per-signature RSA
parameter field. It therefore uses the deterministic default RSA-PSS/SHA-256
configuration for RSA KeyIds. Do not assume a custom `signBytes()` RSA
configuration can be represented by a V2 Majik Signature record.

The Majik Key registry marks RSA, secp256k1, and Brainpool algorithms as
experimental. Their inclusion in the primitive registry preserves that status;
it does not imply production PKI eligibility, constant-time RSA key generation,
FIPS 140 validation, or an independent implementation audit. The format SDK
must apply its own algorithm eligibility policy.

## Example

```ts
import { KeyId } from "@majikah/majik-key";
import { MajikSignature } from "@majikah/majik-signature";

const publicKey = MajikSignature.publicKeyFromMajikKey(account, KeyId.ECDSA_P256);
const rawSignature = await MajikSignature.signBytes(canonicalBytes, account, {
  keyId: KeyId.ECDSA_P256,
});
const derSignature = MajikSignature.encodeEcdsaDerSignature(
  KeyId.ECDSA_P256,
  rawSignature,
);
const valid = await MajikSignature.verifyBytes(
  canonicalBytes,
  MajikSignature.decodeEcdsaDerSignature(KeyId.ECDSA_P256, derSignature),
  publicKey,
  { keyId: KeyId.ECDSA_P256 },
);
```

The example demonstrates primitive reuse only. The dependent X.509 or PAdES
package remains responsible for constructing and validating its complete
standards-defined structure.

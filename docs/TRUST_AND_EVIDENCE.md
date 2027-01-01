# Trust, Verification, and Evidence Preservation

This guide combines the SDK's caller-configured trust lifecycle with application-owned long-term evidence preservation. It does not define an archival service, external trust directory, or independent trusted-time service.

## Caller-configured trust lifecycle


### Scope

V3 signature verification separates three questions:

1. **Cryptographic validity:** do the signature bytes verify against the public keys committed by the record?
2. **Identity and authorization:** does an independently configured source recognize the signer and authorize the requested role?
3. **Key lifecycle:** are all public keys in the exact signed key set currently reported active, retired, revoked, or unknown?

The first question is answered by the cryptographic verifier. The second and third require caller-supplied trust data. An embedded key, fingerprint, signer timestamp, or policy commitment does not independently establish identity, authorization, revocation status, or trusted time.

### Explicit trust providers

Applications may pass a `TrustProvider` to V3 envelope verification. The SDK does not instantiate a provider, discover trust material, or make network requests by default. The provider may read an application-managed trust store or perform an explicitly chosen remote lookup.

```ts
import type { TrustProvider } from "@majikah/majik-signature";

const trustProvider: TrustProvider = {
  async resolveSigner({ signerId, purpose, algorithms, signedAt, verificationTime }) {
    // Resolve this identity from an application-controlled trust source.
    const entry = await loadTrustedSigner(signerId);

    if (!entry) return undefined;

    return {
      signerId: entry.signerId,
      identityStatus: entry.identityStatus,
      authorizedPurposes: entry.authorizedPurposes,
      ...(entry.authorizationValidFrom ? { authorizationValidFrom: entry.authorizationValidFrom } : {}),
      ...(entry.authorizationValidUntil ? { authorizationValidUntil: entry.authorizationValidUntil } : {}),
      keys: entry.keys
        .filter((key) => algorithms.includes(key.id))
        .map((key) => ({
          id: key.id,
          publicKey: key.publicKey,
          status: key.status,
          ...(key.validFrom ? { validFrom: key.validFrom } : {}),
          ...(key.validUntil ? { validUntil: key.validUntil } : {}),
          ...(key.retiredAt ? { retiredAt: key.retiredAt } : {}),
          ...(key.revokedAt ? { revokedAt: key.revokedAt } : {}),
        })),
      sourceId: "application-trust-store",
    };
  },
};

const result = await envelope.verify({
  trustProvider,
  requireTrustedSigners: true,
  requireTrustedSealer: true,
});
```

The `loadTrustedSigner` function above is application code, not an SDK function. The provider must return the complete public-key set corresponding to the signed record; filtering out required keys will correctly produce a key-set mismatch.

When `expectedSigners` or `expectedSealer` is supplied directly, that explicit descriptor takes precedence for the corresponding role. Otherwise, the verifier invokes the provider with the signer fingerprint, role, algorithm IDs, the record's asserted signedAt, and the caller-selected verificationTime. These times let the application resolve current status and lifecycle windows; signedAt is not trusted time. Provider exceptions propagate to the caller; a missing resolution is reported as `unknown`.

V3 envelope verification requires caller-trusted signers by default. The
`expectedSigners` descriptors or a `trustProvider` should cover every
participant whose identity is required. Embedded-key-only acceptance is an
explicit compatibility mode via `allowEmbeddedSigners: true`; it does not
make an embedded identity trusted and never satisfies trusted required-signer
or quorum constraints. Setting `requireTrustedSigners: true` explicitly
retains strict verification even when the compatibility option is present.

### Parsing is not verification

`MajikSignatureEnvelopeV3.fromJSON()` and `fromCBOR()` are deserialization
boundaries, not trust decisions. They validate the bounded wire structure,
but a structurally valid envelope can still contain a broken issuer-policy
commitment, invalid signing-order chain, or other semantic verification
failure. Such an object may be returned so the caller can inspect the
verification result instead of having semantic failure hidden as a parse
exception.

Do not display a parsed signer list, issuer policy, required-signer claim,
signing order, or seal as authenticated evidence merely because
`fromJSON()` or `fromCBOR()` succeeded. Before presenting those claims as
verified, call `verify()` with the original content bytes when content
verification is required, and supply caller-owned `expectedSigners` or a
`trustProvider` for every identity the application relies on. Check the
returned cryptographic, policy, signing-order, content, signer-trust, and
seal outcomes according to the application's policy. Commitment-only
verification does not independently prove that a separately supplied PDF or
other file matches the signed content digest.

### Evaluation outcomes

A provider resolution includes an identity status, authorized purposes, and a status for each key:

| State | Meaning in the current V3 verifier |
|---|---|
| `trusted` identity | The configured source recognizes the identity. |
| `untrusted` identity | The configured source explicitly rejects the identity. |
| `unknown` identity | The source cannot establish an identity decision. |
| `active` key | The provider currently reports the key active; validity bounds are still checked against the asserted signing time. |
| `retired` key | The current key state is retired. A signature predating retiredAt may be temporally valid, but overall trust remains unknown until that signing time is independently authenticated. |
| `revoked` key | A signature at or after revokedAt is untrusted. A purported earlier signature remains unknown until trusted-time evidence is available. |
| `unknown` key | Key lifecycle cannot be established, so trust remains indeterminate. |

The key set must match by KeyId and public-key bytes, with no missing, extra, duplicate, or substituted key. The requested purpose must appear in `authorizedPurposes` (currently `signer`, `sealer`, `policy-issuer`, or `timestamp-authority`).

Each V3 envelope signer result includes a `trustEvaluation` object with a machine-readable status, identity/authorization/key-set booleans, per-key states, reason codes, and an optional provider source identifier. The seal result includes the corresponding sealer evaluation.

Cryptographic validity is not rewritten by a failed or unavailable trust lookup. The envelope result keeps `cryptographicallyValid`, `trusted`, policy satisfaction, and final `valid` as separate outcomes. For V3, final `valid` is false by default when any signer is not caller-trusted. Required-signer and quorum checks use trusted identities even when embedded-key compatibility is explicitly enabled. Use `requireTrustedSealer` when application policy also requires caller-backed sealer identity.
 Use `requireSealed: true` when a V3 seal must be present, and combine it with
`requireTrustedSealer: true` plus a caller-trusted `expectedSealer` or trust
provider when the sealer's identity matters. `expectedPolicyHash` pins the
canonical issuer policy to an application-owned digest. Merely accepting
`allowEmbeddedSigners: true` verifies signatures against their included
keys; it does not authenticate signer identity or authorization.


Legacy V2 hash-only seal metadata always reports `authenticated: false`,
even if the digest matches. Consuming applications must check
`authenticated === true` before using a seal as authenticated evidence; never
treat `valid: true` on a V2 seal as proof of signer identity or approval.

### Time-aware lifecycle evaluation

A provider may attach canonical ISO 8601 UTC timestamps to key and purpose
authorizations:

- validFrom / validUntil: key signing-validity interval.
- retiredAt / revokedAt: effective retirement or revocation instant.
- authorizationValidFrom / authorizationValidUntil: purpose-specific
authorization interval.

The SDK compares these values with the record's asserted signing timestamp
and passes both signedAt and verificationTime to the provider. The result
preserves both the provider's current key state and the per-key
validAtSigning outcome.

**Historical time is fail-closed.** If a signature claims to predate key
retirement/revocation or an expired key/authorization interval, the evaluator
may report that it is valid at the asserted signing time, but the overall
trust result is unknown and `timeEvidenceRequired` is true until independent
trusted-time evidence is verified. A V3 record's self-asserted timestamp
string cannot prove when it was signed and cannot alone grandfather a
historical signature.

V3 timestamp tokens provide this evidence only when all of the following are
true: the token is attached to the signer record; its digest scope is
`signature`; the attestation digest matches the exact V3 signature
representation; its nested TSA signature verifies; freshness checks pass; and
the TSA identity/key is trusted for the `timestamp-authority` purpose through
an explicit expected-TSA descriptor or `TrustProvider`. A content-scope token
does not establish when the signature record itself existed.

V3 envelope verification reports TSA token validity and TSA trust separately.
Set `requireTrustedTimestamps: true` to require every signer to have a valid,
trusted, signature-scope token. The token's optional `accuracyMs` field is
signed TSA metadata, not independent proof of clock accuracy. A request ID
and random nonce are signed into the response and can be checked against the
saved `MajikTSARequestV3`; global one-time use/replay prevention remains a
service-side state-management responsibility.

### Signature algorithm lifecycle policy

Algorithm policy is separate from the local signature-handler registry and
from signer identity/key trust. An application may pass a
`SignatureAlgorithmPolicyProvider` to V3 signing, verification, envelope,
seal, and timestamp operations. The provider resolves each algorithm for the
requested operation:

| Status | New signing | Historical verification |
|---|---|---|
| `active` | Allowed | Allowed |
| `verify-only` | Denied | Allowed |
| `disabled` | Denied | Denied |
| `unknown`, missing or malformed | Denied | Denied |

A provider exception or missing policy is fail-closed when a provider is
configured. Without an algorithm-policy provider, existing local registry
behavior is retained. The SDK does not discover policy sources or perform
network lookups implicitly. The provider is responsible for the application's
algorithm deprecation, compromise, and archival policy.

This policy does not claim that an algorithm is approved by a regulator or
standard, and it does not rewrite a historical signature's payload or
algorithm list. A verifier can still report that a record is malformed or
cryptographically invalid independently of lifecycle policy.

### Lifecycle work still to come

The current #40 implementation now includes explicit signer/sealer/TSA provider
resolution, time-aware key and authorization evaluation, V3 timestamp tokens,
and caller-controlled algorithm lifecycle policy. Remaining assurance work
includes defining stronger operational compromise-time rules, preserving
long-term verification material and policy evidence, and completing external
protocol/security review.

Do not treat the signed `timestamp` string in a V3 record as a trusted time
source. Historical acceptance requires a verified, trusted signature-scope V3
timestamp token (or another independently verified trusted-time evidence
source) and an explicit caller policy.


---

## Long-term evidence preservation


**Scope:** Application-owned archival practice for Majik Signature V1, V2, and V3 artifacts.  
**Status:** Guidance only; this document does not define a new wire format or claim that the SDK implements an archival service.

### 1. Preserve the original evidence

For each signed object, retain the exact original content bytes or a durable, immutable content-addressed reference to those bytes. Record the digest algorithm identifier, digest bytes, object length, media type (as advisory metadata), and the time and method by which the object was ingested. Do not substitute a later re-export, normalized document, re-encoded image, or current revision for the bytes that were actually signed.

Retain the versioned signature material exactly as received or generated:

- V1/V2/V3 signature records and envelopes, including their original logical protocol versions and serialized bytes.
- Embedded and detached envelope forms, including the exact detached `.mjksig` artifact where applicable.
- V1/V2/V3 timestamp requests and tokens. For V3, retain the original request ID, nonce, requested digest scope, request payload, and corresponding token.
- V3 revision descriptors and chain entries, plus the original bytes for every revision when historical content verification is required.
- V3 signing-order attestations as separate records alongside the exact envelope they target.
- V3 chain-anchor requests and the evidence returned by the chain integration, including the provider's verifiable transaction-inclusion and finality proof where available. A transaction ID or a locally asserted status string alone is insufficient.
- Legacy V1/V2 seal and anchor records without converting them into V3 records.

Never rewrite historical signatures or tokens to make them appear to use a newer protocol version. Preserve migration metadata separately from the original artifact.

### 2. Preserve the trust context used for each decision

A cryptographically valid signature is not, by itself, proof of real-world identity, authorization, trusted time, or current key status. Where an application relies on external trust, preserve the trust evidence used at verification time:

- Signer, sealer, policy-issuer, and TSA identity references and complete public-key sets.
- The trust provider/source identifier, retrieval or observation time, and version or identifier of the trust snapshot.
- Purpose authorizations and their validity windows.
- Key activation, validity, retirement, and revocation/compromise evidence, including the effective time and the source of that information.
- Applicable policy documents, policy hashes, required-signer/quorum settings, and policy/schema versions.
- Revocation material or authenticated provider responses (for example, signed status responses or CRL/OCSP evidence) when those systems are part of the application's trust model.
- Trusted TSA identity/key evidence and the original timestamp request/response binding; preserve whether the token covered content or the signature attestation.

A self-asserted signing timestamp, signed accuracy metadata, or an embedded public key must not be archived as if it were independently verified evidence.

### 3. Preserve the verification context

Store a derived verification report containing the SDK/package version, protocol version, runtime/build identifier where available, verifier configuration, trust-provider snapshot identifiers, algorithm lifecycle policy, verification time, and each distinct outcome (cryptographic validity, content validity, policy, identity, authorization, trusted time, and external anchoring).

The report is an audit index, not primary evidence. A future verifier must be able to recompute the result from the retained original bytes, signature material, trusted key material, policy, and external evidence. Retain enough information to identify the exact algorithm registry and verification policy used; do not assume that today's policy or registry was the one applied historically.

Never place private signing keys, mnemonic phrases, passphrases, API tokens, or unrelated credentials in an evidence archive.

### 4. Storage and operational controls

Applications should use a content-addressed manifest whose entries bind each evidence object to its digest, length, media type, protocol/version, and retention metadata. Authenticate that manifest independently; an unkeyed checksum is useful for corruption detection but does not authenticate the archive's authority.

Use immutable or write-once retention where legal and operationally appropriate, access controls with separation of duties, independently administered backups, and periodic restore/verification exercises. Record custody transfers and administrative actions. Protect both online and offline copies against deletion, replacement, rollback, and unauthorized disclosure. Define retention, privacy, legal-hold, and disposal requirements for the application domain rather than assuming a universal retention period.

For large revision histories, store original revision bytes separately under immutable content-addressed identifiers and preserve the complete V3 revision-chain records that bind them. Preserve detached order attestations and external anchor evidence as separate objects linked to the exact envelope/seal snapshot.

### 5. Algorithm and trust lifecycle

When an algorithm becomes verify-only, deprecated, or disabled for new signatures, retain its historical implementation/version context and original evidence for as long as the application's retention policy requires. Do not re-sign, alter, or silently upgrade the archived historical object.

Where an application adds renewed timestamps, new trust snapshots, or a later external anchor, attach that evidence as a new, separately verifiable record linked to the original object. Keep prior evidence and its original verification context. A renewal does not retroactively establish facts that were never supported by the earlier evidence.

### 6. SDK boundary

Majik Signature supplies versioned signing, verification, timestamp, revision-chain, signing-order, and chain-anchor protocol APIs as documented in the relevant specifications. It does **not** provide a general-purpose long-term archival bundle format, storage backend, immutable-retention service, trusted trust-bundle distribution service, global revocation monitor, backup system, or legal-retention enforcement. The application owns those responsibilities and must provide original bytes and independently trusted external evidence when it needs stronger historical claims.

See also [TRUST_LIFECYCLE.md](#caller-configured-trust-lifecycle), [TSA_SPEC.md](./TSA_SPEC.md), [V3_REVISION_ORDER_ANCHOR_SPEC.md](./V3_PROTOCOL_SPEC.md), and [SECURITY.md](../SECURITY.md).

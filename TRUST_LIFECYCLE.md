# Caller-configured trust lifecycle

## Scope

V3 signature verification separates three questions:

1. **Cryptographic validity:** do the signature bytes verify against the public keys committed by the record?
2. **Identity and authorization:** does an independently configured source recognize the signer and authorize the requested role?
3. **Key lifecycle:** are all public keys in the exact signed key set currently reported active, retired, revoked, or unknown?

The first question is answered by the cryptographic verifier. The second and third require caller-supplied trust data. An embedded key, fingerprint, signer timestamp, or policy commitment does not independently establish identity, authorization, revocation status, or trusted time.

## Explicit trust providers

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

## Evaluation outcomes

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

Cryptographic validity is not rewritten by a failed or unavailable trust lookup. The envelope result keeps `cryptographicallyValid`, `trusted`, policy satisfaction, and final `valid` as separate outcomes. Set `requireTrustedSigners` and/or `requireTrustedSealer` when application policy requires caller-backed trust.

## Time-aware lifecycle evaluation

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

## Signature algorithm lifecycle policy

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

## Lifecycle work still to come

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

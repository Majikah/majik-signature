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
trust result is unknown and timeEvidenceRequired is true until a separate
trusted-time attestation or equivalent evidence is verified. A V3 record's
self-asserted timestamp string cannot prove when it was signed and cannot
alone grandfather a historical signature. The V3-native timestamp-attestation
and trusted-time integration remain outstanding work in #40.

## Lifecycle work still to come

This increment implements explicit provider resolution and current key-state evaluation. The following parts of workstream #40 remain separate and are not implied by this API:

- Trusted-time evidence and historical acceptance for retired or revoked keys.
- Effective-time and compromise-time semantics for revocation.
- Algorithm lifecycle policy separating permission for new signing from historical verification.
- V3-native timestamp attestations, nonce/request binding, TSA key lifecycle, and long-term evidence preservation.
- Root/CLI inspect and verification presentation for the expanded trust outcomes.

Do not treat the signed `timestamp` string in a V3 record as a trusted time source. Historical acceptance must wait for a separately verified timestamp or equivalent evidence and an explicit caller policy.

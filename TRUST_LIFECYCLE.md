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
  async resolveSigner({ signerId, purpose, algorithms }) {
    // Resolve this identity from an application-controlled trust source.
    const entry = await loadTrustedSigner(signerId);

    if (!entry) return undefined;

    return {
      signerId: entry.signerId,
      identityStatus: entry.identityStatus,
      authorizedPurposes: entry.authorizedPurposes,
      keys: entry.keys
        .filter((key) => algorithms.includes(key.id))
        .map((key) => ({
          id: key.id,
          publicKey: key.publicKey,
          status: key.status,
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

When `expectedSigners` or `expectedSealer` is supplied directly, that explicit descriptor takes precedence for the corresponding role. Otherwise, the verifier invokes the provider with the signer fingerprint, role, and algorithm IDs used by the record. Provider exceptions propagate to the caller; a missing resolution is reported as `unknown`.

## Evaluation outcomes

A provider resolution includes an identity status, authorized purposes, and a status for each key:

| State | Meaning in the current V3 verifier |
|---|---|
| `trusted` identity | The configured source recognizes the identity. |
| `untrusted` identity | The configured source explicitly rejects the identity. |
| `unknown` identity | The source cannot establish an identity decision. |
| `active` key | The key is eligible for the requested trust purpose. |
| `retired` key | Historical status is indeterminate; current code does not grandfather it based on a signer-asserted timestamp. |
| `revoked` key | The signer is untrusted for this verification. |
| `unknown` key | Key lifecycle cannot be established, so trust remains indeterminate. |

The key set must match by KeyId and public-key bytes, with no missing, extra, duplicate, or substituted key. The requested purpose must appear in `authorizedPurposes` (currently `signer`, `sealer`, `policy-issuer`, or `timestamp-authority`).

Each V3 envelope signer result includes a `trustEvaluation` object with a machine-readable status, identity/authorization/key-set booleans, per-key states, reason codes, and an optional provider source identifier. The seal result includes the corresponding sealer evaluation.

Cryptographic validity is not rewritten by a failed or unavailable trust lookup. The envelope result keeps `cryptographicallyValid`, `trusted`, policy satisfaction, and final `valid` as separate outcomes. Set `requireTrustedSigners` and/or `requireTrustedSealer` when application policy requires caller-backed trust.

## Lifecycle work still to come

This increment implements explicit provider resolution and current key-state evaluation. The following parts of workstream #40 remain separate and are not implied by this API:

- Trusted-time evidence and historical acceptance for retired or revoked keys.
- Effective-time and compromise-time semantics for revocation.
- Algorithm lifecycle policy separating permission for new signing from historical verification.
- V3-native timestamp attestations, nonce/request binding, TSA key lifecycle, and long-term evidence preservation.
- Root/CLI inspect and verification presentation for the expanded trust outcomes.

Do not treat the signed `timestamp` string in a V3 record as a trusted time source. Historical acceptance must wait for a separately verified timestamp or equivalent evidence and an explicit caller policy.

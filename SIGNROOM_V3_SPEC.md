# Majik SignRoom V3

**Status:** Implemented V3 SDK context and verification model  
**Logical schema:** 3  
**Canonical context domain:** `majikah-signroom-context-v3:`

## 1. Scope

SignRoom V3 is a context-bound multi-participant signing workflow built on V3 signature envelopes. It preserves the existing V2 SignRoom model and creates a separate V3 context commitment. Session metadata is not trusted merely because it is supplied alongside a signature.

Each participant receives a distinct challenge and an immutable session-policy digest. The V3 signature record commits the resulting context hash through its signed `sessionContextHash` field.

## 2. Participant context

The authoritative application/session service supplies:

```ts
interface MajikSessionSigningContextV3 {
  version: 3;
  sessionId: string;
  challengeId: string;
  policyHash: MajikHashJSON;
}
```

Identifiers are bounded, non-empty strings. The policy hash is an algorithm-tagged MajikHash representing the immutable session policy snapshot. The challenge ID is participant-specific and must be unique within the session.

## 3. Canonical commitment

The V3 context payload is the UTF-8 domain separator `majikah-signroom-context-v3:` followed by deterministic-CBOR encoding of:

- `version: 3`
- `sessionId`
- `challengeId`
- CBOR-native algorithm-tagged `policyHash`

The selected MajikHash digest of that byte sequence is placed in the participant's V3 signature `sessionContextHash` before the signature is created. Changing the session, challenge, or policy hash changes the signed V3 preimage and invalidates that participant signature.

## 4. Session invariants

A valid V3 SignRoom envelope requires:

1. An authoritative context for every envelope participant.
2. Exactly one context per distinct signer identity; no missing or extra context entries.
3. One common `sessionId`.
4. One common immutable `policyHash`.
5. A distinct `challengeId` for every participant.
6. The exact context hash independently recomputed and matched to each participant's signed `sessionContextHash`.
7. V3 envelope cryptographic, policy, signer trust, sealer, and optional TSA requirements to pass.

The verifier accepts the authoritative context map from the caller. It does not infer session state or authorization from embedded envelope metadata.

## 5. API

`MajikSignatureSessionV3.createEnvelope()` creates the issuer signature with the issuer's session context committed. `coSign()` adds a participant signature with that participant's independently supplied context. `verifyEnvelope()` validates all context invariants and then verifies the envelope.

File-level `signFile()`, `signFileDetached()`, `verifyFile()`, and `verifyFileDetached()` provide the matching V3 file workflows. The underlying V3 envelope may also carry signer TSA tokens; timestamp trust remains governed by V3 TSA verification policy.

## 6. Challenge replay boundary

The challenge ID is signed into the participant context commitment. The library checks uniqueness across the supplied session participant set. It does not maintain a server-side challenge database and cannot determine whether a challenge was used in a different session or request. The SignRoom service must atomically issue and consume one-time challenges, enforce expiry, and preserve the authoritative policy/context records.

## 7. Compatibility

V2 SignRoom retains its V2 context hash, payload, TSA, and verification formats. V3 session contexts are explicitly versioned and domain-separated. No V2 session record is silently upgraded or reinterpreted as V3.

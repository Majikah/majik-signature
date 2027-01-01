# Majik Signature V3 Protocols

> This guide consolidates the V3 signature record, authenticated envelope, SignRoom session, revision-chain, signing-order, and external anchor protocols implemented by the SDK. It describes this implementation; it is not a separate standards publication or a certification claim.

## Signature records and authenticated envelopes


**Status:** Implementation specification aligned with the Majik Signature 3.0.1 SDK.

### 1. Version model

Majik Signature has several deliberately independent version numbers:

| Layer | V3 value | Meaning |
| --- | ---: | --- |
| Signature record | `version: 3` | Version of the logical signer record |
| Signed payload | `payloadVersion: 3` | Version of the exact bytes covered by each signature primitive |
| Multi-signer envelope | `version: 3` | Version of policy, signer collection, and seal semantics |
| CBOR logical encoding | Deterministic CBOR | Canonical encoding used by V3 cryptographic preimages and V3 CBOR bodies |
| MJKSIG container header | `2` | Existing CBOR transport encoding; this is not the logical protocol version |
| Embedded CBOR marker | Existing shared marker | The inner envelope's `version` selects V1, V2, or V3 |

The implementation baseline for this document is **Majik Signature 3.0.1**. The package release number is independent of the logical V3 wire version. Neither the package version nor this implementation guide is a claim of independent cryptographic certification.

### 2. Deterministic CBOR profile

V3 uses RFC 8949 core deterministic CBOR ordering for cryptographic preimages and V3 CBOR serialization. The implemented profile intentionally accepts a smaller value set:

- `null`, booleans, safe signed integers, UTF-8 text strings, byte strings, dense arrays, and plain string-keyed maps.
- Integer and length headers must use their shortest valid representation.
- Map entries are ordered by the encoded key's length, then bytewise lexical order.
- Indefinite-length items, floating-point numbers, tags, sparse arrays, custom prototypes, accessors, unsupported values, and trailing top-level CBOR documents are rejected.
- Parsing re-encodes and byte-compares the complete value. A document that parses but is not already in deterministic V3 form is rejected.

This is an application profile, not a general-purpose CBOR canonicalization service. V1 and V2 retain their historical JSON/CBOR preimages and are not reserialized under V3 rules.

Public helpers are `encodeDeterministicCBOR()` and `decodeDeterministicCBOR()` from the `./cbor` package entry point.

### 3. V3 signature record

A V3 record has:

- `version: 3` and `payloadVersion: 3`;
- a 32-byte signer fingerprint;
- an exact, sorted set of selected KeyIds and corresponding public keys;
- an algorithm-tagged content digest;
- one signature value for every selected algorithm;
- a mandatory algorithm-tagged `policyHash`;
- optional content type, expiry, version-chain commitment, session-context commitment, and authenticated predecessor commitment (`previousSignatureHash`) fields.

The canonical signing payload is:

1. The UTF-8 domain prefix `majik-signature-v3:`.
2. A deterministic-CBOR map with the version, signer fingerprint bytes, sorted KeyIds, matching public-key bytes, canonical timestamp, content type (or explicit `null`), content digest, policy digest, and optional commitments.

All algorithms selected by a signer sign the exact same payload bytes. Commitment-only verification checks each signer's signature over its own content-digest descriptor; it does not prove that every signer refers to the same original bytes. Applications requiring a common detached object must provide those bytes and verify every participant's digest against them. The parser requires unique and identically ordered KeyIds and keys, canonical Base64 in JSON representations, algorithm-specific key/signature lengths, and a valid mandatory policy hash. A V3 verifier never retries an invalid V3 record as V1 or V2.

### 4. Issuer policy and co-signer commitments

A V3 envelope has one immutable policy. Its normalized policy contains:

- `version: 3`;
- `issuerSignerId`;
- the issuer's sorted `issuerAlgorithms`;
- a signer admission rule (`open` or a public-key allowlist);
- an algorithm rule (`open`, `issuer`, or an allowlist);
- optional required signer fingerprints;
- optional minimum distinct-signer quorum.

The policy commitment is the selected digest over:

1. The UTF-8 domain prefix `majik-envelope-policy-v3:`.
2. Deterministic CBOR of `{ v: 3, policy }`.

The issuer must sign first. Its first signature must use the policy's exact issuer algorithm set and include the policy commitment. Every subsequent V3 co-signer must include the same `policyHash` in that co-signer's own canonical signature payload. Thus the issuer and every co-signer independently authenticate the same policy commitment; there is no issuer-only commitment that later co-signers can omit.

When `algorithms.mode` is `issuer`, every participant uses the exact issuer algorithm set. When it is `allowlist`, each participant's set must be a subset of the committed allowed set. When it is `open`, the policy does not restrict participant algorithm sets beyond the registered signature handlers and the record's own exact key/signature binding.

Required signers must be members of an allowlist when a signer allowlist is used. Quorum counts distinct signer fingerprints, not signature records or algorithm components. Caller-required signers and quorum are additive; they cannot weaken the issuer's committed rules.

### 5. Authenticated envelope seals

A V3 seal is not just a recomputable envelope hash. It contains:

- a digest of a deterministic-CBOR snapshot of the unsealed V3 envelope;
- the seal timestamp and sealer fingerprint;
- a normal V3 signature record made by that sealer over the domain-separated seal payload.

The snapshot uses the `majik-envelope-snapshot-v3:` domain. The signer-authenticated seal payload uses `majik-envelope-seal-v3:` and commits to the snapshot digest, timestamp, sealer fingerprint, and the same envelope policy hash. The seal signature itself is therefore verified as a V3 signature, not inferred from the presence of a digest.

The sealer must be a participant in the envelope and must use the public-key set already associated with that participant. The seal can be cryptographically valid with embedded keys while still not being caller-trusted. Applications that need trusted sealer identity must supply `expectedSealer` and require trusted-sealer verification.
When a seal is mandatory, verification must set `requireSealed: true`.
Identity-sensitive workflows must additionally set
`requireTrustedSealer: true` and provide caller-owned sealer trust. A caller
may supply `expectedPolicyHash` to pin the exact canonical issuer policy.


A sealed V3 envelope is immutable: it cannot accept another co-signature.

### 6. Verification result semantics

V3 separates cryptographic verification, policy satisfaction, and trust:

- `cryptographicallyValid` reports signature, policy-commitment integrity, and seal cryptographic integrity.
- `verificationMode: "content" | "commitment"` and `contentVerified` explicitly report whether original content bytes were supplied and checked. Commitment-only verification does not prove that a separate file matches the signed digest.
- `policyEvaluation.satisfied` reports whether issuer and caller requirements are met by verified signer identities.
- `policyEvaluation.trustedSatisfied` reports whether the required identities and quorum are met by caller-trusted keys.
- `trusted` is not inferred from a self-contained public key. The application supplies expected signer/sealer descriptors from an independent trust source.

For record-only verification, the signed digest and signature payload are checked. For file verification, the actual stripped file bytes are also hashed and compared against the signed content digest.

### 7. Containers and embedding

V3 JSON is accepted for application inspection and interchange. V3 cryptographic CBOR and serialized V3 envelope CBOR must be deterministic. The standard MJKSIG binary container continues to use the existing CBOR container header version (2); its inner envelope carries logical version 3. This avoids conflating the transport encoding with the cryptographic protocol version.

Supported format adapters embed a shared CBOR transport marker followed by Base64-encoded deterministic V3 envelope CBOR. The V3 parser requires the inner schema version to equal 3. It never treats a V1/V2 embedded payload as V3.

### 8. V1/V2 compatibility and migration

V1 and V2 payload construction, signature bytes, envelope seals, and verification semantics remain unchanged. V1/V2 artifacts must continue to be parsed and verified by their original versioned handler. A failed V3 parse or verification is never retried as V1/V2, and a failed V1/V2 verification is never retried as V3.

`preserveLegacyArtifactForV3()` stores the exact original artifact bytes as Base64 together with the source version, source encoding, import timestamp, and SHA-256 source digest. `verifyLegacyArtifactEvidenceV3()` checks byte-preservation integrity only. It does not validate the original signature, translate an old payload, upgrade a seal, grant trust, or reissue legacy signatures. Applications must still invoke the V1/V2 verifier for the preserved artifact.

### 9. Current V3 SDK coverage and known boundaries

This implementation provides V3 record signing/verification, issuer-policy envelopes, co-signing/quorum evaluation, authenticated seals, deterministic CBOR and MJKSIG serialization, supported-format embedded/detached file workflows, and non-destructive legacy byte-preservation helpers. The root SDK facade and CLI use V3 by default for new raw-record and single-file signing, verification, inspection, permission checks, and authenticated sealing.

The base V3 protocol described in this document deliberately defines record, issuer-policy, co-signing, seal, and container semantics. Additional V3 capabilities were specified as separate extensions during the 3.0.0 finalization and have independent versioned schemas and tests:

- [MJKSMAP V3](../MJKSMAP_SPEC.md) and V3 batch SDK operations;
- [SignRoom V3](#signroom-session-protocol) session/context commitments;
- [V3 TSA](./TSA_SPEC.md) request-bound timestamp tokens and trusted-time integration;
- [V3 revision chains, signing-order attestations, and chain-anchor requests](#revision-signing-order-and-chain-anchor-protocol).

These extensions do not alter V1/V2 payloads or legacy semantics. Their CLI exposure is narrower than the SDK: V3 single-file and TSA request/attachment commands are available, while folder/MJKSMAP/batch, SignRoom, and signing-order CLI workflows remain on V2. Consult [V3_COMPATIBILITY_MATRIX.md](./COMPATIBILITY_MATRIX.md) for routing and [LONG_TERM_EVIDENCE_PRESERVATION.md](./TRUST_AND_EVIDENCE.md) for application-owned archival responsibilities.


---

## SignRoom session protocol


**Status:** Implemented V3 SDK context and verification model  
**Logical schema:** 3  
**Canonical context domain:** `majikah-signroom-context-v3:`

### 1. Scope

SignRoom V3 is a context-bound multi-participant signing workflow built on V3 signature envelopes. It preserves the existing V2 SignRoom model and creates a separate V3 context commitment. Session metadata is not trusted merely because it is supplied alongside a signature.

Each participant receives a distinct challenge and an immutable session-policy digest. The V3 signature record commits the resulting context hash through its signed `sessionContextHash` field.

### 2. Participant context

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

### 3. Canonical commitment

The V3 context payload is the UTF-8 domain separator `majikah-signroom-context-v3:` followed by deterministic-CBOR encoding of:

- `version: 3`
- `sessionId`
- `challengeId`
- CBOR-native algorithm-tagged `policyHash`

The selected MajikHash digest of that byte sequence is placed in the participant's V3 signature `sessionContextHash` before the signature is created. Changing the session, challenge, or policy hash changes the signed V3 preimage and invalidates that participant signature.

### 4. Session invariants

A valid V3 SignRoom envelope requires:

1. An authoritative context for every envelope participant.
2. Exactly one context per distinct signer identity; no missing or extra context entries.
3. One common `sessionId`.
4. One common immutable `policyHash`.
5. A distinct `challengeId` for every participant.
6. The exact context hash independently recomputed and matched to each participant's signed `sessionContextHash`.
7. V3 envelope cryptographic, policy, signer trust, sealer, and optional TSA requirements to pass.

The verifier accepts the authoritative context map from the caller. It does not infer session state or authorization from embedded envelope metadata.

### 5. API

`MajikSignatureSessionV3.createEnvelope()` creates the issuer signature with the issuer's session context committed. `coSign()` adds a participant signature with that participant's independently supplied context. `verifyEnvelope()` validates all context invariants and then verifies the envelope.

File-level `signFile()`, `signFileDetached()`, `verifyFile()`, and `verifyFileDetached()` provide the matching V3 file workflows. The underlying V3 envelope may also carry signer TSA tokens; timestamp trust remains governed by V3 TSA verification policy.

### 6. Challenge replay boundary

The challenge ID is signed into the participant context commitment. The library checks uniqueness across the supplied session participant set. It does not maintain a server-side challenge database and cannot determine whether a challenge was used in a different session or request. The SignRoom service must atomically issue and consume one-time challenges, enforce expiry, and preserve the authoritative policy/context records.

### 7. Compatibility

V2 SignRoom retains its V2 context hash, payload, TSA, and verification formats. V3 session contexts are explicitly versioned and domain-separated. No V2 session record is silently upgraded or reinterpreted as V3.


---

## Revision, signing-order, and chain-anchor protocol


**Status:** V3 SDK implementation slice  
**Logical protocol:** 3  
**Domains:** `majikah-revision-chain-v3:`, `majikah-signing-order-v3:`, `majikah-chain-anchor-v3:`

### 1. Revision-chain commitments

A V3 revision chain is an ordered sequence for one stable application-defined `fileId`. Each revision descriptor commits to:

- V3 schema version.
- Stable file identifier.
- One-based contiguous revision number.
- Algorithm-tagged content digest.
- Signer fingerprint and canonical asserted signing timestamp.
- The prior revision-chain hash, except for the first revision.

The canonical descriptor is encoded with deterministic CBOR and prefixed by
`majikah-revision-chain-v3:`. Its selected MajikHash digest is supplied as
`versionChainHash` when creating that revision's V3 signature record. This
puts the revision metadata and predecessor link inside the signature's
canonical signed preimage.

A valid chain requires a single file ID, revision numbers exactly 1..N,
a missing predecessor hash only on revision 1, and each later predecessor
hash equal to the computed hash of the previous revision. Each record's
signed `versionChainHash`, content hash, signer ID, and timestamp must match
its descriptor.

`verifyRevisionChainV3()` validates chain integrity and verifies each
signature commitment using caller-supplied `ExpectedSignerV3` descriptors.
It verifies the signature over the record's algorithm-tagged content digest;
the caller must additionally supply/verify original file bytes where
content-level verification is required. It does not claim that a commitment
check alone proves the current file bytes match every historical revision.

The chain is append-only at the protocol level: a change to any earlier
revision descriptor changes its commitment and breaks all later predecessor
links. Applications remain responsible for retaining original revision
artifacts and controlling who may create the next revision.

### 2. Authenticated signing order

Envelope array order alone is not proof of the order in which participants
signed. Every V3 co-signer's canonical signature payload includes
`previousSignatureHash`, a hash of the immediately preceding immutable
signature record using the domain `majikah-signature-chain-v3:`. The first
(issuer) signature omits this field. Because each predecessor hash is inside
the co-signer's signed payload, swapping, removing, or substituting signature
records break the chain without requiring any private key when a later
record retains a reference to the changed or removed predecessor. Removing
only one or more final records is different: the remaining prefix still has
valid predecessor links, so the chain alone cannot detect suffix truncation.

#### Concurrent submissions and append semantics

V3 signing is sequential at the envelope append boundary. Every co-signer
must sign the latest accepted envelope state. When several participants
prepare signatures concurrently against the same issuer-only snapshot, each
signature commits to the issuer record. The first submission that is
successfully appended advances the chain. The other already-prepared records
are stale: their `previousSignatureHash` still names the issuer record rather
than the newly appended co-signature, so `withSignature()` rejects them. Those
participants must retrieve the latest envelope and sign again against its
current final record.

Applications that accept concurrent requests must serialize the commit with
an atomic compare-and-append operation (for example, a database transaction or
compare-and-swap on the stored envelope version/head hash). The SDK's
immutable envelope model and predecessor checks detect stale submissions;
they do not provide distributed locking, choose a globally observable
arrival order, or persist the winning envelope. First-commit-wins is therefore
the application-level arbitration policy, and the accepted record sequence
is the authoritative observed signing order.

The envelope policy's `requiredSigners` field is a set of required identities,
not a pre-ordered signer sequence. When the issuer requires a fixed
pre-announced order, the application must enforce which signer is eligible to
submit next before committing the record, then verify the final
`MajikSignatureOrderV3` attestation against that required sequence. The
attestation proves the observed order; it is not a distributed admission
controller.

The separate `MajikSignatureOrderV3` attestation is signed by the envelope's
policy issuer. Its `orderedSignerIds` field expresses the required order,
which is intentionally independent of the observed envelope sequence. A
separate `envelopeSignatureHash` commits to the actual ordered immutable
signature records. Verification compares those two sequences, so a history
that signed A–C–B cannot satisfy an A–B–C requirement by merely rearranging the
envelope array.

It commits to:

- V3 signing-order ID and canonical creation timestamp.
- The hash of the target envelope's exact issuer-authenticated policy.
- The complete ordered list of distinct signer fingerprints.
- A domain-separated hash of the exact ordered immutable signature records.

The canonical attestation bytes use deterministic CBOR under
`majikah-signing-order-v3:`; the ordered record-set commitment uses
`majikah-signing-order-sequence-v3:`. Verification checks the issuer
attestation, that the attestation signer is the actual policy issuer, every
predecessor link, every participant signature, the exact sequence commitment,
and the original content bytes. Digest-only checks are not sufficient to
return `valid: true`.

An order verifier must also receive caller-trusted public-key descriptors
for every envelope participant (the policy issuer is supplied as
`expectedIssuer`). Without those descriptors, cryptographic checks against
embedded keys may pass, but `identityTrusted` and overall `valid` remain
false. The protocol therefore distinguishes evidence that a sequence of
keys signed from evidence that those keys belong to the expected people or
organizations.

The order object is transported separately from the multi-signature envelope
and must be stored with it. Historical V3 multi-signer envelopes written
before predecessor commitments remain parseable, but their order is not
authenticated; they cannot be used to create a valid order attestation or be
extended with new co-signatures. The immutable `withSignature()` API also
rejects extension of these legacy multi-signer envelopes, not only the higher-
level `coSign()` helper. A single-issuer envelope can still be extended because
its issuer record is the authenticated chain root.

The new `previousSignatureHash` field is a V3 wire-format addition. Readers
from 3.0.0 do not recognize it and reject newly linked records; applications
must upgrade all readers to 3.0.1 or later before exchanging linked V3
envelopes. V1/V2 formats are unchanged.

Parsing is not semantic verification. `fromJSON()` and `fromCBOR()` validate
the input structure and bounded representation, but may preserve a
structurally valid envelope whose issuer policy integrity or predecessor
chain is semantically invalid. Call `verify()` and inspect its policy,
signing-order, content, and trust results before treating parsed signer,
policy, or order information as authenticated. Never present parsed envelope
claims as verified facts based only on successful deserialization.

The order attestation does not replace the envelope's own signer policy,
quorum, or authenticated-seal checks.

### 3. External V3 seal anchoring

A chain-anchor request is created only for an already sealed V3 envelope.
It binds:

- V3 anchor ID.
- Chain identifier and network identifier.
- Exact V3 seal snapshot hash.
- Canonical creation timestamp.

The request uses deterministic CBOR under
`majikah-chain-anchor-v3:`. Its SHA3-512 digest produces a stable request
hash, and the memo is `majik-seal-v3:{algorithm}:{hash}`. The external
transaction must write this exact memo or an equivalent byte-for-byte payload
defined by the selected chain adapter.

The SDK deliberately does not submit transactions or make implicit RPC
requests. The application submits the request through its selected chain
adapter and later supplies evidence containing the matching anchor ID,
chain/network, seal hash, request hash, transaction ID, observed status,
optional block metadata, and confirmation count.

`verifyChainAnchorV3()` first checks that the request is bound to the exact
V3 envelope seal and that the evidence matches the request. It then delegates
transaction inclusion, memo equality, confirmation count, status, and finality
verification to the caller-supplied `ChainAnchorProviderV3`. A transaction
ID or a locally supplied `finalized` string is not proof by itself.

The caller can require a minimum confirmation count and finalized status.
A result remains invalid when provider verification fails, the seal/request
hash does not match, confirmation requirements are not met, or finality is
required but not established.

### 4. Version and compatibility boundaries

These V3 objects are separately versioned and domain-separated. They do not
modify V1/V2 canonical payloads, revision semantics, signing-order helpers,
or chain-anchor types. A V3 failure is never retried under V2. V2 revision,
order, and anchor artifacts remain handled by the explicit V2 APIs.

### 5. API entry points

- `buildRevisionChainHashV3()` and `verifyRevisionChainV3()`
- `MajikSignatureOrderV3.create()` / `.verify()`
- `createChainAnchorRequestV3()` and `verifyChainAnchorV3()`

See [API_REFERENCE.md](../API_REFERENCE.md) and
[V3_COMPATIBILITY_MATRIX.md](./COMPATIBILITY_MATRIX.md) for public
surface mapping and release gates.

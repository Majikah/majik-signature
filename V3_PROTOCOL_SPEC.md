# Majik Signature Protocol V3

**Status:** Implementation draft for package **3.0.0**. This document describes the V3 wire and verification rules implemented by the V3 SDK and CLI single-file paths in the release-candidate branch. The package has not yet been published at 3.0.0. This is not an independent cryptographic standard or a certification claim.

## 1. Version model

Majik Signature has several deliberately independent version numbers:

| Layer | V3 value | Meaning |
| --- | ---: | --- |
| Signature record | `version: 3` | Version of the logical signer record |
| Signed payload | `payloadVersion: 3` | Version of the exact bytes covered by each signature primitive |
| Multi-signer envelope | `version: 3` | Version of policy, signer collection, and seal semantics |
| CBOR logical encoding | Deterministic CBOR | Canonical encoding used by V3 cryptographic preimages and V3 CBOR bodies |
| MJKSIG container header | `2` | Existing CBOR transport encoding; this is not the logical protocol version |
| Embedded CBOR marker | Existing shared marker | The inner envelope's `version` selects V1, V2, or V3 |

The release-candidate branch sets package metadata to **3.0.0**. The version is not evidence of publication; a protected release workflow and final release approval are still required.

## 2. Deterministic CBOR profile

V3 uses RFC 8949 core deterministic CBOR ordering for cryptographic preimages and V3 CBOR serialization. The implemented profile intentionally accepts a smaller value set:

- `null`, booleans, safe signed integers, UTF-8 text strings, byte strings, dense arrays, and plain string-keyed maps.
- Integer and length headers must use their shortest valid representation.
- Map entries are ordered by the encoded key's length, then bytewise lexical order.
- Indefinite-length items, floating-point numbers, tags, sparse arrays, custom prototypes, accessors, unsupported values, and trailing top-level CBOR documents are rejected.
- Parsing re-encodes and byte-compares the complete value. A document that parses but is not already in deterministic V3 form is rejected.

This is an application profile, not a general-purpose CBOR canonicalization service. V1 and V2 retain their historical JSON/CBOR preimages and are not reserialized under V3 rules.

Public helpers are `encodeDeterministicCBOR()` and `decodeDeterministicCBOR()` from the `./cbor` package entry point.

## 3. V3 signature record

A V3 record has:

- `version: 3` and `payloadVersion: 3`;
- a 32-byte signer fingerprint;
- an exact, sorted set of selected KeyIds and corresponding public keys;
- an algorithm-tagged content digest;
- one signature value for every selected algorithm;
- a mandatory algorithm-tagged `policyHash`;
- optional content type, expiry, version-chain commitment, and session-context commitment fields.

The canonical signing payload is:

1. The UTF-8 domain prefix `majik-signature-v3:`.
2. A deterministic-CBOR map with the version, signer fingerprint bytes, sorted KeyIds, matching public-key bytes, canonical timestamp, content type (or explicit `null`), content digest, policy digest, and optional commitments.

All algorithms selected by a signer sign the exact same payload bytes. The parser requires unique and identically ordered KeyIds and keys, canonical Base64 in JSON representations, algorithm-specific key/signature lengths, and a valid mandatory policy hash. A V3 verifier never retries an invalid V3 record as V1 or V2.

## 4. Issuer policy and co-signer commitments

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

## 5. Authenticated envelope seals

A V3 seal is not just a recomputable envelope hash. It contains:

- a digest of a deterministic-CBOR snapshot of the unsealed V3 envelope;
- the seal timestamp and sealer fingerprint;
- a normal V3 signature record made by that sealer over the domain-separated seal payload.

The snapshot uses the `majik-envelope-snapshot-v3:` domain. The signer-authenticated seal payload uses `majik-envelope-seal-v3:` and commits to the snapshot digest, timestamp, sealer fingerprint, and the same envelope policy hash. The seal signature itself is therefore verified as a V3 signature, not inferred from the presence of a digest.

The sealer must be a participant in the envelope and must use the public-key set already associated with that participant. The seal can be cryptographically valid with embedded keys while still not being caller-trusted. Applications that need trusted sealer identity must supply `expectedSealer` and require trusted-sealer verification.

A sealed V3 envelope is immutable: it cannot accept another co-signature.

## 6. Verification result semantics

V3 separates cryptographic verification, policy satisfaction, and trust:

- `cryptographicallyValid` reports signature, policy-commitment integrity, and seal cryptographic integrity.
- `verificationMode: "content" | "commitment"` and `contentVerified` explicitly report whether original content bytes were supplied and checked. Commitment-only verification does not prove that a separate file matches the signed digest.
- `policyEvaluation.satisfied` reports whether issuer and caller requirements are met by verified signer identities.
- `policyEvaluation.trustedSatisfied` reports whether the required identities and quorum are met by caller-trusted keys.
- `trusted` is not inferred from a self-contained public key. The application supplies expected signer/sealer descriptors from an independent trust source.

For record-only verification, the signed digest and signature payload are checked. For file verification, the actual stripped file bytes are also hashed and compared against the signed content digest.

## 7. Containers and embedding

V3 JSON is accepted for application inspection and interchange. V3 cryptographic CBOR and serialized V3 envelope CBOR must be deterministic. The standard MJKSIG binary container continues to use the existing CBOR container header version (2); its inner envelope carries logical version 3. This avoids conflating the transport encoding with the cryptographic protocol version.

Supported format adapters embed a shared CBOR transport marker followed by Base64-encoded deterministic V3 envelope CBOR. The V3 parser requires the inner schema version to equal 3. It never treats a V1/V2 embedded payload as V3.

## 8. V1/V2 compatibility and migration

V1 and V2 payload construction, signature bytes, envelope seals, and verification semantics remain unchanged. V1/V2 artifacts must continue to be parsed and verified by their original versioned handler. A failed V3 parse or verification is never retried as V1/V2, and a failed V1/V2 verification is never retried as V3.

`preserveLegacyArtifactForV3()` stores the exact original artifact bytes as Base64 together with the source version, source encoding, import timestamp, and SHA-256 source digest. `verifyLegacyArtifactEvidenceV3()` checks byte-preservation integrity only. It does not validate the original signature, translate an old payload, upgrade a seal, grant trust, or reissue legacy signatures. Applications must still invoke the V1/V2 verifier for the preserved artifact.

## 9. Current V3 SDK coverage and known boundaries

This implementation provides V3 record signing/verification, issuer-policy envelopes, co-signing/quorum evaluation, authenticated seals, deterministic CBOR and MJKSIG serialization, supported-format embedded/detached file workflows, and non-destructive legacy byte-preservation helpers. The root SDK facade and CLI use V3 by default for new raw-record and single-file signing, verification, inspection, permission checks, and authenticated sealing.

The base V3 protocol described in this document deliberately defines record, issuer-policy, co-signing, seal, and container semantics. Additional V3 capabilities were specified as separate extensions during the 3.0.0 finalization and have independent versioned schemas and tests:

- [MJKSMAP V3](./MJKSMAP_V3_SPEC.md) and V3 batch SDK operations;
- [SignRoom V3](./SIGNROOM_V3_SPEC.md) session/context commitments;
- [V3 TSA](./TSA_SPEC.md) request-bound timestamp tokens and trusted-time integration;
- [V3 revision chains, signing-order attestations, and chain-anchor requests](./V3_REVISION_ORDER_ANCHOR_SPEC.md).

These extensions do not alter V1/V2 payloads or legacy semantics. Their CLI exposure is narrower than the SDK: V3 single-file and TSA request/attachment commands are available, while folder/MJKSMAP/batch, SignRoom, and signing-order CLI workflows remain on V2. Consult [V3_COMPATIBILITY_MATRIX.md](./V3_COMPATIBILITY_MATRIX.md) for routing and [LONG_TERM_EVIDENCE_PRESERVATION.md](./LONG_TERM_EVIDENCE_PRESERVATION.md) for application-owned archival responsibilities.

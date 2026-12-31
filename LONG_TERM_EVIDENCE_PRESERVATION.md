# Long-term evidence preservation guidance

**Scope:** Application-owned archival practice for Majik Signature V1, V2, and V3 artifacts.  
**Status:** Guidance only; this document does not define a new wire format or claim that the SDK implements an archival service.

## 1. Preserve the original evidence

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

## 2. Preserve the trust context used for each decision

A cryptographically valid signature is not, by itself, proof of real-world identity, authorization, trusted time, or current key status. Where an application relies on external trust, preserve the trust evidence used at verification time:

- Signer, sealer, policy-issuer, and TSA identity references and complete public-key sets.
- The trust provider/source identifier, retrieval or observation time, and version or identifier of the trust snapshot.
- Purpose authorizations and their validity windows.
- Key activation, validity, retirement, and revocation/compromise evidence, including the effective time and the source of that information.
- Applicable policy documents, policy hashes, required-signer/quorum settings, and policy/schema versions.
- Revocation material or authenticated provider responses (for example, signed status responses or CRL/OCSP evidence) when those systems are part of the application's trust model.
- Trusted TSA identity/key evidence and the original timestamp request/response binding; preserve whether the token covered content or the signature attestation.

A self-asserted signing timestamp, signed accuracy metadata, or an embedded public key must not be archived as if it were independently verified evidence.

## 3. Preserve the verification context

Store a derived verification report containing the SDK/package version, protocol version, runtime/build identifier where available, verifier configuration, trust-provider snapshot identifiers, algorithm lifecycle policy, verification time, and each distinct outcome (cryptographic validity, content validity, policy, identity, authorization, trusted time, and external anchoring).

The report is an audit index, not primary evidence. A future verifier must be able to recompute the result from the retained original bytes, signature material, trusted key material, policy, and external evidence. Retain enough information to identify the exact algorithm registry and verification policy used; do not assume that today's policy or registry was the one applied historically.

Never place private signing keys, mnemonic phrases, passphrases, API tokens, or unrelated credentials in an evidence archive.

## 4. Storage and operational controls

Applications should use a content-addressed manifest whose entries bind each evidence object to its digest, length, media type, protocol/version, and retention metadata. Authenticate that manifest independently; an unkeyed checksum is useful for corruption detection but does not authenticate the archive's authority.

Use immutable or write-once retention where legal and operationally appropriate, access controls with separation of duties, independently administered backups, and periodic restore/verification exercises. Record custody transfers and administrative actions. Protect both online and offline copies against deletion, replacement, rollback, and unauthorized disclosure. Define retention, privacy, legal-hold, and disposal requirements for the application domain rather than assuming a universal retention period.

For large revision histories, store original revision bytes separately under immutable content-addressed identifiers and preserve the complete V3 revision-chain records that bind them. Preserve detached order attestations and external anchor evidence as separate objects linked to the exact envelope/seal snapshot.

## 5. Algorithm and trust lifecycle

When an algorithm becomes verify-only, deprecated, or disabled for new signatures, retain its historical implementation/version context and original evidence for as long as the application's retention policy requires. Do not re-sign, alter, or silently upgrade the archived historical object.

Where an application adds renewed timestamps, new trust snapshots, or a later external anchor, attach that evidence as a new, separately verifiable record linked to the original object. Keep prior evidence and its original verification context. A renewal does not retroactively establish facts that were never supported by the earlier evidence.

## 6. SDK boundary

Majik Signature supplies versioned signing, verification, timestamp, revision-chain, signing-order, and chain-anchor protocol APIs as documented in the relevant specifications. It does **not** provide a general-purpose long-term archival bundle format, storage backend, immutable-retention service, trusted trust-bundle distribution service, global revocation monitor, backup system, or legal-retention enforcement. The application owns those responsibilities and must provide original bytes and independently trusted external evidence when it needs stronger historical claims.

See also [TRUST_LIFECYCLE.md](./TRUST_LIFECYCLE.md), [TSA_SPEC.md](./TSA_SPEC.md), [V3_REVISION_ORDER_ANCHOR_SPEC.md](./V3_REVISION_ORDER_ANCHOR_SPEC.md), and [SECURITY.md](./SECURITY.md).

# MJKSIG V3 Security Considerations

This document is a working security review for the proposed Internet-Draft. The final RFC Security Considerations section must remain self-contained and receive independent cryptographic review.

## 1. Security properties and limits

MJKSIG can provide:

- integrity of the signed content digest;
- cryptographic evidence that the private keys corresponding to the embedded public keys signed the V3 canonical payload;
- cryptographic binding of selected algorithm identifiers and public keys;
- integrity of issuer policy through a commitment authenticated by the issuer and every co-signer;
- required-signer and distinct-signer quorum evaluation; and
- authenticated sealing of an exact envelope snapshot.

MJKSIG does not by itself provide real-world identity proof, public-key trust, key revocation or compromise status, confidentiality, trusted time from an ordinary signer timestamp, proof that absent content bytes match a signed digest, or complete file-history retention.

Implementations and applications MUST NOT conflate these properties.

## 2. Embedded public keys and trust

Embedded public keys allow a verifier to reconstruct and check the signer record without downloading a key from a directory. However, an attacker can create a new envelope containing attacker-controlled keys and valid attacker-generated signatures.

A verifier MUST treat keys obtained only from an untrusted envelope as verification material, not as an identity trust anchor. Applications requiring a trusted identity MUST resolve the signer fingerprint and complete public-key set against an independently authenticated source, such as an explicitly provisioned trust store or authenticated directory.

### V3 verification default and signer-key substitution

The 3.0.1 reference implementation fails closed by default: every V3 signer must match caller-established trust before the overall verification result is valid. A trust match covers the signer fingerprint and the exact algorithm identifiers and public-key bytes carried by that record. Matching only the claimed fingerprint is insufficient. This prevents an attacker from asserting a trusted fingerprint while supplying a different attacker-controlled key set and a valid signature under those keys.

The explicit `allowEmbeddedSigners: true` SDK option (and `--allow-embedded-signers` CLI option) permits cryptographic verification against embedded keys for compatibility workflows. It does not authenticate key ownership, identity, or authorization. Required-signer and quorum constraints are always evaluated over caller-trusted identities; an embedded-key-only signer cannot satisfy those requirements. Applications MUST NOT use this compatibility mode where every participant's identity or authorization is material.

The same rule applies to the sealer. A valid seal under an embedded key proves that the key signed the seal statement; it does not establish that the key belongs to an authorized issuer or custodian. Because the base envelope makes the seal optional, an attacker can remove the seal without invalidating the remaining signer records. Applications that require a finalized envelope MUST require seal presence and fail closed when it is absent; they should also retain the expected order attestation or sealed-envelope commitment when completeness matters.

## 3. Algorithm substitution and downgrade

Every selected signature algorithm identifier and corresponding public key are included in the canonical payload. Removing, adding, relabeling, or replacing a selected algorithm or key changes the signed bytes.

A verifier MUST require every declared algorithm-specific signature to verify. It MUST NOT silently discard an unsupported selected algorithm, accept only implemented subsets, replace an unavailable algorithm, reinterpret failed V3 verification as V1 or V2, or choose a weaker algorithm set than caller or issuer policy permits.

An implementation that cannot verify every declared signature MUST report the record as unsupported or unverifiable, not valid.

The registry can contain stable, experimental, reserved, and unsupported identifiers. Local algorithm-lifecycle policy is essential. Implementations SHOULD enforce minimum security profiles and SHOULD NOT enable experimental or deprecated algorithms in high-assurance contexts without an explicit policy decision.

Cryptographic agility increases the combinations that applications must govern. A verifier that accepts every implemented algorithm without a security policy may accept a combination inappropriate for its use case.

## 4. Policy commitment and quorum

The issuer policy is encoded under a dedicated domain separator and committed using a typed digest descriptor. The issuer signature authenticates the policy hash. Every co-signer authenticates the same policy commitment in that signer's own payload.

Verifiers MUST recompute the policy hash from the normalized policy and compare it with the policy hash authenticated by each signer record. A signer record with a different policy commitment MUST NOT be accepted as a valid participant in that envelope.

Quorum MUST count distinct signer fingerprints, not algorithm components. Several algorithms used by one signer count as one signer. In V3, required-signer and quorum constraints must be satisfied by caller-trusted identities, not merely by signatures verified with embedded keys. The SDK reports cryptographic satisfaction and trusted satisfaction separately.

Policy allowlists contain public-key material and can be large. Implementations MUST bound the number and size of policy entries and MUST validate all key encodings before use.

### Authenticated sequential co-signing order

New linked V3 signer records include `previousSignatureHash` in the signed canonical payload under compact map key `psh`. The first issuer record omits this field. Each later signer commits to the immediately preceding immutable record using SHA-256 over a domain-separated deterministic-CBOR representation:

```text
SHA-256(
  UTF8("majikah-signature-chain-v3:")
  || DeterministicCBOR(normalized previous signer record without tsa)
)
```

The `tsa` attachment is excluded because it may be added after the original signer statement. The remaining normalized record fields are included. When any predecessor commitment appears, the chain must validate from the issuer through the last record present; array order alone is not proof. Broken links, internal reordering, and substitution or removal of a record referenced by a later retained record invalidate chain integrity. The chain cannot detect truncation of final records, because a valid prefix remains valid. Exact terminal-sequence completeness requires a retained issuer-signed order attestation or an authenticated seal that the application explicitly requires.

Historical V3 envelopes with no predecessor commitments remain verifiable using historical semantics but provide no authenticated-order evidence. A legacy multi-signer envelope without a complete chain cannot be extended. A one-record issuer envelope can seed a new chain.

Co-signers must sign the latest accepted envelope state. Concurrent submissions prepared against the same old snapshot become stale after the first accepted append. Applications must use an atomic compare-and-append or compare-and-swap operation; the SDK validates predecessor links but does not implement distributed locking.

The policy's `requiredSigners` field remains an unordered set. A fixed pre-announced order requires application-level admission control and a separate issuer-signed order attestation. The reference `MajikSignatureOrderV3` attestation commits to both the policy and exact ordered signature-record sequence; verification checks all participant signatures and original content and requires caller-trusted descriptors for every participant before reporting a valid identity order.

## 5. Canonical CBOR and parser safety

A signature protocol that accepts multiple encodings of the same logical object risks disagreement between signers and verifiers. V3 uses deterministic CBOR and a restricted data model to make signing preimages reproducible.

A decoder MUST reject non-deterministic representations, duplicate or unsupported schema fields, non-canonical values in textual forms, malformed structures, and trailing CBOR data. Implementations and applications MUST distinguish the CBOR-native wire object from diagnostic JSON: JSON fingerprints, public keys, signature values, and nonces use Base64 text, but JSON `MajikHashJSON.hash` values use lowercase hexadecimal. Policy fingerprint and allowlist-key strings remain Base64 text inside both the CBOR issuer-policy map and its hash preimage. A UI or log MUST NOT label values from an unverified JSON view as authenticated policy, signer, order, or seal facts.

All inputs are untrusted. Implementations MUST impose limits on complete envelope size, CBOR nesting and collection sizes, signer count, algorithms per signer, public-key and signature lengths, hash descriptor lengths, and text and metadata lengths.

The current reference implementation limits a V3 envelope payload to 16 MiB, each signer record to 32 algorithms, and each envelope to 1,024 signer records. These are independent ceilings and the aggregate 16 MiB limit may bind first; constrained devices may need lower local limits. A parser MUST fail safely before unbounded allocation or excessive computation.

Commitment-only verification checks each signer's signature over the digest descriptor carried by that record; without original content bytes, it does not prove that all signers refer to the same byte sequence. Applications requiring one common detached object MUST provide its original bytes and verify every participant's content digest against them.

Successful `fromJSON()` or `fromCBOR()` parsing is structural validation only. It does not establish issuer-first position, policy integrity, predecessor-chain integrity, signer trust, or content validity. Applications MUST run semantic and cryptographic verification before presenting parsed envelope claims as authenticated.

## 6. Content digest and detached verification

A V3 signer record signs an algorithm-tagged digest of detached content, not the content bytes themselves. Applications MUST hash the exact bytes defined by the content-adapter contract. Any stripping, normalization, canonicalization, or preprocessing step MUST be explicit and identical for signing and verification.

When original content is supplied, a verifier MUST recompute the digest using the algorithm named by the record and compare it with the signed digest descriptor.

When original content is not supplied, verification is commitment-only. It proves that the embedded signature values authenticate the digest descriptor. It does not prove that a file later presented by a caller has those bytes.

Applications MUST defend against cross-format confusion, file substitution, path confusion, and time-of-check/time-of-use issues in their file and storage layers.

## 7. Hash agility and collision risk

Hash identifiers are algorithm-tagged. Verifiers MUST reject unknown hash identifiers and MUST validate digest lengths for each supported algorithm.

An implementation may support multiple digest algorithms, but application policy must reject weak, deprecated, or disallowed digests. Algorithm agility must not be interpreted as permission to accept obsolete digests for new signatures. Where long-term evidence is required, applications SHOULD preserve original bytes, algorithm identifiers, policy, signatures, timestamp evidence, and archive records.

## 8. Authenticated sealing

The seal snapshot hash commits to the complete canonical unsealed envelope state. The sealer signs a separate domain-separated payload that includes the snapshot hash, seal timestamp, sealer fingerprint, and policy commitment.

Verifiers MUST recompute the snapshot hash and verify the sealer signature. A hash match alone is not an authenticated seal. The sealer MUST be a participant, and the sealer's key set MUST match the participant record.

The 3.0.1 SDK adds a `requireSealed` requirement and an `expectedPolicyHash` pin. A missing seal fails when seal presence is required, a trusted sealer is required, or an expected sealer is supplied. Seal presence, cryptographic seal validity, and caller-trusted sealer identity are separate conditions. A policy-hash pin is compared with the recomputed normalized issuer policy digest.

A seal does not create external trust in the sealer. Applications requiring a trusted sealer MUST resolve the sealer against an independent trust source and enforce the expected-sealer result.

A valid seal does not make an envelope immutable in every external system. Applications must enforce write-once or tamper-evident storage controls where required. Any modification to signed envelope state invalidates the snapshot commitment or seal verification.

## 9. Time assertions and timestamp tokens

The timestamp string in a signer record is signed metadata. It is not proof that the signing operation occurred at that wall-clock time.

Applications requiring trusted time MUST validate an appropriate timestamp token against a trusted timestamp-authority key and policy. MajikTimestamp is specified separately. A trusted timestamp must be bound to the intended content or signature record and its freshness and trust requirements must be evaluated independently.

## 10. Cryptographic algorithm composition

A signer may select several independent algorithms. Every selected primitive must verify. This can provide defense in depth against a break in one algorithm only to the extent that the algorithms and implementations fail independently and are appropriately chosen. Domain separation prevents one operation's preimage from being reused as another operation's preimage; it does not guarantee independence between algorithms, implementations, or key-generation paths. Deployments SHOULD define cross-protocol key-use policy and SHOULD NOT infer independent security merely from placing several algorithm entries in one signer record.

Implementations MUST NOT claim that a combination has a security strength equal to the sum of its component strengths. Effective security depends on the construction, key management, implementation quality, and attack model.

Composite algorithms such as those defined by RFC 10073 have their own exact key and signature formats. When one is selected, the implementation MUST follow that specification. MJKSIG's multi-entry algorithm set does not redefine the selected primitive.

## 11. Availability and denial of service

Post-quantum signatures and public keys can be substantially larger than conventional key material. CBOR reduces encoding overhead but does not eliminate cryptographic verification cost or signature size.

Verifiers SHOULD support streaming file hashing where applicable, impose bounded concurrency, and avoid repeated parsing or hashing of the same bytes. Implementations MUST reject an envelope that exceeds configured limits before performing expensive verification work.

A policy with many signers or algorithm entries can multiply verification cost. The independent upper bounds of 1,024 signer records and 32 algorithms per signer can imply a large number of signature checks, although the 16 MiB aggregate envelope limit prevents every combination of maxima from fitting. Verifiers SHOULD bound total cryptographic work and concurrency; application policy SHOULD limit signer and algorithm counts to the minimum required by the use case.

## 12. Privacy considerations

The envelope carries signer fingerprints, public keys, content digests, timestamps, content types, policy rules, and potentially signer allowlists. These fields may reveal identities, relationships, workflow participation, document types, and signing chronology.

Public-key fingerprints are stable correlators. Applications SHOULD consider whether sharing an envelope leaks sensitive relationship or workflow metadata. MJKSIG does not encrypt envelope contents or the detached document. Confidentiality must be provided by an external mechanism.

Content hashes can leak information about predictable or low-entropy documents through offline guessing. Applications SHOULD consider the sensitivity of exposing a digest even when the original content is not included.

## 13. Long-term verification

Long-term verification requires more than preserving the envelope. Applications may need to retain original content bytes, trusted public-key bindings, trust-policy history, algorithm lifecycle data, timestamp evidence, revocation or compromise information, and external archival records.

A cryptographically valid historical signature does not by itself prove that the key was uncompromised or authorized at the asserted signing time. Applications MUST apply their own evidence-preservation and historical-trust policy.


## 14. Legacy V2 seal disclosure

The historical V2 hash-only seal operation provides digest-integrity checking only. Its verification and metadata results are marked `authenticated: false` in the 3.0.1 implementation. It MUST NOT be described or consumed as a signer-authenticated seal, signer identity, authorization, or approval evidence.

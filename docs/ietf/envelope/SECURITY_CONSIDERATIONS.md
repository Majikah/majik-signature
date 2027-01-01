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

The same rule applies to the sealer. A valid seal under an embedded key proves that the key signed the seal statement; it does not establish that the key belongs to an authorized issuer or custodian.

## 3. Algorithm substitution and downgrade

Every selected signature algorithm identifier and corresponding public key are included in the canonical payload. Removing, adding, relabeling, or replacing a selected algorithm or key changes the signed bytes.

A verifier MUST require every declared algorithm-specific signature to verify. It MUST NOT silently discard an unsupported selected algorithm, accept only implemented subsets, replace an unavailable algorithm, reinterpret failed V3 verification as V1 or V2, or choose a weaker algorithm set than caller or issuer policy permits.

An implementation that cannot verify every declared signature MUST report the record as unsupported or unverifiable, not valid.

The registry can contain stable, experimental, reserved, and unsupported identifiers. Local algorithm-lifecycle policy is essential. Implementations SHOULD enforce minimum security profiles and SHOULD NOT enable experimental or deprecated algorithms in high-assurance contexts without an explicit policy decision.

Cryptographic agility increases the combinations that applications must govern. A verifier that accepts every implemented algorithm without a security policy may accept a combination inappropriate for its use case.

## 4. Policy commitment and quorum

The issuer policy is encoded under a dedicated domain separator and committed using a typed digest descriptor. The issuer signature authenticates the policy hash. Every co-signer authenticates the same policy commitment in that signer's own payload.

Verifiers MUST recompute the policy hash from the normalized policy and compare it with the policy hash authenticated by each signer record. A signer record with a different policy commitment MUST NOT be accepted as a valid participant in that envelope.

Quorum MUST count distinct signer fingerprints, not algorithm components. Several algorithms used by one signer count as one signer. Applications MUST distinguish a cryptographically satisfied quorum from a quorum of independently trusted identities.

Policy allowlists contain public-key material and can be large. Implementations MUST bound the number and size of policy entries and MUST validate all key encodings before use.

## 5. Canonical CBOR and parser safety

A signature protocol that accepts multiple encodings of the same logical object risks disagreement between signers and verifiers. V3 uses deterministic CBOR and a restricted data model to make signing preimages reproducible.

A decoder MUST reject non-deterministic representations, duplicate or unsupported schema fields, non-canonical values in textual forms, malformed structures, and trailing CBOR data.

All inputs are untrusted. Implementations MUST impose limits on complete envelope size, CBOR nesting and collection sizes, signer count, algorithms per signer, public-key and signature lengths, hash descriptor lengths, and text and metadata lengths.

The current reference implementation limits a V3 envelope payload to 16 MiB, each signer record to 32 algorithms, and each envelope to 1,024 signer records. Constrained devices may need lower local limits. A parser MUST fail safely before unbounded allocation or excessive computation.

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

A seal does not create external trust in the sealer. Applications requiring a trusted sealer MUST resolve the sealer against an independent trust source and enforce the expected-sealer result.

A valid seal does not make an envelope immutable in every external system. Applications must enforce write-once or tamper-evident storage controls where required. Any modification to signed envelope state invalidates the snapshot commitment or seal verification.

## 9. Time assertions and timestamp tokens

The timestamp string in a signer record is signed metadata. It is not proof that the signing operation occurred at that wall-clock time.

Applications requiring trusted time MUST validate an appropriate timestamp token against a trusted timestamp-authority key and policy. MajikTimestamp is specified separately. A trusted timestamp must be bound to the intended content or signature record and its freshness and trust requirements must be evaluated independently.

## 10. Cryptographic algorithm composition

A signer may select several independent algorithms. Every selected primitive must verify. This can provide defense in depth against a break in one algorithm only to the extent that the algorithms and implementations fail independently and are appropriately chosen.

Implementations MUST NOT claim that a combination has a security strength equal to the sum of its component strengths. Effective security depends on the construction, key management, implementation quality, and attack model.

Composite algorithms such as those defined by RFC 10073 have their own exact key and signature formats. When one is selected, the implementation MUST follow that specification. MJKSIG's multi-entry algorithm set does not redefine the selected primitive.

## 11. Availability and denial of service

Post-quantum signatures and public keys can be substantially larger than conventional key material. CBOR reduces encoding overhead but does not eliminate cryptographic verification cost or signature size.

Verifiers SHOULD support streaming file hashing where applicable, impose bounded concurrency, and avoid repeated parsing or hashing of the same bytes. Implementations MUST reject an envelope that exceeds configured limits before performing expensive verification work.

A policy with many signers or algorithm entries can multiply verification cost. Application policy SHOULD limit signer and algorithm counts to the minimum required by the use case.

## 12. Privacy considerations

The envelope carries signer fingerprints, public keys, content digests, timestamps, content types, policy rules, and potentially signer allowlists. These fields may reveal identities, relationships, workflow participation, document types, and signing chronology.

Public-key fingerprints are stable correlators. Applications SHOULD consider whether sharing an envelope leaks sensitive relationship or workflow metadata. MJKSIG does not encrypt envelope contents or the detached document. Confidentiality must be provided by an external mechanism.

Content hashes can leak information about predictable or low-entropy documents through offline guessing. Applications SHOULD consider the sensitivity of exposing a digest even when the original content is not included.

## 13. Long-term verification

Long-term verification requires more than preserving the envelope. Applications may need to retain original content bytes, trusted public-key bindings, trust-policy history, algorithm lifecycle data, timestamp evidence, revocation or compromise information, and external archival records.

A cryptographically valid historical signature does not by itself prove that the key was uncompromised or authorized at the asserted signing time. Applications MUST apply their own evidence-preservation and historical-trust policy.

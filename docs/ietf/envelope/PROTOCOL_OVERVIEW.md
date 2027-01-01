# MJKSIG V3 Protocol Overview

**Status:** Working design note for draft revision -00  
**Reference implementation baseline:** Majik Signature 3.0.1  
**Logical envelope version:** 3  
**Binary container version:** 2 (CBOR)

## 1. Protocol position

MJKSIG is a detached digital-signature envelope. It packages a versioned content commitment, signer records, public keys needed to verify those records, an issuer-authenticated policy, and optionally an authenticated envelope seal.

The envelope is self-contained with respect to the cryptographic verification material it carries. It is not self-contained with respect to original file bytes or trust decisions:

- Original content remains detached; the envelope carries an algorithm-tagged content digest.
- Public keys needed to check signature values are embedded in the signer records.
- A verifier can perform cryptographic signature verification without first retrieving public keys from a directory.
- Embedded keys do not establish real-world identities or authorization. Trust must be resolved from an independent source.
- Without original content bytes, a verifier can check a signature's commitment to a digest but cannot prove that a separate file matches that digest.

The protocol is an alternative envelope design, not a replacement for X.509 certificates or the PKIX trust model. Its differentiator is the combined envelope model, not the individual invention of multiple signatures, hashes, timestamps, or binary encoding.

## 2. Design goals

1. **Compact binary representation.** Use CBOR byte strings for keys, signatures, and digest values rather than expanding them into Base64 or hexadecimal in the binary representation.
2. **Deterministic cryptographic inputs.** Use a restricted deterministic-CBOR profile for signed payloads, policy commitments, and envelope snapshots.
3. **Cryptographic agility.** Identify signature algorithms and digest algorithms with explicit namespaced identifiers. Bind identifiers to associated keys and signature values.
4. **Per-signer algorithm choice.** Each distinct signer can select a set of supported signature algorithms. Every selected algorithm signs the same canonical payload and every corresponding signature must verify.
5. **Self-contained key material.** Carry the public keys corresponding to selected signature algorithms in the signer record.
6. **Issuer-controlled policy.** Bind signer admission, algorithm selection, required signers, and minimum signer quorum to an issuer policy commitment.
7. **Authenticated finalization.** Permit an envelope participant to seal the complete unsealed envelope snapshot with a cryptographic signature.
8. **Version isolation.** Separate logical protocol versions from binary container encoding versions. Reject unsupported versions rather than silently falling back.
9. **Detached content and batch support.** Keep file content outside the envelope and support a separate manifest format for collections of signed files.

## 3. Architecture

The base envelope combines per-signer algorithm sets with all-signatures-must-verify semantics, an issuer-authenticated policy shared by every participant, optional predecessor-linked co-signing order, an authenticated seal over the unsealed envelope snapshot, and separate structural, cryptographic, content, policy, order, seal, and caller-trust outcomes. Those properties are defined by the base V3 record and envelope model.

An MJKSIG V3 artifact has three layers:

- **Container layer:** identifies the artifact as MJKSIG and selects its CBOR transport representation.
- **Envelope layer:** contains the issuer policy, distinct signer records, algorithm-set summary, and optional seal.
- **Signer-record layer:** commits to the signer fingerprint, exact selected algorithm set, associated public keys, content digest, timestamp assertion, policy hash, optional context commitments, and signatures.

The logical V3 version is 3. The current binary container version is 2. A CBOR container version of 2 does not imply a logical V2 signature protocol.

## 4. Namespaced identifiers

The current Majik Key registry uses namespaced signature identifiers, including:

- classic:ed25519
- pq:ml-dsa-87
- pq:slh-dsa-sha2-256s
- pq:composite-ml-dsa-65-ed25519

Digest identifiers use a separate hash namespace, for example hash:sha-256 and hash:sha3-512.

A signature-purpose identifier MUST resolve to a signature handler. A key-encapsulation identifier such as pq:ml-kem-768 is not a signature algorithm and MUST NOT appear in a V3 signature algorithm set.

The registry distinguishes implemented, experimental, reserved, and unsupported algorithms. Implementations MUST reject unknown or unavailable identifiers and MUST apply local algorithm lifecycle policy. Identifier presence alone does not authorize use.

The current identifier registry is maintained by the Majik Key project; it is not an IANA registry. Its governance and change-control model are interoperability review items for deployment beyond the reference implementation. A draft intended for independent implementation should freeze the allowed base-profile identifier set, algorithm references, key/signature encoding lengths, lifecycle status, and registry-change rules in the normative text rather than require consumers to follow a mutable source repository.

## 5. Per-signer algorithm sets

One envelope contains at most one record for a given signer fingerprint. That record can contain multiple algorithm/key/signature triples.

An illustrative signer record could contain:

    Signer record: Alice
      signerId: fingerprint(Alice)
      keys:
        classic:ed25519              -> Ed25519 public key
        pq:ml-dsa-87                 -> ML-DSA-87 public key
        pq:slh-dsa-sha2-256s         -> SLH-DSA-SHA2-256s public key
      signatures:
        classic:ed25519              -> signature over canonical V3 payload
        pq:ml-dsa-87                 -> signature over the same payload
        pq:slh-dsa-sha2-256s         -> signature over the same payload

This is a set of independently identified signature algorithms. It is not the same construction as an algorithm-level composite signature represented by one composite identifier, one composite public key, and one composite signature encoding. A standardized composite algorithm can itself be one entry in the MJKSIG set.

A verifier MUST validate every declared algorithm entry. It MUST NOT accept a record by silently dropping an algorithm, accepting only a subset of signatures, or falling back to another algorithm.

## 6. Issuer policy

The envelope policy is normalized and hashed under the domain separator majik-envelope-policy-v3:. The issuer signs first and commits to the policy hash in its V3 signature record. Every later signer authenticates the same policy hash in that signer's own signed payload.

The policy supports:

- signers.mode = open: otherwise eligible signers can participate;
- signers.mode = allowlist: signer fingerprints and exact public-key sets are enumerated;
- algorithms.mode = open: no additional algorithm-set restriction is imposed by the envelope;
- algorithms.mode = issuer: every signer uses the exact issuer algorithm set;
- algorithms.mode = allowlist: each signer uses a subset of the committed allowed algorithms;
- optional requiredSigners; and
- optional quorum.minimumSigners, counting distinct signer fingerprints.

Application-supplied requirements can strengthen but MUST NOT weaken the issuer's committed requirements. In the 3.0.1 reference implementation, V3 required-signer and quorum checks are evaluated against caller-trusted identities, not simply against signatures that verify with keys carried by the envelope.

By default, every V3 signer must match caller-established trust before verification returns an overall valid result. The trust match covers the signer fingerprint and exact algorithm/public-key set. An explicit `allowEmbeddedSigners: true` compatibility option permits cryptographic verification using embedded keys but does not make those keys trusted and does not satisfy trusted required-signer or quorum constraints.

### 6.1 Authenticated co-signing order

A co-signer's canonical V3 signing payload can include `previousSignatureHash`, which commits to the immediately preceding immutable signer record. The first issuer record omits this field. Later linked records include the predecessor hash in the signed payload under compact CBOR map label `psh`.

The predecessor hash is SHA-256 over:

```text
UTF8("majikah-signature-chain-v3:")
|| DeterministicCBOR(normalized preceding signer record without tsa)
```

The `tsa` field is excluded because timestamp evidence can be attached after the original signer statement. All other normalized record fields are committed, including the preceding record's own predecessor reference.

When any predecessor commitments are present, the chain must verify from the issuer through the last record present. This detects changes that break a link referenced by a later retained record, including internal reordering, substitution, and removal. It does not detect truncation of final records: any valid prefix of a chain is itself valid. An application requiring proof of the exact terminal signer set must retain and verify a separate authenticated order/sequence attestation or a seal over the complete envelope, and must require that evidence to be present. Legacy V3 envelopes with no predecessor commitments remain readable under historical verification semantics, but their order is not authenticated and legacy multi-signer envelopes cannot be extended.

Co-signers must sign against the latest accepted envelope. Applications accepting concurrent requests must atomically compare the expected envelope head and append the new record; stale submissions must be regenerated. The SDK checks the chain but does not provide distributed locking.

The policy's `requiredSigners` remains a set, not an ordered list. A pre-announced or complete expected sequence requires separate application admission controls and, where evidence is required, a separately authenticated issuer order attestation. A predecessor chain alone does not prove that no valid suffix was omitted.

## 7. Authenticated sealing

A seal covers a deterministic-CBOR snapshot of the unsealed envelope. The default snapshot digest is SHA3-512, represented by an algorithm-tagged hash descriptor.

The sealer signs a separate domain-separated payload containing the snapshot digest, seal timestamp, sealer fingerprint, and envelope policy commitment. The sealer MUST already be a signer in the envelope and MUST use the public-key set associated with that participant.

A valid seal proves that the participant's key set signed the specified envelope snapshot. It does not by itself establish that the sealer is trusted. After sealing, the envelope is immutable under the V3 profile: no additional signer record or timestamp attachment can be added without invalidating the snapshot and seal.

## 8. Verification outcomes

A verifier SHOULD report separate results for:

1. structural and canonical-encoding validity;
2. cryptographic validity of every signature algorithm;
3. policy-commitment integrity;
4. predecessor-chain integrity, when present;
5. issuer policy satisfaction over cryptographically verified identities;
6. issuer and caller policy satisfaction over caller-trusted identities;
7. whether original content bytes were checked;
8. seal presence and seal cryptographic integrity; and
9. external signer and sealer trust.

A single boolean is insufficient for applications that need to distinguish a valid signature from a trusted identity or from a file whose bytes have actually been checked. The SDK's `requireSealed` option requires a seal to be present; `requireTrustedSealer` and an explicit expected sealer also fail when the envelope has no seal. An `expectedPolicyHash` option pins the canonical issuer policy digest.

## 9. Companion formats

MJKSMAP is a separate batch-manifest format. A V3 manifest contains entries with relative paths, content digests, and corresponding V3 file envelopes. It also has a root digest and a root V3 envelope authenticating the manifest path-to-digest index. A batch can therefore be distributed as one manifest rather than as a large set of separate .mjksig sidecars. Each file's envelope remains separately represented within the manifest.

MajikTimestamp is a separate timestamp-attestation format. A V3 timestamp token can be attached to a V3 signature record as optional evidence. It does not replace the signature record, issuer policy, or envelope seal. Its timestamp and trust semantics are specified in the companion timestamp document.

## 10. Non-goals

MJKSIG does not define X.509 certificate issuance, certificate-path validation, a CA, identity provider, public-key directory, key revocation, encryption, trusted time solely from the signer timestamp, proof that a digest matches absent content bytes, archive completeness, or a network signing and key-management transport protocol.

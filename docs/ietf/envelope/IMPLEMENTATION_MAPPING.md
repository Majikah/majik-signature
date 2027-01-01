# MJKSIG V3 Implementation Mapping

**Purpose:** Keep the proposed Internet-Draft aligned with the current TypeScript implementation and disclose implementation boundaries.

This document describes the implementation snapshot reviewed for the 3.0.0 draft. It is not a substitute for the normative Internet-Draft.

## 1. Version layers

| Layer | Current value | Meaning |
| --- | ---: | --- |
| Signature record | version: 3 | Logical signer-record schema |
| Signed payload | payloadVersion: 3 | Canonical signed-payload generation |
| Multi-signer envelope | version: 3 | Policy, signer list, and seal semantics |
| MJKSIG binary container | 0x02 | CBOR transport encoding |
| Legacy container | 0x01 | Historical JSON transport |

The outer 12-byte container version is not the logical protocol version. A V3 envelope is carried in container version 2.

## 2. Binary container

| Offset | Length | Field | V3 requirement |
| ---: | ---: | --- | --- |
| 0 | 6 | ASCII magic MJKSIG | Exact match |
| 6 | 1 | Container version | 0x02 for V3 CBOR |
| 7 | 1 | Reserved | 0x00 |
| 8 | 4 | Payload length | Unsigned big-endian 32-bit integer |
| 12 | N | Payload | Deterministic-CBOR V3 envelope |

The payload length MUST match the exact remaining input length. The current reference implementation applies a 16 MiB maximum envelope payload. The legacy JSON container version 0x01 is not valid for V3.

## 3. Deterministic CBOR profile

The V3 encoder accepts a restricted value set: null, booleans, safe signed integers, UTF-8 text strings, byte strings, dense arrays, and plain maps with text keys.

The implementation uses RFC 8949 core deterministic map-key ordering: encoded key length first, then bytewise lexical order. Integer and length arguments use their shortest representation.

The V3 parser rejects indefinite-length items, floating-point values, tags, sparse arrays, unsupported values, non-plain maps, non-canonical encodings, and trailing top-level CBOR data. It re-encodes and byte-compares decoded data to ensure deterministic representation.

## 4. Envelope structure

| Field | Type | Meaning |
| --- | --- | --- |
| version | Integer | MUST equal 3 |
| alg | Array of text identifiers | Sorted union of algorithms used by all signer records |
| policy | Map | Immutable issuer policy |
| signatures | Array | One V3 record per distinct signer identity |
| seal | Map, optional | Authenticated snapshot seal |

The current implementation permits at most 1,024 signer records and at most 32 selected algorithms in one signer record. The envelope top-level alg field is derived from the union of per-signer algorithm sets.

## 5. V3 signer record

| Field | Required | Meaning |
| --- | --- | --- |
| version | Yes | 3 |
| payloadVersion | Yes | 3 |
| signerId | Yes | 32-byte Majik Key fingerprint |
| keys | Yes | Exact selected algorithm identifiers and matching public keys |
| contentHash | Yes | Algorithm-tagged digest of detached content |
| timestamp | Yes | Canonical ISO 8601 timestamp assertion |
| signatures | Yes | One signature value per selected algorithm |
| policyHash | Yes | Algorithm-tagged issuer-policy commitment |
| contentType | No | Signed content-type metadata |
| validUntil | No | Signed expiry assertion |
| versionChainHash | No | Signed revision-chain commitment |
| sessionContextHash | No | Signed session-context commitment |
| tsa | No | Optional V3 timestamp token |

The keys and signatures arrays use the same sorted, unique algorithm identifiers. Every selected algorithm has exactly one public key and one signature value. The parser validates algorithm-specific key and signature lengths.

The JSON inspection representation uses canonical Base64 for binary values. The CBOR representation uses native byte strings for public keys, signature values, and digest bytes.

## 6. Canonical signed payload

The canonical bytes are:

    UTF8("majik-signature-v3:")
    ||
    DeterministicCBOR({
      v: 3,
      id: signer fingerprint bytes,
      alg: sorted algorithm identifiers,
      keys: sorted [{ id, publicKey bytes }],
      ts: canonical timestamp,
      ct: content type or null,
      hash: { alg, hash bytes },
      ph: { alg, policy hash bytes },
      vu?: expiry,
      vch?: version-chain hash descriptor,
      sch?: session-context hash descriptor
    })

The exact field names and domain separator are protocol-significant. Optional fields are omitted when absent. All selected signature handlers sign the same canonical bytes.

The canonical payload does not include signature values. It does include the exact selected algorithm set and corresponding public keys, so removing or replacing an algorithm entry changes the signed bytes.

## 7. Policy model

The normalized V3 policy includes version 3, issuerSignerId, sorted issuerAlgorithms, a signer rule (open or allowlist), an algorithm rule (open, issuer, or allowlist), optional requiredSigners, and optional quorum.minimumSigners.

The policy commitment is the selected digest over:

    UTF8("majik-envelope-policy-v3:")
    ||
    DeterministicCBOR({ v: 3, policy })

The issuer MUST create the first signature record. Its algorithm set MUST match issuerAlgorithms. Every co-signer MUST include the same policy commitment in that co-signer's own signed payload. Duplicate signer fingerprints are rejected.

Quorum counts distinct signer fingerprints, not cryptographic primitives or algorithm components. The implementation separately reports whether requirements are satisfied by cryptographically verified signers and by caller-trusted signers.

## 8. Authenticated seal

The unsealed snapshot contains the envelope version, derived algorithm union, policy, and complete signature-record list. The snapshot digest is computed over:

    UTF8("majik-envelope-snapshot-v3:")
    ||
    DeterministicCBOR(unsealed envelope snapshot)

The reference implementation defaults the snapshot digest to hash:sha3-512.

The seal payload is:

    UTF8("majik-envelope-seal-v3:")
    ||
    DeterministicCBOR({
      v: 3,
      snapshotHash,
      timestamp,
      sealedBy,
      policyHash
    })

The seal contains the snapshot hash, canonical timestamp, sealer fingerprint, and a V3 signature record over the seal payload. The sealer MUST be an existing envelope participant and its public-key set MUST match that participant's record. A sealed envelope rejects additional signer records and timestamp attachments.

The sealer signature is not merely a SHA3-512 checksum. The checksum commits to the snapshot; the V3 signature authenticates the seal statement.

## 9. Verification result model

The V3 verifier reports distinct dimensions:

- cryptographicallyValid: all signature records, policy integrity, timestamp cryptographic checks where present, and seal cryptographic integrity;
- verificationMode: content or commitment;
- contentVerified: whether the supplied original bytes were hashed and matched;
- policyEvaluation.satisfied: issuer and caller policy requirements for verified signers;
- policyEvaluation.trustedSatisfied: corresponding requirements for caller-trusted signers; and
- trusted: trust status obtained from caller-provided expected signers or a trust provider.

An embedded key is used for signature verification but is not promoted to a trusted identity merely because it is present.

## 10. Format adapters and companion protocols

The SDK supports V3 detached and supported embedded single-file workflows. The CLI executable is mjksig; V3 is the default for supported single-file sign, verify, inspect, and seal operations. The CLI also exposes V3 timestamp request and attachment operations.

The current CLI's folder, batch, and MJKSMAP flows remain routed through V2. The V3 SDK separately provides versioned MJKSMAP and batch APIs. This is an interface-surface limitation, not a claim that the V3 SDK lacks MJKSMAP support.

SignRoom, revision-chain, signing-order, chain-anchor, and V3 TSA structures are separately versioned extensions. They are not required to parse or verify a base V3 envelope.

## 11. Implementation claims that must remain qualified

- CBOR reduces serialization overhead; it does not make expensive signature algorithms computationally cheap.
- Embedded public keys enable cryptographic verification, not real-world identity authentication.
- A signer's timestamp is an assertion, not trusted time by itself.
- Commitment-only verification checks the signatures over a claimed digest, not the bytes of a file that has not been supplied.
- A valid authenticated seal does not independently provide content confidentiality, signer authorization, or a public trust path.
- The CLI does not expose every SDK extension through the same V3 command path.

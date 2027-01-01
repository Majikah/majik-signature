# MJKSIG V3 Implementation Mapping

**Purpose:** Keep the proposed Internet-Draft aligned with the current TypeScript implementation and disclose implementation boundaries.

This document describes the Majik Signature 3.0.1 implementation snapshot reviewed for draft revision -00. The package release number does not change the logical V3 protocol version. It is not a substitute for the normative Internet-Draft.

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

The current implementation permits at most 1,024 signer records and at most 32 selected algorithms in one signer record. These are independent upper bounds; the 16 MiB total payload limit can be reached first, and not every combination of maxima fits. The envelope top-level alg field is derived from the union of per-signer algorithm sets.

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
| previousSignatureHash | No | SHA-256 commitment to the immediately preceding immutable signer record; omitted on the issuer's first record and included by later co-signers |
| tsa | No | Optional V3 timestamp token |

The keys and signatures arrays use the same sorted, unique algorithm identifiers. Every selected algorithm has exactly one public key and one signature value. The parser validates algorithm-specific key and signature lengths.

The representation is structure-specific; JSON, envelope-wire CBOR, and canonical preimage CBOR are not interchangeable:

| Data | JSON representation | Envelope CBOR wire representation |
| --- | --- | --- |
| Signer fingerprint (`signerId`) | Canonical Base64 text | 32-octet byte string |
| Signer-record public keys and signatures | Canonical Base64 text | Byte strings |
| Signer-record hash descriptors (`contentHash`, `policyHash`, `versionChainHash`, `sessionContextHash`, `previousSignatureHash`) | `{ alg, hash }`, with lowercase-hex `hash` | `{ alg, hash }`, with byte-string `hash` |
| Issuer policy fingerprints and allowlisted public keys | Canonical Base64 text | **Remain Base64 text strings**; policy serialization does not convert them to byte strings |
| Envelope seal `sealedBy` | Canonical Base64 text | **Remains Base64 text** |
| Seal snapshot and policy hash descriptors | Lowercase-hex `MajikHashJSON` | Native `{ alg, hash: bstr }` descriptors |

The normalized issuer policy is hashed as `UTF8("majik-envelope-policy-v3:") || DeterministicCBOR({ v: 3, policy })`. The normalized policy object is encoded as it appears in the implementation: issuer and allowlisted signer fingerprints, allowed public keys, and required signer fingerprints remain Base64 text in this preimage.

The envelope snapshot is a distinct case. `envelopeSnapshot()` constructs the normalized JSON projection (envelope version, derived algorithm union, policy, and signer records returned by `toJSON()`); the snapshot domain separator is prepended to deterministic CBOR of that projection. Consequently, Base64 strings and lowercase-hex `MajikHashJSON` digest strings remain CBOR text in the snapshot preimage. The snapshot is not calculated over the CBOR-native envelope-wire map.

The seal-signing preimage is different again: it encodes `sealedBy` as a 32-octet byte string and uses CBOR-native hash descriptors. The seal's `sealedBy` field in the envelope wire map remains Base64 text.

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
      sch?: session-context hash descriptor,
      psh?: previous-signature hash descriptor
    })

The exact compact map labels and domain separator are protocol-significant. The `psh` member, when present, is an algorithm-tagged descriptor `{ alg: "hash:sha-256", hash: bstr }` containing exactly 32 digest octets. Optional fields are omitted when absent. All selected signature handlers sign the same canonical bytes. The embedded RFCXML contains CDDL for the wire envelope, policy, signer records, seal, compact signing payload, policy preimage, chain input, seal statement, and normalized JSON snapshot model.

The domain separator `majikah-signature-chain-v3:` is intentional and protocol-significant; it must not be normalized to a `majik-` prefix. The canonical payload does not include signature values. It does include the exact selected algorithm set and corresponding public keys, so removing or replacing an algorithm entry changes the signed bytes. For a linked co-signature, `psh` is present and commits to the immediately preceding immutable signer record.

### 6.1 Authenticated predecessor-chain hash

The predecessor hash is calculated as:

```text
SHA-256(
  UTF8("majikah-signature-chain-v3:")
  || DeterministicCBOR(normalized preceding signer CBOR record model without tsa)
)
```

The `tsa` attachment is excluded because it may be added after the original signer statement. The hash input uses the full descriptive signer-record CBOR map, with signer fingerprints, public keys, signature values, and digest bytes converted to CBOR-native byte strings. Every other normalized field is included, including the prior record's own `previousSignatureHash`. The current co-signer carries this hash as a CBOR `{ alg, hash }` descriptor under compact signed-payload label `psh`; its algorithm is fixed to `hash:sha-256`. The first issuer record omits the field; each subsequent co-signer signs the hash of the immediately preceding record.

When any record contains a predecessor commitment, the verifier validates the chain from the issuer through the last record present. A broken link, internal reordering, or substitution/removal of a record referenced by a later retained record fails order integrity. The chain does not detect truncation of one or more final records, because every valid prefix is itself a valid chain. Exact terminal-sequence completeness requires a separately retained and verified order/sequence attestation or an authenticated seal whose presence the application requires. When all records omit the field, the envelope is a historical unchained V3 envelope: it can retain historical cryptographic verification, but it provides no authenticated-order evidence.

Legacy multi-signer envelopes without a complete chain cannot be extended. A one-record issuer envelope can serve as the root of a new linked sequence. Concurrent co-signers that prepared records from the same stale snapshot must re-sign against the latest accepted envelope. Applications must atomically compare the expected head and append; the SDK does not provide distributed locking or shared-state arbitration.

## 7. Policy model

The normalized V3 policy includes version 3, issuerSignerId, sorted issuerAlgorithms, a signer rule (open or allowlist), an algorithm rule (open, issuer, or allowlist), optional requiredSigners, and optional quorum.minimumSigners.

The policy commitment is the selected digest over the domain-separated deterministic-CBOR policy payload. The `alg` member of the `policyHash` descriptor identifies the digest algorithm; verifiers use that identifier and reject unsupported algorithms. The reference profile currently supports `hash:sha-256`, `hash:sha-384`, `hash:sha-512`, `hash:sha3-256`, and `hash:sha3-512`; the SDK defaults to SHA-256. The algorithm is explicit in the descriptor and is not inferred from the content hash. Policy fingerprints and allowlisted public-key values stay Base64 text in the normalized policy CBOR map; this is intentionally different from the byte-string conversion used in a signer-record preimage.

    UTF8("majik-envelope-policy-v3:")
    ||
    DeterministicCBOR({ v: 3, policy })

The issuer MUST create the first signature record. Its algorithm set MUST match issuerAlgorithms. Every co-signer MUST include the same policy commitment in that co-signer's own signed payload. Duplicate signer fingerprints are rejected.

Quorum counts distinct signer fingerprints, not cryptographic primitives or algorithm components. In 3.0.1, required signer and quorum requirements are evaluated over caller-trusted identities. A cryptographically valid signature checked with its own embedded key does not satisfy a trusted identity requirement.

## 8. Authenticated seal

The unsealed snapshot contains the envelope version, derived algorithm union, policy, and complete signature-record list. The SDK first constructs the normalized JSON projection of the envelope and signer records, then calculates:

    UTF8("majik-envelope-snapshot-v3:")
    ||
    DeterministicCBOR(normalized JSON projection)

Within this projection, signer fingerprints, public keys, signature values, and TSA nonce/fingerprint values remain Base64 text; all `MajikHashJSON.hash` values remain lowercase hexadecimal text. It is not the same data model as the CBOR-native wire envelope. The reference implementation defaults the snapshot digest to hash:sha3-512.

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

The seal contains the snapshot hash, canonical timestamp, sealer fingerprint, and a V3 signature record over the seal payload. Its wire `sealedBy` member is Base64 text, while the separate seal-signing preimage converts it to a 32-octet byte string. The sealer MUST be an existing envelope participant and its public-key set MUST match that participant's record. A sealed envelope rejects additional signer records and timestamp attachments.

The sealer signature is not merely a SHA3-512 checksum. The checksum commits to the snapshot; the V3 signature authenticates the seal statement.

## 9. Verification result model

The V3 verifier reports distinct dimensions:

- cryptographicallyValid: all signature records, policy integrity, timestamp cryptographic checks where present, and seal cryptographic integrity;
- verificationMode: content or commitment;
- contentVerified: whether the supplied original bytes were hashed and matched;
- policyEvaluation.satisfied: issuer and caller policy requirements for verified signers;
- policyEvaluation.trustedSatisfied: corresponding requirements for caller-trusted signers; and
- trusted: trust status obtained from caller-provided expected signers or a trust provider;
- signingOrderIntegrity: predecessor-chain integrity when any record uses previousSignatureHash; and
- expectedPolicyHashMatches: comparison with a caller-pinned policy digest when supplied.

V3 verification requires every signer to match caller-established trust by default. A trusted match includes the fingerprint and exact set of algorithm identifiers and public-key bytes. The explicit `allowEmbeddedSigners: true` compatibility option allows cryptographic verification against embedded keys but does not make those signers trusted. Required signer and quorum constraints continue to count only caller-trusted identities.

The SDK exposes `requireSealed` to require seal presence and `expectedPolicyHash` to pin the normalized issuer policy digest. Requiring a trusted sealer or supplying an expected sealer also fails when no seal is present. Seal presence, cryptographic validity, and trusted sealer identity are separate outcomes.

Parsing with `fromJSON()` or `fromCBOR()` establishes structural validity, not semantic verification. A structurally valid envelope may still fail issuer-position, policy-integrity, or predecessor-chain verification; callers must run verification before trusting its claims.

The base envelope does not require every signer record to carry an identical `contentHash` descriptor. Commitment-only verification checks each signer's signature over that signer's claimed digest; it does not prove that different participants refer to the same bytes. If an application requires one common detached object, it must supply the original content and validate each signer's digest against those bytes.

## 10. Format adapters and companion protocols

The SDK supports V3 detached and supported embedded single-file workflows. The CLI executable is mjksig; V3 is the default for supported single-file sign, verify, inspect, and seal operations. The CLI also exposes V3 timestamp request and attachment operations.

The current CLI's folder, batch, and MJKSMAP flows remain routed through V2. The V3 SDK separately provides versioned MJKSMAP and batch APIs. MJKSMAP verification checks the authenticated manifest root and can distinguish a path match, content tampering at the expected path, and a relocated file whose bytes match a different manifest entry. These are companion-manifest behaviors, not base-envelope semantics or filesystem authorization. This is an interface-surface limitation, not a claim that the V3 SDK lacks MJKSMAP support.

SignRoom, revision-chain, signing-order attestations, chain-anchor, and V3 TSA structures are separately versioned extensions. The separate `MajikSignatureOrderV3` attestation is issuer-signed, commits to the exact ordered immutable signature-record sequence as well as the envelope policy, and is not part of the base MJKSIG container schema. Its verifier checks every participant signature and the original content bytes and requires caller-trusted key descriptors for every participant before reporting a valid identity order. These extensions are not required to parse or verify a base V3 envelope.

## 11. Implementation claims that must remain qualified

- CBOR reduces serialization overhead; it does not make expensive signature algorithms computationally cheap.
- Embedded public keys enable cryptographic verification, not real-world identity authentication.
- A signer's timestamp is an assertion, not trusted time by itself.
- Commitment-only verification checks the signatures over a claimed digest, not the bytes of a file that has not been supplied.
- A valid authenticated seal does not independently provide content confidentiality, signer authorization, or a public trust path.
- The CLI does not expose every SDK extension through the same V3 command path.

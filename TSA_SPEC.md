# Majik Timestamp Authority Protocol Specification

**Document status:** Working specification  
**Specification version:** 0.1  
**Protocol family:** MajikTimestamp  
**Maintainer:** Majikah Solutions OPC  
**Reference implementation:** [Majik Signature](https://github.com/Majikah/majik-signature)  
**Last reviewed against implementation:** 2026-12-09

> This document describes the Majik-native timestamp attestation format implemented by the Majik Signature V1 and V2 protocol models. It is not an RFC, an IETF standard, an RFC 3161 implementation, or a claim of independently audited time accuracy. The implementation status and limitations in this document are intentional.

## 1. Abstract

MajikTimestamp is a signed timestamp-attestation format used by the Majikah ecosystem. It binds a digest descriptor, a timestamp assertion, a server-generated nonce, and a timestamp-authority identity into a canonical payload signed with the versioned Majik Signature protocol.

The format supports two logical generations:

- V1 uses a fixed SHA-256 digest descriptor and the V1 Majik Signature profile.
- V2 uses the algorithm-tagged `HashEntry` model and the V2 Majik Signature profile.

A timestamp record is evidence that the identified Majik signing key signed the specified timestamp assertion and digest commitment. Whether that key is trusted, and whether its clock was sufficiently accurate, are separate verification and operational-policy decisions.

## 2. Status and scope

This is a working, implementation-oriented specification. It records the current public data contracts and canonicalization rules. It does not define an IETF protocol, a general-purpose TSA network protocol, a certificate authority, a time-distribution service, or a replacement for RFC 3161.

This document covers:

- V1 and V2 timestamp JSON data models.
- Timestamp request digest descriptors.
- Canonical signed-payload construction.
- Nonce and timestamp fields.
- Majik TSA identity binding.
- Cryptographic verification and external trust evaluation.
- Serialization considerations and security limitations.

It does not specify service authentication, billing, quotas, API routing, deployment topology, internal storage, private-key custody locations, or provider-specific infrastructure. Those concerns are outside the interoperable artifact format and must not be inferred from a timestamp record.

## 3. Terminology

**Timestamp authority (TSA):** The service or signing entity that creates a MajikTimestamp attestation.

**Requester:** The application that asks a TSA to attest to a digest.

**Verifier:** An implementation that validates a timestamp record and optionally evaluates the TSA identity against an independent trust configuration.

**Subject digest:** The digest of the content or signature-related object to which the TSA attestation refers.

**Digest scope:** The meaning of the subject digest. Current values are `content` and `signature`.

**Self-consistency:** Successful parsing, digest-binding checks, canonical-payload reconstruction, and cryptographic signature verification using the key material in the record.

**External trust:** Acceptance of the TSA signing key based on an independently obtained and configured trust source. Embedded public keys alone do not establish external trust.

## 4. Design principles

MajikTimestamp follows these principles:

1. The timestamp assertion is cryptographically bound to an explicit digest descriptor.
2. Digest algorithm identity is explicit; verifiers MUST NOT infer an algorithm from digest length.
3. The timestamp payload is domain-separated from ordinary content signatures.
4. V1 wire and canonicalization semantics remain immutable for historical verification.
5. V2 supports algorithm-tagged digests and the V2 signature-handler architecture.
6. Cryptographic validity and TSA trust are distinct outcomes.
7. A timestamp record does not, by itself, prove that the TSA clock was accurate or independently synchronized.
8. Implementations MUST reject unsupported schema or payload versions rather than silently reinterpret them.

## 5. Version model

The timestamp record schema version and the canonical payload version are separate values.

### 5.1 V1 record

The V1 record uses `version: 1`. Its payload is signed with the fixed V1 TSA domain separator and V1 canonical payload rules.

### 5.2 V2 record

The V2 record uses `version: 2`. It also carries `payloadVersion`, which identifies the canonical payload that was signed:

- `payloadVersion: 1` identifies a migrated legacy payload. The original V1 canonical bytes MUST be reconstructed for verification.
- `payloadVersion: 2` identifies a newly created V2 payload.

A migrated record MUST NOT be re-signed or have its historical canonical payload silently upgraded during normalization.

## 6. Data model

The JSON Schemas in [schemas/majik-timestamp-v1.schema.json](schemas/majik-timestamp-v1.schema.json) and [schemas/majik-timestamp-v2.schema.json](schemas/majik-timestamp-v2.schema.json) provide structural schemas. Runtime validators MUST additionally enforce cryptographic constraints that JSON Schema cannot express, including algorithm-specific digest lengths, canonical encodings, signature validity, and digest recomputation.

### 6.1 V1 timestamp record

A V1 record has the following logical shape:

```ts
interface MajikTimestamp {
  version: 1;
  id: string;
  payload: MajikTSAPayload;
  signature: MajikSignatureJSON;
}

interface MajikTSAPayload {
  digest: {
    algorithm: "SHA-256";
    value: string;             // canonical Base64, 32 decoded bytes
    scope?: "content" | "signature";
  };
  nonce: string;               // canonical Base64, 32 decoded bytes
  timestamp: string;           // ISO 8601 timestamp
  tsa: {
    id: string;
    signerFingerprint: string; // canonical Base64 fingerprint
  };
}
```

The V1 full signature record is defined by the V1 signature schema in `src/protocol/v1/types.ts`.

### 6.2 V2 timestamp record

A V2 record has the following logical shape:

```ts
interface MajikTimestampV2 {
  version: 2;
  payloadVersion: 1 | 2;
  id: string;
  payload: MajikTSAPayloadV2;
  signature: MajikSignatureV2JSON;
}

interface MajikTSAPayloadV2 {
  digest: HashEntry & {
    scope?: "content" | "signature";
  };
  nonce: string;               // canonical Base64, 32 decoded bytes
  timestamp: string;           // ISO 8601 timestamp
  tsa: {
    id: string;
    signerFingerprint: string;
  };
}
```

The V2 `HashEntry` JSON representation is:

```json
{
  "alg": "hash:sha-256",
  "hash": "lowercase hexadecimal digest"
}
```

The algorithm identifier and digest encoding are part of the commitment. A verifier MUST validate that the digest length matches the selected registered hash algorithm.

### 6.3 Record identifier

The top-level `id` is an issuance/correlation identifier. The current canonical TSA payload builders do not include this top-level field in the signed payload. It MUST NOT be treated as an authenticated security attribute or used as the sole replay-prevention mechanism. Implementations SHOULD validate its presence and bounds as part of structural validation.

### 6.4 TSA identity

The signed `tsa` object contains:

- `id`: a stable service or authority identifier.
- `signerFingerprint`: the MajikKey fingerprint associated with the signing key.

The fingerprint in the payload MUST equal the signer identity in the nested signature record. A matching fingerprint establishes internal identity consistency; it does not establish that the signer is trusted.

## 7. Digest model and scope

### 7.1 V1 digest

V1 supports SHA-256 only. The digest value is canonical Base64 encoding of exactly 32 bytes.

### 7.2 V2 digest

V2 uses the shared MajikHash `HashEntry` representation. The algorithm is explicit and must be supported by the implementation's hash registry and local verification policy.

Hash agility does not mean every registered algorithm is equally suitable for every use. Deployments SHOULD define an allowlist of acceptable hash algorithms and SHOULD reject deprecated or weak algorithms.

### 7.3 Digest scope

The optional `scope` property supports:

- `content`: the digest refers to the original content bytes represented by the signed record's content hash.
- `signature`: the digest refers to the versioned, domain-separated canonical unsigned signature-attestation representation defined by the corresponding Majik Signature protocol.

For backwards compatibility, an omitted scope is interpreted as `content`.

A verifier MUST recompute the expected digest for the declared scope and compare both the algorithm identifier and digest bytes. A verifier MUST NOT treat a content-scoped digest as a signature-scoped digest or vice versa.

The signature-attestation preimages are defined by the matching V1/V2 Majik Signature specification and implementation. The `tsa` field is excluded from the unsigned signer-record commitment to avoid a circular dependency.

## 8. Nonce

The current implementation generates a 32-byte nonce using a cryptographically secure random source and represents it as canonical Base64 in JSON.

The nonce is included in the signed TSA payload. Verifiers MUST validate its encoding and decoded length before cryptographic verification.

The current protocol uses a TSA-generated nonce. It is not a requester challenge echoed by the TSA. Therefore, the nonce alone does not prove that a requester initiated the issuance at a particular moment, and it does not replace service-side replay controls or verifier freshness policy.

## 9. Timestamp representation

The timestamp is represented as an ISO 8601 string. Current SDK issuance defaults to a UTC timestamp formatted with millisecond precision.

The timestamp value is an assertion made by the TSA signing process and is covered by the TSA signature. A verifier can establish that the signing key signed that value. The signature does not independently establish that the clock was correct.

The protocol currently does not encode a quantified accuracy interval, maximum clock error, time-source identity, synchronization evidence, or holdover status. Such properties belong to an operational TSA policy and MUST NOT be inferred from the timestamp string.

## 10. Canonical signed payloads

Canonicalization is security-critical. Implementations MUST reproduce the exact version-specific byte sequence. They MUST NOT reserialize payloads with a different property order, whitespace policy, number formatting, field-presence rule, or encoding.

### 10.1 V1 canonical payload

The V1 domain separator is:

```text
majikah-tsa-v-1:
```

The V1 canonical body is compact UTF-8 JSON produced with the following property order:

```json
{
  "digest": {
    "algorithm": "SHA-256",
    "value": "<canonical-base64-digest>",
    "scope": "content"
  },
  "nonce": "<canonical-base64-32-byte-nonce>",
  "timestamp": "2026-01-01T00:00:00.000Z",
  "tsa": {
    "id": "<authority-identifier>",
    "signerFingerprint": "<canonical-base64-fingerprint>"
  }
}
```

The `scope` member is omitted when it is undefined. It is not serialized as `null`.

The signed bytes are the UTF-8 encoding of the domain separator followed immediately by the UTF-8 encoding of the compact JSON body. There is no delimiter or newline between them.

### 10.2 V2 canonical payload

The V2 domain separator is:

```text
majikah-tsa-v2:
```

The V2 canonical body is compact UTF-8 JSON with this exact property order:

```json
{
  "digest": {
    "alg": "hash:sha-256",
    "hash": "<lowercase-hex-digest>",
    "scope": "content"
  },
  "nonce": "<canonical-base64-32-byte-nonce>",
  "timestamp": "2026-01-01T00:00:00.000Z",
  "tsa": {
    "id": "<authority-identifier>",
    "signerFingerprint": "<canonical-base64-fingerprint>"
  }
}
```

The `scope` member is omitted when undefined. The V2 digest uses the canonical JSON representation of `HashEntry`; it MUST NOT be converted to V1 Base64 form before constructing V2 canonical bytes.

The signed bytes are the UTF-8 encoding of the V2 domain separator followed immediately by the UTF-8 encoding of the compact JSON body.

### 10.3 Version separation

The V1 and V2 domain separators are distinct. A V1 signature MUST NOT be interpreted as a V2 TSA signature. A V2 verifier handling `payloadVersion: 1` MUST use the V1 canonicalization and applicable legacy hash representation.

## 11. Signature model

The TSA payload is signed as a Majik Signature record.

- V1 uses the V1 signature record and its fixed hybrid signing behavior.
- V2 uses the V2 signature record, the declared algorithm-specific public keys and signature entries, and the V2 signature-handler rules.

The signature record includes verification material. This enables self-contained cryptographic verification, but embedded verification keys are untrusted input until compared with an independently configured trust source.

A verifier MUST verify every signature algorithm declared by the record and MUST reject missing, duplicate, malformed, or unsupported algorithm entries according to the corresponding Majik Signature version rules.

The timestamp record is not a CMS SignedData object and does not contain an X.509 TSA certificate unless an application separately carries such evidence.

## 12. Issuance behavior

A conforming issuer:

1. Accepts a supported digest descriptor.
2. Validates the digest algorithm and encoded digest length.
3. Selects a timestamp value from its configured time source.
4. Generates a fresh nonce using a cryptographically secure random source.
5. Constructs the version-specific TSA payload.
6. Signs the exact canonical bytes using the selected Majik Signature version.
7. Returns a complete timestamp record containing the payload and signature.

Issuers MUST NOT sign a digest descriptor that they have not structurally validated. Issuers SHOULD enforce a locally configured hash-algorithm policy. Issuers SHOULD ensure that issuance identifiers are unique within their intended namespace, but the current top-level identifier is not covered by the canonical TSA payload.

The issuance transport, user authentication, rate limiting, billing, quota accounting, and response caching are service concerns, not wire-protocol requirements.

## 13. Verification behavior

A verifier SHOULD report distinct outcomes for structural validity, cryptographic validity, and external trust.

At minimum, verification includes:

1. Validate the exact timestamp schema version and payload version.
2. Validate required fields, canonical encodings, field bounds, and nonce length.
3. Validate the declared digest algorithm and digest length.
4. Recompute the expected subject digest according to its declared scope.
5. Compare the recomputed digest descriptor with the signed payload descriptor.
6. Confirm that `payload.tsa.signerFingerprint` matches the nested signature record's signer identity.
7. Reconstruct the exact version-specific canonical bytes.
8. Verify the nested Majik Signature.
9. If trust is required, compare the TSA signing identity and complete key set against an independently provisioned trust source.
10. Apply application-specific timestamp freshness, time-acceptance, revocation, and archival policies.

A verifier MUST NOT report an embedded-key-only signature check as proof of external TSA identity. Implementations SHOULD expose separate `valid` and `trusted` outcomes, matching the distinction in the V2 verification result.

## 14. Trust and key lifecycle

Trust is external to the timestamp record. Applications are responsible for obtaining TSA trust material through an authenticated, independently trusted channel.

A trust configuration SHOULD define:

- Accepted TSA identifiers and signing-key identities.
- Accepted signature and hash algorithms.
- Key activation and retirement rules.
- Compromise and revocation handling.
- Historical verification behavior.
- Whether a timestamp must be trusted at issuance time, verification time, or both.

The timestamp format does not itself define a public key directory, certificate authority, revocation protocol, or trust-bundle distribution service.

## 15. Serialization

### 15.1 JSON

JSON representations use the field names defined in Section 6. Binary values represented as strings use their version-specific canonical encoding: V1 uses Base64 for SHA-256 digests; V2 HashEntry uses lowercase hexadecimal digest text.

### 15.2 CBOR

The library provides CBOR-native representations for timestamp records nested in the corresponding Majik Signature structures. Binary values are represented as CBOR byte strings where defined by the versioned CBOR mapping.

The CBOR representation is a serialization of the logical record; it does not alter the canonical bytes that are signed. A parser MUST select the appropriate logical version and CBOR mapping explicitly.

### 15.3 No standalone container claim

This specification does not currently assign a dedicated timestamp file extension, standalone binary framing header, media type, URI scheme, or IANA identifier to MajikTimestamp. Timestamp records are currently carried as part of Majik Signature data structures.

## 16. Versioning and compatibility

V1 canonicalization is frozen. Changes to its domain separator, field order, omitted-field rules, digest representation, or signature reconstruction would invalidate existing V1 attestations and are prohibited.

V2 adds the algorithm-tagged hash model and the V2 signature-handler architecture. Future changes that alter canonical bytes or required fields require a new payload version and explicit version dispatch.

Readers MUST reject unsupported versions. Migration may normalize representation, but it MUST preserve the original payload version and canonical bytes needed to verify historical signatures. Migration MUST NOT silently re-sign old timestamps.

## 17. Security considerations

### 17.1 Signed time is not independently proven time

A signature demonstrates that a signing key signed a timestamp value. It does not independently prove that the value accurately reflects UTC. Clock compromise, synchronization failure, host compromise, administrative error, or incorrect time-source configuration can produce correctly signed but inaccurate timestamps.

### 17.2 Embedded keys do not establish trust

An attacker can construct a self-consistent timestamp record with an attacker-controlled key. Verifiers requiring an authoritative TSA MUST use an independent trust configuration.

### 17.3 Digest substitution and scope confusion

Verifiers MUST validate the algorithm identifier, digest length, digest bytes, and scope. They MUST NOT compare digest values alone or infer scope from context.

### 17.4 Nonce interpretation

A TSA-generated nonce contributes uniqueness to the signed payload. It is not a requester challenge and does not independently prevent replay or prove request freshness.

### 17.5 Identifier integrity

The current top-level timestamp `id` is not included in the signed canonical payload. Applications MUST treat it as non-security correlation metadata.

### 17.6 Algorithm agility

Algorithm agility introduces downgrade and policy risks. Applications SHOULD define allowed algorithm sets and MUST reject algorithms not supported by the local implementation and policy. The presence of an algorithm identifier does not establish that the algorithm is secure or approved for every use.

### 17.7 Long-term verification

Applications that need long-term evidence SHOULD preserve the timestamp record, the relevant trusted public-key material, policy version, key lifecycle evidence, and any external revocation or audit material needed by their archival policy. The timestamp record alone does not provide all of this evidence.

### 17.8 Resource exhaustion

Parsers MUST apply bounds to input size, nesting depth, arrays, strings, and cryptographic operations. Untrusted timestamp records must be structurally validated before expensive cryptographic processing.

## 18. IANA considerations

This working specification requests no IANA actions. It defines no IANA registry, code point, port, media type, URI scheme, or object identifier.

Any future IANA request will be documented in a separate revision with a precise registry, requested value, registration policy, and expert-review requirements. A vendor-specific media type may be considered if a standalone timestamp artifact and its media-type semantics are finalized.

## 19. Interoperability with existing standards

MajikTimestamp is a native Majikah format. It is not wire-compatible with RFC 3161 and does not implement RFC 5816's CMS certificate-identification structures.

RFC 3161 and RFC 5816 are useful interoperability references. An adapter may translate a Majik subject digest into an RFC 3161 request and carry the returned CMS TimeStampToken as separate evidence. Such an adapter does not make the native MajikTimestamp object an RFC 3161 token.

See [TSA_INTEROPERABILITY.md](TSA_INTEROPERABILITY.md).

## 20. Implementation status

The specification records the following repository-level implementation status as of 2026-12-09:

| Capability | V1 | V2 |
|---|---|---|
| Timestamp record type | Implemented | Implemented |
| TSA payload type | Implemented | Implemented |
| Domain-separated canonical bytes | Implemented | Implemented |
| SHA-256 digest | Implemented | Supported through registry |
| Algorithm-tagged digest | No | Implemented |
| Content/signature scope | Implemented | Implemented |
| 32-byte generated nonce | Implemented | Implemented |
| Nested Majik Signature | V1 record | V2 record |
| Legacy migration support | Source format | V1 payload retained |
| Independent trust evaluation | Supported by API | Supported by API |
| RFC 3161 CMS token | Not implemented | Not implemented |
| RFC 5816 ESSCertIDv2 | Not implemented | Not implemented |
| Quantified time accuracy | Not encoded | Not encoded |

This table describes library capabilities, not a claim that every deployed service adapter exposes every library feature.

## 21. References

### Normative implementation references

- [Majik Signature V1 types](src/protocol/v1/types.ts)
- [Majik Signature V2 types](src/protocol/v2/types.ts)
- [Majik TSA canonical payload builders](src/core/payload.ts)
- [Majik Signature V2 verification](src/protocol/v2/signature.ts)
- [Majik Signature specification](MJKSIG_SPEC.md)
- [Crypto agility V2 design](CRYPTO_AGILITY_V2.md)

### Informative standards references

- [RFC 3161 — Internet X.509 Public Key Infrastructure Time-Stamp Protocol](https://www.rfc-editor.org/rfc/rfc3161)
- [RFC 5816 — ESSCertIDv2 Update for RFC 3161](https://www.rfc-editor.org/rfc/rfc5816)
- [RFC 5035 — Enhanced Security Services (ESS) Update](https://www.rfc-editor.org/rfc/rfc5035)
- [RFC 2119 — Key words for use in RFCs](https://www.rfc-editor.org/rfc/rfc2119)
- [RFC 8174 — Ambiguity of Uppercase vs Lowercase in RFC 2119 Key Words](https://www.rfc-editor.org/rfc/rfc8174)

## Appendix A. Open specification work

The following items must be resolved before this document is treated as a stable public protocol specification or submitted as an Internet-Draft:

- Publish deterministic test vectors for both canonical payload versions.
- Define formal limits for all TSA metadata and accepted timestamp ranges.
- Define a stable public algorithm profile and deprecation process.
- Specify standalone request/response transport semantics if a public transport protocol is intended.
- Define the operational time-source and accuracy policy, with evidence to support any published assurance.
- Define trust-bundle publication, key rollover, retirement, and compromise semantics.
- Decide whether the top-level identifier should be cryptographically bound in a future payload version.
- Complete independent cryptographic and protocol review.
- Reconcile the library's V2 capabilities with the service adapter's accepted request profile.
- Review the IANA and IPR sections before any RFC submission.

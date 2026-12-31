# Majik Timestamp Authority Protocol Specification

**Document status:** Working specification  
**Specification version:** 0.1  
**Protocol family:** MajikTimestamp  
**Maintainer:** Majikah Solutions OPC  
**Reference implementation:** [Majik Signature](https://github.com/Majikah/majik-signature)  
**Last reviewed against implementation:** 2026-12-31

> This document describes the Majik-native timestamp attestation formats implemented by the Majik Signature V1, V2, and V3 protocol models. It is not an RFC, an IETF standard, an RFC 3161 implementation, or a claim of independently audited time accuracy. The V1/V2 payload formats remain unchanged; V3 uses its own deterministic-CBOR domains and request-bound token model.

## 1. Abstract

MajikTimestamp is a signed timestamp-attestation format used by the Majikah ecosystem. It binds a digest descriptor, a timestamp assertion, a server-generated nonce, and a timestamp-authority identity into a canonical payload signed with the versioned Majik Signature protocol.

The format supports three logical generations:

- V1 uses a fixed SHA-256 digest descriptor and the V1 Majik Signature profile.
- V2 uses the algorithm-tagged `HashEntry` model and the V2 Majik Signature profile.
- V3 uses deterministic CBOR, a requester-generated 32-byte nonce and request ID, a V3 TSA policy commitment, and a V3 signature over a domain-separated timestamp payload. Signature-scope tokens can provide historical signature-time evidence after the TSA signature and authority trust have both been verified.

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

### 5.3 V3 record

The V3 token uses `version: 3` and `payloadVersion: 3`. V3 is not a V2 token with a changed version number: its payload, policy commitment, and signature use distinct V3 domain separators and deterministic-CBOR encoding. V3 timestamp tokens are nested in V3 signature records and are not accepted as V1/V2 tokens.

## 6. Data model

The JSON Schemas in [../schemas/majik-timestamp-v1.schema.json](../schemas/majik-timestamp-v1.schema.json) and [../schemas/majik-timestamp-v2.schema.json](../schemas/majik-timestamp-v2.schema.json) provide structural schemas. Runtime validators MUST additionally enforce cryptographic constraints that JSON Schema cannot express, including algorithm-specific digest lengths, canonical encodings, signature validity, and digest recomputation.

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

The V1 full signature record is defined by the V1 signature schema in `../src/protocol/v1/types.ts`.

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

### 6.3 V3 timestamp token

A V3 timestamp token has this logical JSON shape:

```ts
interface MajikTimestampV3 {
  version: 3;
  payloadVersion: 3;
  id: string;
  payload: {
    requestId: string;
    digest: HashEntry & { scope: "content" | "signature" };
    nonce: string; // canonical Base64, exactly 32 bytes
    timestamp: string;
    accuracyMs?: number;
    tsa: {
      id: string;
      signerFingerprint: string;
      policyId?: string;
    };
  };
  policy: {
    version: 3;
    tsaId: string;
    signerId: string;
    algorithms: string[]; // unique, sorted KeyIds
  };
  signature: MajikSignatureV3JSON; // nested TSA signature; no nested tsa property
}
```

The structural JSON schema is [schemas/majik-timestamp-v3.schema.json](../schemas/majik-timestamp-v3.schema.json). Runtime validation additionally checks canonical Base64, exact key sets, algorithm registry membership, policy/payload identity agreement, and cryptographic verification.

The associated `MajikTSARequestV3` is created by the requester and contains `version: 3`, a generated `requestId`, an algorithm-tagged digest and scope, a 32-byte random nonce, and the subject signature's asserted `signedAt`. The TSA response MUST echo the request ID, nonce, digest descriptor, and scope unchanged. The request ID and nonce are included in the signed V3 TSA payload.

V3 policy binds the TSA ID, signer fingerprint, and sorted signature algorithms through a dedicated policy hash. The nested TSA signature MUST match the policy's signer and algorithm set and MUST carry the policy commitment. Nested timestamp tokens are prohibited.

### 6.4 Record identifier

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

### 10.4 V3 canonical payloads

V3 uses deterministic CBOR for the TSA payload and TSA policy. It does not reuse V1/V2 compact-JSON canonicalization.

The V3 timestamp payload domain separator is:

```text
majikah-tsa-v3:
```

The deterministic-CBOR map contains the following fields (optional fields are omitted, not encoded as null):

- `version: 3`
- `requestId`
- `digest` with `alg`, lowercase hexadecimal `hash`, and `scope`
- `nonce` as a 32-byte CBOR byte string
- `timestamp`
- optional `accuracyMs`
- `tsa` with `id`, 32-byte signer fingerprint, and optional `policyId`

The signed bytes are the UTF-8 domain separator followed by the deterministic-CBOR encoding of that map.

The V3 timestamp policy domain separator is:

```text
majikah-tsa-policy-v3:
```

Its deterministic-CBOR map contains `version: 3`, `tsaId`, the 32-byte signer fingerprint, and the sorted algorithm ID array. The nested V3 TSA signature's mandatory `policyHash` is the selected MajikHash digest of the domain-separated policy bytes.

For `scope: "signature"`, the request digest is computed over the completed V3 signature attestation. Its domain separator is:

```text
majik-signature-attestation-v3:
```

The attestation body is deterministic CBOR over the canonical V3 signature fields, excluding the optional attached TSA token. This avoids a circular commitment and means the timestamp refers to the signature record rather than only its source content. For `scope: "content"`, the request digest is the signature record's content hash.

The V3 token's nested TSA signature is a V3 record over the domain-separated timestamp bytes. The nested record MUST NOT itself contain a TSA token.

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

### V3 verification

V3 verification MUST:

1. Parse only the declared V3 timestamp schema and reject nested TSA tokens.
2. Validate the exact request ID, nonce length/encoding, digest algorithm, digest scope, TSA identity, sorted policy algorithms, and policy commitment.
3. Recompute the digest from the subject record (content scope) or the canonical signature attestation (signature scope).
4. Verify the nested V3 TSA signature over the exact domain-separated deterministic-CBOR payload.
5. When an original `MajikTSARequestV3` is available, compare request ID, nonce, signedAt, digest algorithm/value, and scope exactly.
6. Apply the caller-selected freshness policy: maximum token age is optional; maximum future skew defaults to zero; the TSA timestamp MUST NOT predate the subject signature's asserted timestamp.
7. Evaluate the TSA identity/key set using an explicitly supplied expected TSA descriptor or `TrustProvider` with purpose `timestamp-authority`.

A self-consistent but untrusted TSA token has `valid: true`, `cryptographicallyValid: true`, and `trusted: false`. Token validity and external TSA trust are separate. A V3 envelope requires `requireTrustedTimestamps: true` to require a trusted, signature-scope timestamp for each signer.

Only a V3 signature-scope token that is both cryptographically valid and trusted by the caller's timestamp-authority policy can be used as internal historical time evidence for key/authorization lifecycle evaluation. A content-scope token does not prove that the signer signature existed at the TSA timestamp. A token's signed `accuracyMs` is metadata asserted by the TSA and does not independently prove clock accuracy.

The requester-generated nonce and request ID bind one request to its response. They do not by themselves create global replay protection: services that require one-time issuance MUST maintain server-side request/nonce uniqueness and replay state. Verification with `expectedRequest` or the CLI's required saved request checks exact request binding.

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

## 19. Standards interoperability boundary

MajikTimestamp is a native Majikah format. It is not wire-compatible with RFC 3161 and does not claim RFC 5816 CMS certificate-identification support.

The detailed standards comparison and optional adapter boundary are maintained in the canonical [IETF interoperability notes](./ietf/TSA_INTEROPERABILITY.md).

## 20. Implementation status

The specification records the following repository-level implementation status as of 2026-12-09:

| Capability | V1 | V2 | V3 |
|---|---|---|---|
| Timestamp record type | Implemented | Implemented | Implemented |
| TSA payload type | Implemented | Implemented | Implemented |
| Canonical signed payload | Domain-separated compact JSON | Domain-separated compact JSON | Domain-separated deterministic CBOR |
| Algorithm-tagged digest | No | Implemented | Implemented |
| Content/signature scope | Implemented | Implemented | Implemented |
| 32-byte nonce | TSA-generated | TSA-generated | Requester-generated and echoed |
| Request ID in signed payload | No | No | Yes |
| TSA policy commitment | No | V2 token identity through nested signer | Dedicated V3 policy hash |
| Nested Majik Signature | V1 record | V2 record | V3 record; no nested TSA |
| External trust evaluation | Supported by API | Supported by API | Caller-supplied timestamp-authority trust |
| Trusted signature-time lifecycle evidence | Not provided | Not provided | Signature-scope token can supply verified evidence after TSA trust validation |
| RFC 3161 CMS token | Not implemented | Not implemented | Not implemented |
| RFC 5816 ESSCertIDv2 | Not implemented | Not implemented | Not implemented |
| Independently proven clock accuracy | Not provided | Not provided | Not provided; accuracyMs is signed metadata only |

This table describes library capabilities, not a claim that every deployed service adapter exposes every library feature.

## 21. References

### Normative implementation references

- [Majik Signature V1 types](../src/protocol/v1/types.ts)
- [Majik Signature V2 types](../src/protocol/v2/types.ts)
- [Majik TSA canonical payload builders](../src/core/payload.ts)
- [Majik Signature V2 verification](../src/protocol/v2/signature.ts)
- [Majik Signature specification](../MJKSIG_SPEC.md)
- [Crypto agility V2 design](CRYPTO_AGILITY_V2.md)

### Standards references

See [ietf/README.md](./ietf/README.md) for the canonical index of related standards references and interoperability material.

## Appendix A. Open specification work

The following native protocol items must be resolved before this document is treated as a stable public protocol specification:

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

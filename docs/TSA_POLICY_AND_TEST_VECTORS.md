# Timestamp Authority Policy and Test Vectors

This document combines the public timestamp-authority operating policy with canonical-preimage test vectors. The protocol's wire format and verification requirements remain in [TSA_SPEC.md](./TSA_SPEC.md).

## Timestamp authority policy


**Policy status:** Public working policy  
**Policy version:** 0.1  
**Operator:** Majikah Solutions OPC  
**Applies to:** Majikah-operated MajikTimestamp issuance services  
**Last reviewed:** 2026-12-09

> This document is a public policy baseline, not a certification, audit report, service-level agreement, or guarantee of quantified time accuracy. Items marked **Not yet specified** must not be represented externally as implemented assurances.

### 1. Purpose

This policy describes the trust and operational properties that a verifier should consider when accepting a timestamp issued by a Majikah Timestamp Authority.

The policy is separate from [TSA_SPEC.md](TSA_SPEC.md):

- The specification defines the signed data format and verification rules.
- This policy defines operational expectations and the evidence needed to trust a timestamp service.

A cryptographically valid timestamp is not automatically a trusted or accurate timestamp.

### 2. Policy status and assurance boundary

MajikTimestamp currently carries a signed timestamp assertion, a digest descriptor, a nonce, and a TSA signer identity. The signature establishes that the corresponding signing key signed those values.

This policy does not claim that the current service has undergone an independent audit, conforms to RFC 3161, uses a certified time source, meets a quantified UTC accuracy bound, or provides a legally qualified timestamping service.

Verifiers MUST distinguish:

1. **Structural validity** — the record follows a supported schema.
2. **Cryptographic validity** — the subject digest and TSA signature verify.
3. **Identity trust** — the TSA signing key matches an independently trusted identity.
4. **Time assurance** — the TSA's clock, synchronization, and operating controls satisfy the verifier's policy.

A successful result in one category does not imply success in the others.

### 3. Service identity

Each timestamp includes a TSA identity object:

- `id` identifies the timestamp service or authority.
- `signerFingerprint` identifies the MajikKey signing identity associated with the token.

The fingerprint inside the payload MUST match the identity of the nested signature record.

Applications that require trusted timestamps MUST obtain the expected TSA identity and public keys through an independent authenticated channel. They MUST NOT treat public keys embedded in a token as trusted merely because the token is self-consistent.

This public policy intentionally does not publish live signer fingerprints, key material, secret references, key-storage locations, or internal trust-distribution configuration.

### 4. Signing-key protection and lifecycle

The TSA signing key is controlled by the service operator. The private key MUST NOT be included in a timestamp artifact, API response, public documentation, or trust bundle.

The operator SHOULD maintain documented controls for:

- Restricting signing operations to authorized service components and personnel.
- Limiting access to private signing material.
- Separating signing privileges from ordinary application permissions.
- Protecting backup and recovery material.
- Rotating keys under a documented lifecycle.
- Retiring or revoking compromised keys.
- Preserving historical verification evidence for timestamps issued before key retirement.

**Current public assurance status:** The wire format exposes the signing identity and public verification material, but this repository does not publish an independently audited key-custody design, hardware-security-module claim, key-rotation interval, or compromise-response time. No such assurance should be inferred.

### 5. Time source and timestamp accuracy

The timestamp value is signed as part of the TSA payload. The current SDK issuance path defaults to a UTC ISO 8601 value generated from the runtime wall clock when no explicit timestamp is supplied.

The code-level timestamp format does not establish clock accuracy.

The following operational details are **Not yet specified by this public policy**:

- The authoritative upstream time source or sources.
- The synchronization protocol and configuration.
- The maximum permitted offset from UTC.
- The measurement method and monitoring interval.
- Clock drift detection and alerting.
- Holdover behavior when external synchronization is unavailable.
- The accuracy or uncertainty bound to be claimed to verifiers.
- Independent audit evidence for time-source controls.

Until these items are formally specified and supported by evidence, Majikah makes no quantified timestamp-accuracy or UTC-traceability claim through this policy.

A verifier that needs a bounded time error MUST apply a policy that has a published, evidence-backed accuracy limit. It MUST NOT derive such a limit from the number of decimal places in the timestamp string.

### 6. Request and algorithm profile

The Majik Signature library has distinct V1 and V2 TSA data models.

- V1 uses a SHA-256 digest represented as canonical Base64.
- V2 uses the algorithm-tagged `HashEntry` representation and can use hash algorithms supported by the V2 hash registry and local policy.

The reviewed service-facing request validator currently accepts the legacy SHA-256/Base64 request profile. The library's V2 hash agility MUST NOT be interpreted as proof that every service adapter currently accepts every V2 digest algorithm.

The operator SHOULD publish an explicit service profile identifying:

- Accepted request schema versions.
- Accepted digest algorithms.
- Accepted digest scopes.
- Signature algorithm profile.
- Timestamp format and any accuracy policy.
- Whether the service accepts only SDK-generated nonces or also requester-provided challenges.

Unsupported algorithms MUST be rejected explicitly. A service MUST NOT silently substitute a different digest algorithm.

### 7. Nonce, uniqueness, and replay

Current library issuance generates a 32-byte nonce from a cryptographically secure random source and includes it in the signed payload.

The nonce is TSA-generated; it is not a client challenge echoed by the service. Consequently:

- A verifier MUST verify the nonce encoding and length.
- A verifier MUST NOT interpret the nonce alone as proof that the requester initiated a fresh transaction.
- Applications requiring request freshness SHOULD use an application-level challenge or issuance correlation mechanism.
- The operator SHOULD define uniqueness expectations for issuance identifiers and the lifecycle of repeated requests.

The top-level timestamp record `id` is currently not included in the signed canonical TSA payload. It is correlation metadata, not an authenticated anti-replay control.

### 8. Verification and trust policy

Applications SHOULD pin TSA public keys or a trust bundle obtained from a separate trusted channel.

A verifier SHOULD return separate outcomes for:

- Record structure.
- Subject digest match.
- TSA signature validity.
- TSA identity trust.
- Timestamp acceptability under local time policy.

A verifier MUST reject a token when the digest descriptor, digest bytes, scope, signature, or required trusted identity does not validate.

A verifier SHOULD retain enough context to explain whether an acceptance decision was based on embedded-key self-consistency or externally provisioned TSA trust.

### 9. Key rollover, revocation, and historical verification

**Not yet specified:** The public service policy does not currently define a complete machine-readable key-status service, certificate revocation mechanism, or signed historical trust archive for MajikKey TSA identities.

Until a separate key-status and rollover policy exists, integrators SHOULD retain the trusted public-key material and the policy snapshot used when a timestamp is accepted.

A key's later retirement does not automatically invalidate every timestamp previously signed by that key. Historical acceptance requires a documented policy for key validity periods, compromise timing, issuance records, and any external evidence available to the verifier.

If a key is known to have been compromised, the verifier's policy SHOULD consider the earliest defensible compromise time and MUST NOT assume that an embedded timestamp proves issuance occurred before compromise.

### 10. Audit, retention, and availability

The timestamp artifact is self-contained for cryptographic verification when its included public key material is available. This does not imply that the service retains an independent immutable issuance log or that the artifact can be recovered from the service.

The following operational commitments are **Not yet specified** by this policy:

- Issuance-log retention period.
- Tamper-evidence or independent audit of issuance logs.
- Backup and disaster-recovery objectives.
- Service availability objectives.
- Incident notification commitments.
- Evidence preservation following service retirement.

No retention, availability, or recovery guarantee should be inferred unless it is separately published in an applicable service agreement.

### 11. Privacy and data minimization

The timestamp request is intended to carry a digest descriptor rather than the underlying document content. Clients SHOULD submit only the digest and metadata required by the selected request profile.

A digest may still be linkable to known content, especially for predictable or low-entropy inputs. Applications SHOULD assess whether a digest could reveal information about the underlying content before submitting it to a remote service.

The protocol does not require the TSA to receive the original document. Applications SHOULD avoid sending document contents, private keys, credentials, or unrelated personal data as timestamp metadata.

### 12. Service controls that are outside this public protocol policy

Authentication, authorization, rate limits, quotas, credit accounting, payment processing, response reuse, caching, internal routing, internal storage, deployment regions, network topology, secret-management products, and provider-specific infrastructure are service implementation details.

They are deliberately not specified here. They do not change the cryptographic meaning of a MajikTimestamp and MUST NOT be represented as protocol guarantees.

This public policy intentionally excludes operational secrets and security-sensitive implementation details. Security reports should use the repository's private vulnerability-reporting channel rather than public issues.

### 13. Claims and prohibited inferences

Unless separately supported by a published, independently reviewable policy and evidence, a MajikTimestamp MUST NOT be described as:

- An RFC 3161 token.
- An RFC 5816 or ESSCertIDv2 certificate-backed timestamp.
- An X.509 certificate-based timestamp.
- A qualified electronic timestamp under any jurisdiction's law.
- A guarantee of exact UTC time.
- Proof of a particular document's existence at an exact instant independent of the TSA's clock.
- Proof of signer identity or authorization.
- A timestamp with a quantified maximum error.
- An independently audited or certified timestamp.

Permitted descriptions should state that it is a signed timestamp attestation binding a digest and timestamp assertion to a Majik TSA signing identity.

### 14. Policy maintenance

This policy SHOULD be reviewed whenever any of the following changes:

- Timestamp schema or canonical payload version.
- Accepted hash or signature algorithm profile.
- TSA signing-key lifecycle.
- Time-source architecture or accuracy claims.
- Trust-bundle publication or verification procedures.
- Service request profile.
- Long-term archival or revocation behavior.

Every policy revision should identify its version and effective date. Historical timestamps retain the payload version they were issued under; policy changes do not rewrite signed historical payloads.

### 15. Open operational work

Before making stronger trust or accuracy claims, the operator should publish evidence-backed answers for:

1. Authoritative time source and synchronization method.
2. Maximum time error and how it is measured.
3. Clock monitoring, drift detection, and holdover behavior.
4. TSA signing-key lifecycle, rollover, and compromise response.
5. Independent trust-material distribution and historical status.
6. Audit-log controls and retention.
7. Recovery and service-continuity commitments.
8. Current service request and algorithm profile.
9. Independent technical and operational assessment.

These are policy gaps, not reasons to misrepresent current cryptographic behavior. They should be closed through engineering and operational controls before the corresponding claims are made.


---

## Canonical test vectors


**Status:** Initial canonical-preimage fixtures  
**Vector set version:** 0.1  
**Last updated:** 2026-12-09

These fixtures test deterministic canonical payload construction. They are not complete timestamp records and do not contain cryptographic signatures. The TSA identity and byte values are synthetic test data; they are not production keys, trust anchors, or service identifiers.

### 1. Vector conventions

- All JSON examples are UTF-8 and compact, with no whitespace added by pretty printing.
- Property order is significant.
- The signed preimage is the exact domain-separator byte sequence followed immediately by the UTF-8 JSON body.
- Hex strings use lowercase hexadecimal.
- Base64 strings use canonical padded Base64.
- These fixtures do not test signature validity, external trust, clock accuracy, key lifecycle, or service issuance behavior.

### 2. Shared input values

| Field | Value | Meaning |
|---|---|---|
| Digest bytes | 32 zero bytes | Synthetic SHA-256-sized input |
| V1 digest | `AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=` | Base64 of 32 zero bytes |
| V2 digest | `0000000000000000000000000000000000000000000000000000000000000000` | Hex of 32 zero bytes |
| Nonce bytes | `00 01 02 ... 1f` | Synthetic 32-byte nonce |
| Nonce | `AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=` | Canonical Base64 |
| Fingerprint bytes | 32 bytes of `01` | Synthetic fingerprint fixture |
| Fingerprint | `AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=` | Canonical Base64 |
| TSA identifier | `example.invalid` | Reserved example namespace |
| Timestamp | `2026-01-02T03:04:05.006Z` | Fixed UTC fixture time |
| Scope | `content` | Content digest scope |

### 3. V1 canonical preimage

#### 3.1 Input payload

```json
{
  "digest": {
    "algorithm": "SHA-256",
    "value": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
    "scope": "content"
  },
  "nonce": "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=",
  "timestamp": "2026-01-02T03:04:05.006Z",
  "tsa": {
    "id": "example.invalid",
    "signerFingerprint": "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE="
  }
}
```

#### 3.2 Exact compact body

```text
{"digest":{"algorithm":"SHA-256","value":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=","scope":"content"},"nonce":"AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=","timestamp":"2026-01-02T03:04:05.006Z","tsa":{"id":"example.invalid","signerFingerprint":"AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE="}}
```

#### 3.3 Exact signed preimage

```text
majikah-tsa-v-1:{"digest":{"algorithm":"SHA-256","value":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=","scope":"content"},"nonce":"AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=","timestamp":"2026-01-02T03:04:05.006Z","tsa":{"id":"example.invalid","signerFingerprint":"AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE="}}
```

The V1 domain separator is `majikah-tsa-v-1:`.

### 4. V2 canonical preimage

#### 4.1 Input payload

```json
{
  "digest": {
    "alg": "hash:sha-256",
    "hash": "0000000000000000000000000000000000000000000000000000000000000000",
    "scope": "content"
  },
  "nonce": "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=",
  "timestamp": "2026-01-02T03:04:05.006Z",
  "tsa": {
    "id": "example.invalid",
    "signerFingerprint": "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE="
  }
}
```

#### 4.2 Exact compact body

```text
{"digest":{"alg":"hash:sha-256","hash":"0000000000000000000000000000000000000000000000000000000000000000","scope":"content"},"nonce":"AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=","timestamp":"2026-01-02T03:04:05.006Z","tsa":{"id":"example.invalid","signerFingerprint":"AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE="}}
```

#### 4.3 Exact signed preimage

```text
majikah-tsa-v2:{"digest":{"alg":"hash:sha-256","hash":"0000000000000000000000000000000000000000000000000000000000000000","scope":"content"},"nonce":"AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=","timestamp":"2026-01-02T03:04:05.006Z","tsa":{"id":"example.invalid","signerFingerprint":"AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE="}}
```

The V2 domain separator is `majikah-tsa-v2:`.

### 5. Required native protocol vectors

The following deterministic fixtures are required to complete native MajikTimestamp verification coverage:

| Vector | Expected outcome |
|---|---|
| V1 content-scope SHA-256 | Valid canonical preimage and signature |
| V1 signature-scope SHA-256 | Valid canonical preimage and signature |
| V1 omitted scope | Equivalent to content scope |
| V1 unsupported digest algorithm | Reject |
| V1 malformed or non-canonical Base64 | Reject |
| V1 nonce with wrong decoded length | Reject |
| V2 content scope for each supported stable hash | Valid canonical preimage and signature |
| V2 signature scope | Valid canonical preimage and signature |
| V2 unsupported hash identifier | Reject |
| V2 digest with algorithm/length mismatch | Reject |
| V2 migrated V1 payload | Verify using V1 canonical preimage |
| V2 payload with V1 domain confusion | Reject |
| Modified timestamp | Signature verification fails |
| Modified nonce | Signature verification fails |
| Modified TSA identity | Identity/signature verification fails |
| Modified digest scope | Subject digest verification fails |
| Changed top-level identifier only | Documents current unsigned-correlation semantics |
| Untrusted embedded signer key | Self-consistent may be valid, but external trust remains false |

Complete vectors SHOULD include:

- Full JSON timestamp record.
- Canonical signed preimage in hex and UTF-8.
- Hash algorithm and digest output.
- Deterministic test public keys and private fixture key material kept only in test fixtures, never production or policy documents.
- Signature values for each declared algorithm.
- Expected structural, cryptographic, and trust results.
- Negative mutation cases.

The repository currently does not publish complete deterministic TSA signature vectors. Generate them using dedicated test-only keys and review them before making cross-implementation interoperability claims. Any RFC submission readiness requirements are tracked separately in [ietf/TSA_IETF_SUBMISSION.md](./ietf/TSA_IETF_SUBMISSION.md).

# MajikTimestamp Interoperability Notes

**Document status:** Working notes  
**Version:** 0.1  
**Last reviewed:** 2026-12-09

## 1. Purpose

This document explains how MajikTimestamp relates to RFC 3161 and RFC 5816, and defines the boundary between the native Majik format and optional standards interoperability.

MajikTimestamp is an independently designed signed timestamp-attestation format. It is not an RFC 3161 TimeStampToken, does not use the RFC 3161 ASN.1 request/response structures, and does not become RFC 3161-conformant merely because some of its fields have similar purposes.

## 2. Standards references

- [RFC 3161](https://www.rfc-editor.org/rfc/rfc3161) defines the Internet X.509 PKI Time-Stamp Protocol, including TimeStampReq, TimeStampResp, MessageImprint, TSTInfo, and a CMS SignedData timestamp token.
- [RFC 5035](https://www.rfc-editor.org/rfc/rfc5035) defines the ESSCertIDv2 and SigningCertificateV2 structures.
- [RFC 5816](https://www.rfc-editor.org/rfc/rfc5816) updates RFC 3161 to permit the v2 certificate-identification attribute and structure.

RFC 5816 is a targeted update to RFC 3161; it is not a separate timestamp protocol.

## 3. Conceptual mapping

| RFC concept | MajikTimestamp concept | Important difference |
|---|---|---|
| MessageImprint | V1 digest descriptor or V2 HashEntry | Majik includes its own digest scope semantics |
| HashedMessage | Digest value | Encoding and algorithm identifiers differ |
| TSTInfo.genTime | Majik payload timestamp | Majik time is a signed assertion without RFC 3161 time-accuracy semantics |
| TSTInfo.nonce | Majik payload nonce | Current Majik nonce is TSA-generated, not a requester nonce echo |
| TSA certificate identity | Majik TSA signer fingerprint | Majik identity is not an X.509 certificate path |
| CMS SignedData | Nested Majik Signature record | Different signature container and algorithm model |
| SigningCertificate / SigningCertificateV2 | No native equivalent | ESS certificate identifiers are not part of the native Majik payload |
| ESSCertIDv2 | No native equivalent | No X.509 certificate hash is currently required by the native format |
| TSTInfo.serialNumber | Top-level MajikTimestamp.id (correlation only) | The current Majik ID is not the same semantic as an RFC serial number and is not covered by the TSA canonical payload |
| TSA policy OID | No native equivalent currently defined | Majik service policy is not an RFC policy OID |

These are conceptual correspondences only. They do not establish wire compatibility or semantic equivalence.

## 4. Specific differences

### 4.1 Message imprint

RFC 3161's MessageImprint contains an AlgorithmIdentifier and a hash value. Majik V1 uses a SHA-256/Base64 descriptor. Majik V2 uses the algorithm-tagged HashEntry model.

Majik's optional `scope` field distinguishes a content digest from a signature-attestation digest. RFC 3161 does not define this Majik-specific semantic. An adapter MUST decide which exact bytes are submitted as the RFC MessageImprint and MUST NOT assume the RFC token preserves the Majik scope label.

### 4.2 Time value and accuracy

RFC 3161's TSTInfo includes a generation time and optional accuracy information. MajikTimestamp currently carries an ISO 8601 timestamp assertion but does not encode a quantified accuracy interval, clock-source identity, or synchronization evidence.

A Majik timestamp string must not be treated as equivalent to an RFC 3161 accuracy statement.

### 4.3 Nonce

RFC 3161 allows a requester to include a nonce in TimeStampReq for correlation with the response. The current Majik format uses a TSA-generated nonce inside the signed payload. An interoperability adapter MUST preserve these as separate values and MUST enforce RFC 3161 nonce matching when it sends a requester nonce.

### 4.4 Certificate identity

RFC 5816 uses ESSCertIDv2 inside SigningCertificateV2 to identify the TSA signing certificate in CMS signed attributes. MajikTimestamp instead identifies the Majik signing key using a MajikKey fingerprint.

A MajikKey fingerprint is not an ESSCertIDv2 certificate hash. It does not identify an X.509 certificate or replace certificate-path validation.

### 4.5 Signature container

RFC 3161 tokens are CMS SignedData containers carrying TSTInfo. MajikTimestamp carries a nested Majik Signature record over Majik's versioned canonical TSA payload. These containers are not interchangeable.

## 5. Optional adapter architecture

If RFC 3161 interoperability is required, implement it as a separate adapter instead of changing the native timestamp model.

A future adapter can:

1. Receive a Majik subject digest and determine the exact byte digest that should be timestamped.
2. Create a standards-compliant RFC 3161 TimeStampReq.
3. Include a requester nonce when required by the calling workflow.
4. Send the request to an RFC 3161 TSA.
5. Validate TimeStampResp status and the returned token.
6. Validate the CMS signature and the TSA certificate under the applicable PKI policy.
7. Validate SigningCertificate or SigningCertificateV2, including ESSCertIDv2 when applicable.
8. Recompute and compare the MessageImprint.
9. Preserve the original DER-encoded token bytes as the authoritative RFC evidence.
10. Carry the RFC token as separate evidence alongside the native MajikTimestamp when an application needs both.

The adapter MUST NOT translate an RFC token into a Majik signature and then claim the result is still the original RFC token. It SHOULD retain the exact DER token for standards verification.

## 6. Combined evidence

An application may store both a Majik-native attestation and an RFC 3161 token in one higher-level package. Such a package is an application-level evidence bundle, not an extension of the RFC 3161 wire format.

If the two attestations are intended to refer to the same subject, the application MUST verify that the RFC MessageImprint and Majik digest resolve to the same intended byte sequence and hash algorithm semantics.

A cryptographic link between the two attestations may be added by a future Majik payload version, but no such field is defined by the current V1/V2 timestamp schemas. Implementations MUST NOT assume an unimplemented token-hash binding exists.

## 7. Conformance language

A system implementing only the native MajikTimestamp format may claim compatibility with the relevant MajikTimestamp version when it satisfies the corresponding Majik specification.

It MUST NOT claim RFC 3161 conformance unless it implements the applicable RFC 3161 protocol requirements. It MUST NOT claim RFC 5816 support unless it implements the applicable SigningCertificateV2 / ESSCertIDv2 requirements for RFC 3161 CMS timestamp tokens.

An implementation may support both systems independently and may describe that support explicitly.

## 8. IANA considerations

No IANA action is requested by the native MajikTimestamp format in this document. Any future media type or identifier assignment must be separately justified and registered through the relevant IANA registry process. A native Majik media type would not make MajikTimestamp an RFC 3161 format.

## 9. References

- [RFC 3161](https://www.rfc-editor.org/rfc/rfc3161)
- [RFC 5035](https://www.rfc-editor.org/rfc/rfc5035)
- [RFC 5816](https://www.rfc-editor.org/rfc/rfc5816)
- [TSA_SPEC.md](../../TSA_SPEC.md)
- [TSA_POLICY.md](../../TSA_POLICY_AND_TEST_VECTORS.md)

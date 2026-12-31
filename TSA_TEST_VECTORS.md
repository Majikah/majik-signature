# MajikTimestamp Test Vectors

**Status:** Initial canonical-preimage fixtures  
**Vector set version:** 0.1  
**Last updated:** 2026-12-09

These fixtures test deterministic canonical payload construction. They are not complete timestamp records and do not contain cryptographic signatures. The TSA identity and byte values are synthetic test data; they are not production keys, trust anchors, or service identifiers.

## 1. Vector conventions

- All JSON examples are UTF-8 and compact, with no whitespace added by pretty printing.
- Property order is significant.
- The signed preimage is the exact domain-separator byte sequence followed immediately by the UTF-8 JSON body.
- Hex strings use lowercase hexadecimal.
- Base64 strings use canonical padded Base64.
- These fixtures do not test signature validity, external trust, clock accuracy, key lifecycle, or service issuance behavior.

## 2. Shared input values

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

## 3. V1 canonical preimage

### 3.1 Input payload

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

### 3.2 Exact compact body

```text
{"digest":{"algorithm":"SHA-256","value":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=","scope":"content"},"nonce":"AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=","timestamp":"2026-01-02T03:04:05.006Z","tsa":{"id":"example.invalid","signerFingerprint":"AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE="}}
```

### 3.3 Exact signed preimage

```text
majikah-tsa-v-1:{"digest":{"algorithm":"SHA-256","value":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=","scope":"content"},"nonce":"AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=","timestamp":"2026-01-02T03:04:05.006Z","tsa":{"id":"example.invalid","signerFingerprint":"AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE="}}
```

The V1 domain separator is `majikah-tsa-v-1:`.

## 4. V2 canonical preimage

### 4.1 Input payload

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

### 4.2 Exact compact body

```text
{"digest":{"alg":"hash:sha-256","hash":"0000000000000000000000000000000000000000000000000000000000000000","scope":"content"},"nonce":"AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=","timestamp":"2026-01-02T03:04:05.006Z","tsa":{"id":"example.invalid","signerFingerprint":"AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE="}}
```

### 4.3 Exact signed preimage

```text
majikah-tsa-v2:{"digest":{"alg":"hash:sha-256","hash":"0000000000000000000000000000000000000000000000000000000000000000","scope":"content"},"nonce":"AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=","timestamp":"2026-01-02T03:04:05.006Z","tsa":{"id":"example.invalid","signerFingerprint":"AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE="}}
```

The V2 domain separator is `majikah-tsa-v2:`.

## 5. Required native protocol vectors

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

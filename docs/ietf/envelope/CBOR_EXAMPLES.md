# MJKSIG V3 Encoding and Example Notes

The examples below are readable views of the logical data model. They are not the binary CBOR representation and MUST NOT be used directly as signing preimages.

## 1. Container header

A V3 binary artifact begins with the 12-octet MJKSIG header:

    4D 4A 4B 53 49 47   ; ASCII "MJKSIG"
    02                  ; CBOR container encoding
    00                  ; reserved
    00 00 1D 40         ; illustrative payload length, 0x1D40
    ...                 ; exactly 0x1D40 deterministic-CBOR octets

The payload length is illustrative and MUST equal the exact number of payload octets. Multi-octet length values are unsigned big-endian.

## 2. Example signer record

The following view illustrates a non-issuer co-signer using three independent signature algorithms. The issuer's first record omits `previousSignatureHash`; a later record includes the hash of the immediately preceding immutable signer record:

    {
      "version": 3,
      "payloadVersion": 3,
      "signerId": "<canonical-base64-32-byte-fingerprint>",
      "keys": [
        { "id": "classic:ed25519", "publicKey": "<base64-public-key>" },
        { "id": "pq:ml-dsa-87", "publicKey": "<base64-public-key>" },
        { "id": "pq:slh-dsa-sha2-256s", "publicKey": "<base64-public-key>" }
      ],
      "contentHash": {
        "alg": "hash:sha-256",
        "hash": "<64-lowercase-hex-characters>"
      },
      "timestamp": "2027-01-01T00:00:00.000Z",
      "signatures": [
        { "alg": "classic:ed25519", "signature": "<base64-signature>" },
        { "alg": "pq:ml-dsa-87", "signature": "<base64-signature>" },
        { "alg": "pq:slh-dsa-sha2-256s", "signature": "<base64-signature>" }
      ],
      "policyHash": {
        "alg": "hash:sha-256",
        "hash": "<64-lowercase-hex-characters>"
      },
      "previousSignatureHash": {
        "alg": "hash:sha-256",
        "hash": "<64-lowercase-hex-characters>"
      }
    }

All three signature handlers receive the same canonical V3 signing payload. The identifiers, key values, and content and policy digests are converted to their CBOR-native representation before the payload is encoded. For this co-signer, the payload map includes the predecessor descriptor under compact key `psh`. The issuer's first record omits this entry.

The predecessor hash is computed using the `majikah-signature-chain-v3:` domain separator and SHA-256 over deterministic CBOR of the normalized prior signer-record CBOR model using descriptive wire field names and CBOR-native byte strings, excluding its optional `tsa` attachment. Its `previousSignatureHash` value is an algorithm-tagged `{ alg, hash }` descriptor with `alg: "hash:sha-256"`. This makes the co-signer's predecessor reference independent of timestamp evidence attached later.

The example uses placeholders, not generated cryptographic values. It is not a test vector.

## 3. Example issuer policy

    {
      "version": 3,
      "issuerSignerId": "<issuer-fingerprint>",
      "issuerAlgorithms": ["classic:ed25519", "pq:ml-dsa-87"],
      "signers": {
        "mode": "allowlist",
        "allowedSigners": [
          {
            "signerId": "<issuer-fingerprint>",
            "keys": [
              { "id": "classic:ed25519", "publicKey": "<base64>" },
              { "id": "pq:ml-dsa-87", "publicKey": "<base64>" }
            ]
          },
          {
            "signerId": "<reviewer-fingerprint>",
            "keys": [
              { "id": "classic:ed25519", "publicKey": "<base64>" },
              { "id": "pq:ml-dsa-87", "publicKey": "<base64>" },
              { "id": "pq:slh-dsa-sha2-256s", "publicKey": "<base64>" }
            ]
          }
        ]
      },
      "algorithms": {
        "mode": "allowlist",
        "allowedAlgorithms": [
          "classic:ed25519",
          "pq:ml-dsa-87",
          "pq:slh-dsa-sha2-256s"
        ]
      },
      "requiredSigners": ["<reviewer-fingerprint>"],
      "quorum": { "minimumSigners": 2 }
    }

This policy allows the issuer to sign with Ed25519 and ML-DSA-87 while permitting the reviewer to use an additional SLH-DSA key. The reviewer can select a subset of the allowed algorithms. Both records must commit to the same normalized policy hash.

## 4. Example top-level envelope

    {
      "version": 3,
      "alg": [
        "classic:ed25519",
        "pq:ml-dsa-87",
        "pq:slh-dsa-sha2-256s"
      ],
      "policy": {
        "...": "complete issuer policy as defined by the protocol"
      },
      "signatures": [
        { "...": "issuer V3 signer record" },
        { "...": "reviewer V3 signer record" }
      ]
    }

The top-level alg array is the sorted union of algorithm identifiers across the signature records. It MUST match that derived union exactly.

## 5. Example seal view

    {
      "version": 3,
      "timestamp": "2027-01-01T00:05:00.000Z",
      "sealedBy": "<participant-fingerprint>",
      "snapshotHash": {
        "alg": "hash:sha3-512",
        "hash": "<128-lowercase-hex-characters>"
      },
      "signature": {
        "...": "V3 signature record over the domain-separated seal payload"
      }
    }

The seal signature is a normal V3 record using the sealer participant's registered algorithm set and policy commitment. In JSON, `sealedBy` is Base64 text and the `snapshotHash.hash` value is lowercase hexadecimal. The wire-CBOR seal keeps `sealedBy` as Base64 text; the separate seal-signing preimage decodes it to a 32-octet byte string. The seal digest and seal signature are separate operations.

## 6. Canonicalization rules

- Use deterministic CBOR according to RFC 8949 Section 4.2.1, with the length-first map-key ordering option in Section 4.2.3.
- Use shortest valid integer and length encodings.
- Sort map keys by deterministic encoded length and then bytewise lexical order.
- Use only the explicitly defined V3 data types.
- Encode binary cryptographic values as CBOR byte strings.
- Reject indefinite-length items, tags, floating-point values, unsupported map key types, sparse arrays, and trailing top-level CBOR data.
- A decoder MUST validate deterministic form, not merely accept syntactically valid CBOR input.

JSON views use canonical Base64 text for fingerprints, public keys, signature values, and nonce octets. The `hash` member of each JSON `MajikHashJSON` descriptor is lowercase hexadecimal, not Base64. In CBOR hash descriptors, the `hash` member is a byte string. JSON serialization order is not the V3 signing canonicalization rule; the V3 signing payload is deterministic CBOR. Policy fingerprints and allowlisted public keys remain Base64 text even in the CBOR issuer-policy map.

## 7. Domain separators

| Purpose | Prefix |
| --- | --- |
| Signer payload | majik-signature-v3: |
| Issuer policy commitment | majik-envelope-policy-v3: |
| Unsealed envelope snapshot | majik-envelope-snapshot-v3: |
| Authenticated seal statement | majik-envelope-seal-v3: |
| Co-signing predecessor record hash | majikah-signature-chain-v3: |

A domain separator is exact, case-sensitive UTF-8 text. The `majikah-signature-chain-v3:` prefix is intentionally distinct from the `majik-` prefixes used by other V3 payloads. A domain-specific payload MUST NOT be reused as another protocol operation's input.

## 8. Do not use placeholders as vectors

The example labels such as <base64-signature> and <base64-digest> are documentation placeholders. Interoperability vectors must contain exact binary values, reproducible canonical inputs, expected verification outcomes, and the algorithm implementation/version used to generate them.

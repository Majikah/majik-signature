# Majik Signature V3 Revision, Signing-Order, and Chain-Anchor Protocol

**Status:** V3 SDK implementation slice  
**Logical protocol:** 3  
**Domains:** `majikah-revision-chain-v3:`, `majikah-signing-order-v3:`, `majikah-chain-anchor-v3:`

## 1. Revision-chain commitments

A V3 revision chain is an ordered sequence for one stable application-defined `fileId`. Each revision descriptor commits to:

- V3 schema version.
- Stable file identifier.
- One-based contiguous revision number.
- Algorithm-tagged content digest.
- Signer fingerprint and canonical asserted signing timestamp.
- The prior revision-chain hash, except for the first revision.

The canonical descriptor is encoded with deterministic CBOR and prefixed by
`majikah-revision-chain-v3:`. Its selected MajikHash digest is supplied as
`versionChainHash` when creating that revision's V3 signature record. This
puts the revision metadata and predecessor link inside the signature's
canonical signed preimage.

A valid chain requires a single file ID, revision numbers exactly 1..N,
a missing predecessor hash only on revision 1, and each later predecessor
hash equal to the computed hash of the previous revision. Each record's
signed `versionChainHash`, content hash, signer ID, and timestamp must match
its descriptor.

`verifyRevisionChainV3()` validates chain integrity and verifies each
signature commitment using caller-supplied `ExpectedSignerV3` descriptors.
It verifies the signature over the record's algorithm-tagged content digest;
the caller must additionally supply/verify original file bytes where
content-level verification is required. It does not claim that a commitment
check alone proves the current file bytes match every historical revision.

The chain is append-only at the protocol level: a change to any earlier
revision descriptor changes its commitment and breaks all later predecessor
links. Applications remain responsible for retaining original revision
artifacts and controlling who may create the next revision.

## 2. Authenticated signing order

Envelope array order is not by itself an independently authenticated order
policy. V3 provides a separate `MajikSignatureOrderV3` attestation. It signs:

- V3 signing-order ID and canonical creation timestamp.
- The hash of the target envelope's exact issuer-authenticated policy.
- The complete ordered list of distinct signer fingerprints.

The canonical bytes use deterministic CBOR under
`majikah-signing-order-v3:`. The issuer signs those bytes as a normal V3
signature record with a mandatory V3 policy commitment. Verification checks
the order attestation signature, exact envelope policy hash, and exact signer
sequence in the target envelope.

The order object is transported separately from the multi-signature envelope.
Applications must store and retrieve the attestation with the envelope and
must call its verifier during approval/audit workflows. Reordering the
envelope signatures or substituting an envelope with a different policy
causes the order check to fail. The order attestation does not replace the
envelope's own signer policy, quorum, co-signature, or authenticated-seal
checks.

## 3. External V3 seal anchoring

A chain-anchor request is created only for an already sealed V3 envelope.
It binds:

- V3 anchor ID.
- Chain identifier and network identifier.
- Exact V3 seal snapshot hash.
- Canonical creation timestamp.

The request uses deterministic CBOR under
`majikah-chain-anchor-v3:`. Its SHA3-512 digest produces a stable request
hash, and the memo is `majik-seal-v3:{algorithm}:{hash}`. The external
transaction must write this exact memo or an equivalent byte-for-byte payload
defined by the selected chain adapter.

The SDK deliberately does not submit transactions or make implicit RPC
requests. The application submits the request through its selected chain
adapter and later supplies evidence containing the matching anchor ID,
chain/network, seal hash, request hash, transaction ID, observed status,
optional block metadata, and confirmation count.

`verifyChainAnchorV3()` first checks that the request is bound to the exact
V3 envelope seal and that the evidence matches the request. It then delegates
transaction inclusion, memo equality, confirmation count, status, and finality
verification to the caller-supplied `ChainAnchorProviderV3`. A transaction
ID or a locally supplied `finalized` string is not proof by itself.

The caller can require a minimum confirmation count and finalized status.
A result remains invalid when provider verification fails, the seal/request
hash does not match, confirmation requirements are not met, or finality is
required but not established.

## 4. Version and compatibility boundaries

These V3 objects are separately versioned and domain-separated. They do not
modify V1/V2 canonical payloads, revision semantics, signing-order helpers,
or chain-anchor types. A V3 failure is never retried under V2. V2 revision,
order, and anchor artifacts remain handled by the explicit V2 APIs.

## 5. API entry points

- `buildRevisionChainHashV3()` and `verifyRevisionChainV3()`
- `MajikSignatureOrderV3.create()` / `.verify()`
- `createChainAnchorRequestV3()` and `verifyChainAnchorV3()`

See [API_REFERENCE.md](./API_REFERENCE.md) and
[V3_COMPATIBILITY_MATRIX.md](./V3_COMPATIBILITY_MATRIX.md) for public
surface mapping and release gates.

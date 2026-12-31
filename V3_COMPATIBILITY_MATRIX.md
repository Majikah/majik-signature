# V3 Compatibility and Release Matrix

**Target package release:** 3.0.0  
**Current package metadata during development:** 2.5.0  
**Default protocol during the 2.x line:** V2

## Protocol routing

| Artifact/workflow | Current handler | V3 branch behavior |
| --- | --- | --- |
| V1 signature record | V1 | Preserved and routed by declared version |
| V2 signature record | V2 | Preserved and routed by declared version |
| V3 signature record | V3 | New deterministic-CBOR record and explicit version dispatch |
| V1 envelope/file | V1 | Must remain on the V1 verifier; no implicit rewrite |
| V2 envelope/file | V2 | Must remain on the V2 verifier; V3 file APIs reject legacy embedded payloads |
| V3 envelope/file | V3 | Explicit embedded/detached APIs, policy-aware verification and authenticated seals |
| MJKSIG outer container | Existing container framing | CBOR container version 2 carries inner logical schema 3 |
| MJKSMAP / batch | V1/V2 | No V3 manifest schema in this implementation |
| SignRoom sessions | V1/V2 | No V3 session/context schema in this implementation |
| TSA | V1/V2 | No V3 timestamp-token schema in this implementation |
| Archive revisions/order/anchors | V1/V2 | No V3 revision or anchoring schema in this implementation |
| CLI | V2 default with V1 compatibility | No V3 CLI flags/default switch in this implementation |

## V3 milestone coverage

| Milestone | Current implementation status | Release gate |
| --- | --- | --- |
| #5 V3 protocol specification and canonical serialization | Deterministic-CBOR profile, canonical V3 signature payload, policy/snapshot/seal domains, V3 JSON/CBOR/MJKSIG schemas | Golden vectors, cross-language implementation, independent parser and malformed-CBOR review |
| #6 Authenticated seals and co-signer policy commitments | Every co-signer signs one issuer policy hash; quorum and required-signer evaluation; seal has a dedicated V3 signature | Adversarial policy, signer substitution, seal mutation, and trusted-sealer test matrix |
| #7 V3 verification, migration and backward compatibility | Root signature parser/verify dispatch includes V3; explicit V3 file APIs; exact legacy byte-preservation helper; V1/V2 parsers remain version-specific | Cross-version fixture suite for real archived V1/V2 artifacts, API/CLI migration decision, V3 MJKSMAP/SignRoom/TSA/revision coverage or explicit 3.0.0 deferral |

## Compatibility invariants

- Never change V1 or V2 canonical payload bytes, signature fields, or seal interpretation.
- Never rewrite `version: 1` or `version: 2` to `version: 3`.
- Never retry a failed verification with another protocol version.
- V3 signatures require `payloadVersion: 3` and a mandatory policy hash.
- Every co-signer must sign the same issuer policy hash.
- A V3 authenticated seal is checked as a signature, not only as a recomputed hash.
- Embedded public keys are cryptographic inputs, not proof of real-world identity.
- Migration evidence checks exact-byte preservation only. It does not verify or reissue the legacy signature.

## 3.0.0 release gate

Do not bump `package.json` to 3.0.0 or change the package-root default merely because the V3 source folder exists. Before release, CI and review must confirm deterministic serialization vectors, adversarial parsing, V1/V2 fixture compatibility, supported V3 file formats, documentation and package exports, and a deliberate disposition for workflows still implemented only by V1/V2.

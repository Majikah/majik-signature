# Documentation

Majik Signature is a versioned signing SDK. Use the guides below to install the package, integrate it into an application, understand its file formats, and verify signatures safely.

## Start here

| Need | Read |
| --- | --- |
| Project overview and quick start | [Project README](../README.md) |

| Need | Read |
| --- | --- |
| Install the SDK and copy working examples | [Installation and developer guide](./INSTALLATION_GUIDE.md) |
| Find exported classes, functions, options, and result types | [API reference](../API_REFERENCE.md) |
| Use the command-line tool | [CLI guide](../CLI_README.md) |
| Upgrade an existing integration | [Migration guide](./MIGRATION_GUIDE.md) |

## Protocol and file formats

- [Majik Signature V3 protocols](./V3_PROTOCOL_SPEC.md) — V3 signing records, authenticated envelopes, SignRoom, revision chains, signing order, and external chain anchors.
- [MJKSIG specification](../MJKSIG_SPEC.md) — signature record transport and historical container framing.
- [MJKSMAP specification](../MJKSMAP_SPEC.md) — batch-manifest format, including V3 logical schema.
- [Timestamp authority protocol](./TSA_SPEC.md) — request, token, serialization, and verification rules.
- [Timestamp policy and test vectors](./TSA_POLICY_AND_TEST_VECTORS.md) — operational policy and canonical test inputs.

## Compatibility and security

- [Compatibility matrix](./COMPATIBILITY_MATRIX.md) — V2 preservation and V3 compatibility boundaries.
- [Trust and evidence preservation](./TRUST_AND_EVIDENCE.md) — caller-owned signer trust and long-term validation evidence.
- [Security assurance and release publishing](./SECURITY_ASSURANCE.md) — automated checks and publication controls.
- [Cryptographic agility notes](./CRYPTO_AGILITY_V2.md) — historical V2 algorithm and hash-agility design.

## Architecture and standards work

- [Versioned implementation contracts](./architecture/versioned-implementation-contracts.md) — shared protocol implementation contracts and registry.
- [Format integration architecture](./format-integration.md) — integration boundaries with dependent file-format packages.
- [IETF workspace](./ietf/README.md) — standards submissions, interoperability notes, and composite-signature guidance.

## Repository-level documents

The root directory retains the primary project entry points: [README](../README.md), [API reference](../API_REFERENCE.md), [CLI guide](../CLI_README.md), [contribution guide](../CONTRIBUTING.md), [security policy](../SECURITY.md), and [changelog](../CHANGELOG.md).

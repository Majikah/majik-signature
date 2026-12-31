# Versioned implementation contracts

## Purpose

Majik Signature supports multiple wire-protocol generations. Each generation must remain independently readable and verifiable, but its implementation should not silently omit common structural behavior or public workflow capabilities.

The implementation-contract layer makes those expectations explicit at compile time. It is not a shared protocol implementation and does not normalize cryptographic semantics that are intentionally version-specific.

## Directory layout

```text
src/core/implementations/
├── contracts/
│   ├── protocol-version.contract.ts
│   ├── protocol-handler.contract.ts
│   ├── protocol-facade.contract.ts
│   ├── protocol-implementation.contract.ts
│   ├── signature-record.contract.ts
│   ├── envelope.contract.ts
│   ├── map.contract.ts
│   ├── embed.contract.ts
│   ├── batch.contract.ts
│   ├── session.contract.ts
│   ├── signing-order.contract.ts
│   ├── revision-chain.contract.ts
│   ├── chain-anchor.contract.ts
│   ├── contract-negative-fixtures.ts
│   └── index.ts
├── registry/
│   ├── v1.ts
│   ├── v2.ts
│   ├── v3.ts
│   └── index.ts
└── index.ts

src/protocol/
├── v1/
├── v2/
└── v3/
```

The contracts and registry live in `core/implementations`. The concrete protocol implementations remain in their existing versioned folders.

## Contract categories

### Core data models

- `MajikSignatureRecordContract` covers immutable signature-record identity, content hash, JSON, text serialization and CBOR serialization.
- `MajikSignatureEnvelopeContract` covers envelope version, signature collection and JSON representation.
- `MajikSignatureMapContract` covers manifest version, creation time, entries, size and JSON representation.
- Companion factory contracts define parsing methods. Static factories are checked using typed `satisfies` descriptors because TypeScript's `implements` only checks instance members.

### File and workflow capabilities

- Embed has a normalized V2/V3 contract and a distinct V1 legacy-adapter contract. V1's file workflow intentionally receives an injected crypto adapter; V2/V3 own their file-signing operations. The registry adapts these APIs without pretending their native signatures are identical.
- Batch and streaming-batch contracts cover buffered signing, verification, key-pinned verification, summaries and one-shot stream workflows.
- Session contracts cover protocol-specific participant/file contexts through typed named-input adapters.
- Signing-order, revision-chain and chain-anchor contracts are capability-specific. A protocol only advertises a capability where that version actually implements it.

### Protocol implementation descriptor

Each V1/V2/V3 descriptor requires:

- protocol version;
- signature record, envelope, map, embed and handler implementations;
- typed signature/envelope/map factories;
- an explicit capability object.

The descriptor is checked with `satisfies MajikSignatureProtocolImplementationContract<...>`. The capability generic records exactly which workflows that protocol supports.

For V2 and V3, the descriptor also exposes the original `Batch` and `Session` class references. These are deliberately separate from `capabilities.Batch` and `capabilities.Session`, which are frozen normalized adapters built from named-input contracts. The root facade's `Batch`, `BatchV2`, `BatchV3`, `Session`, `SessionV2`, and `SessionV3` properties preserve the original class identities for compatibility. V1 omits the standalone class references and those workflow capabilities; its legacy file workflow remains on the V1 record/embed surface.

## Why interfaces instead of one abstract base class?

A single abstract class would force unlike protocol modules into an artificial inheritance hierarchy and could accidentally share behavior that must remain version-specific.

Interfaces and generic contracts are better suited to this problem:

- instance classes use `implements`;
- static factories and adapters use `satisfies`;
- shared implementation code belongs in abstract base classes only when behavior is genuinely identical and safe to reuse.

This also avoids requiring V1 to implement V2/V3-only concepts such as authenticated V3 batch roots, V3 revision chains or V3 external chain anchors.

## Registry and facade

`MajikSignatureProtocolImplementations` is the canonical registry:

```ts
import { MajikSignatureProtocolImplementations } from
  "@majikah/majik-signature/implementations";

const current = MajikSignatureProtocolImplementations.v3;
const legacy = MajikSignatureProtocolImplementations.v2;

current.version;              // 3
current.Batch;                 // MajikSignatureBatchV3 class
current.Session;               // MajikSignatureSessionV3 class
current.capabilities.Batch;   // V3 normalized batch adapter
legacy.Batch;                  // MajikSignatureBatchV2 class
legacy.capabilities.Batch;    // V2 normalized batch adapter
```

The root `MajikSignature` facade resolves its versioned core models and handlers from the registry. Explicit V1/V2 access remains available. Registry adapters are an API-normalization layer only; they do not rewrite records, envelopes, maps or signed payloads.

## Compatibility and security rules

1. Never change the canonical signing bytes, wire fields or cryptographic meaning through a shared contract refactor.
2. Never treat an absent capability as a successful no-op. The descriptor must either expose a checked capability or omit it.
3. Do not use optional interface members to disguise a required method missing from an applicable implementation.
4. Keep embedded-key trust, caller trust, quorum, policy commitment, seal authenticity and timestamp trust semantics version-specific.
5. New protocol versions must add a descriptor and satisfy the required core contracts before being exposed through the root facade.
6. Historical V1/V2 golden fixtures remain part of every release's conformance gate.

## Conformance testing

The normal TypeScript build checks class implementations, factory descriptors, capability adapters and the negative type fixtures. Runtime registry tests verify that every supported version registers its required models and only its applicable workflow capabilities.

Version-specific cryptographic tests remain authoritative for protocol semantics. Shared contracts must not replace V1/V2/V3 golden vectors, adversarial parsing tests, interoperability tests or migration fixtures.

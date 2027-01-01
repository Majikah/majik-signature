# Majik Signature CLI

The `mjksig` executable is the Node.js command-line interface for `@majikah/majik-signature`. It signs and verifies files and folders, creates and co-signs MJKSMAP manifests, seals existing envelopes, checks signing permission, and inspects signature metadata.

> For the SDK overview and V3 quick start, see [README.md](./README.md). For TypeScript methods, types, workflow examples, and file-format details, see [API_REFERENCE.md](./API_REFERENCE.md).

## Compatibility and requirements

- **Release target:** 3.0.0; see [package.json](./package.json) for the branch metadata.
- **Runtime:** Node.js `>=22.12.0`.
- **Default protocol:** V3 for single-file signing, verification, detached signatures, and authenticated seals.
- **V2-only workflows:** select `--v2` for folder/batch, MJKSMAP, SignRoom, legacy V2 TSA-token input, signing-order, and other V2 operations.
- **V3 timestamp workflow:** `tsa-request` and `tsa-attach` create and attach V3 timestamp tokens for one embedded or detached V3 envelope.
- **Legacy V1 workflows:** select `--v1` when V1 output or V1-only verification is required.
- **Protocol selectors:** `--v1`, `--v2`, and `--v3` are mutually exclusive; omitting all selectors chooses V3.
- **Default signature profile:** `classic:ed25519` + `pq:ml-dsa-87` (Ed25519 + ML-DSA-87).
- **Default content hash:** `hash:sha-256`; V2 hash seals default to `hash:sha3-512` and V3 authenticated seals use the V3 seal profile.

The CLI dispatches the artifact version selected by the caller; verification does not downgrade or retry with another protocol. Selecting `--v1` or `--v2` is not required merely to parse an artifact that can be identified by its declared version, but it is required to choose the corresponding legacy operation path.

## Installation and quick start

### Run without a global installation

Use the package executable through npm's `npx`:

```bash
npx --yes @majikah/majik-signature@latest --help
npx --yes @majikah/majik-signature@latest sign ./contract.pdf --key ./alice.json
npx --yes @majikah/majik-signature@latest verify ./contract.pdf
```

The version suffix pins the CLI to the package version shown in this repository. For reproducible automation, pin the exact version you have tested rather than relying on an unqualified `npx @majikah/majik-signature` invocation.

### Install globally

```bash
npm install --global @majikah/majik-signature
mjksig --help
mjksig --version
```

### Install as a project dependency

```bash
npm install @majikah/majik-signature
```

The package exposes the `mjksig` executable through its `bin` entry. In a project script or npm environment, invoke the locally installed binary so the project uses its lockfile-resolved version.

## Command overview

| Command | Purpose |
| --- | --- |
| `mjksig --help` | Show top-level help and available commands. |
| `mjksig --version` | Show the installed package version. |
| `mjksig sign <input> --key <path>` | Sign one file with V3; use `--v2` for folder/batch and MJKSMAP workflows. |
| `mjksig verify <input>` | Verify an embedded signature, detached envelope, or folder manifest. |
| `mjksig seal <input> --key <path>` | Seal an existing embedded envelope or detached `.mjksig`. |
| `mjksig can-sign <input> --key <path>` | Check whether a key is allowed to sign an embedded file. |
| `mjksig inspect <input>` | Inspect an embedded envelope or detached `.mjksig` without verifying it. |

Every command supports `--help` through Commander, for example `mjksig sign --help`.

## Key files and passphrases

The npm CLI accepts **Majik Key JSON backups (`.json`)**. PNG backups are not supported by this CLI; the desktop application's PNG restore path is not part of the npm SDK CLI.

Use a JSON backup path for signing:

```bash
mjksig sign ./contract.pdf --key ./alice.json
```

Signing, sealing, and `can-sign` need a signing-capable Majik Key. If the key is locked, the CLI resolves its passphrase in this order:

1. The `MAJIK_KEY_PASSPHRASE` environment variable, when it is set.
2. A hidden interactive terminal prompt.

The passphrase is not echoed by the interactive prompt. Verification does not unlock a key: the optional `verify --key` input is used to pin a signer identity and only needs the public-key material in the JSON backup. `inspect` does not need a key.

### Interactive use

```bash
mjksig sign ./contract.pdf --key ./alice.json
```

When required, the CLI prompts for the Majik Key passphrase without displaying the characters as they are entered.

### Non-interactive use

PowerShell:

```powershell
$env:MAJIK_KEY_PASSPHRASE = "your-passphrase"
mjksig sign .\contract.pdf --key .\alice.json
```

Bash or Zsh:

```bash
export MAJIK_KEY_PASSPHRASE="your-passphrase"
mjksig sign ./contract.pdf --key ./alice.json
```

**Security:** environment variables can be exposed through process inspection, CI configuration, logs, crash reports, or debugging tools. Use your CI platform's secret store, restrict access to key backups, and avoid printing environment values. Do not commit private-key backups or passphrases to source control.

## Protocol selection

The default for `sign`, `verify`, and `seal` is V3 for single-file operations:

```bash
# V3 is the default; --v3 is optional.
mjksig sign ./contract.pdf --key ./alice.json
mjksig verify ./contract.pdf
mjksig seal ./contract.pdf --key ./alice.json

# Explicitly request V2 for legacy V2 file behavior.
mjksig sign ./contract-v2.pdf --key ./alice.json --v2
mjksig verify ./contract-v2.pdf --v2
mjksig seal ./contract-v2.pdf --key ./alice.json --v2

# V2-only folder/MJKSMAP/TSA/order workflows require --v2.
mjksig sign ./project --key ./alice.json --v2 --map
mjksig verify ./project --v2 --map ./project/signatures.mjksmap
mjksig sign ./report.pdf --key ./alice.json --v2 --detached --tsa-token ./timestamp.json

# Write or select a legacy V1 workflow.
mjksig sign ./legacy.pdf --key ./alice.json --v1
mjksig verify ./legacy.pdf --key ./alice.json --v1
mjksig seal ./legacy.pdf --key ./alice.json --v1
```

`--v1`, `--v2`, and `--v3` cannot be combined. V3 CLI operations are single-file only, plus the `tsa-request` / `tsa-attach` handoff. Folder, MJKSMAP, batch, SignRoom, archive-revision, and signing-order CLI workflows remain on V2. This is a CLI-surface boundary, not a claim that the V3 SDK lacks these protocols: the V3 SDK separately exposes authenticated MJKSMAP/batch, SignRoom, revision-chain, signing-order, and chain-anchor APIs documented in [API_REFERENCE.md](./API_REFERENCE.md) and their protocol specifications. V1 preserves its historical fixed signing and serialization semantics.

## `sign`

Sign a file or a directory. Embedded signing is the default mode.

### Syntax

```bash
mjksig sign <input> --key <path> [options]
```

### Options

| Option | Description |
| --- | --- |
| `-k, --key <path>` | **Required.** Majik Key JSON backup used to sign. |
| `-o, --output <path>` | Output file, folder, or map path, depending on the selected mode. |
| `--v3` | Explicitly select the default V3 single-file protocol. |
| `--v2` | Select V2 for legacy file behavior and V2-only workflows. |
| `--v1` | Write using the legacy V1 protocol. |
| `--algorithm <keyId>` | V2/V3 signature algorithm ID. Repeat to select multiple registered algorithms. Defaults to Ed25519 + ML-DSA-87. |
| `--hash-algorithm <hashId>` | V2/V3 content-hash algorithm ID. Defaults to `hash:sha-256`. |
| `--detached` | Write a detached `.mjksig` envelope instead of embedding it in the input. |
| `--map` | Create an MJKSMAP manifest for a directory. |
| `--mjksmap`, `--as-map` | Aliases for `--map`. |
| `--cosign <path>` | Co-sign an existing MJKSMAP file. The input must be the corresponding directory. |
| `--cosign-map <path>` | Alias for the existing-map path accepted by `--cosign`. |
| `--bundle` | Create a ZIP bundle alongside a map. Available with `--map` or map co-signing. |
| `--seal` | Seal the envelope(s) produced by the operation. |
| `--content-type <mime>` | Set the content type recorded in signature metadata. |
| `--timestamp <iso>` | Supply an explicit ISO 8601 signature timestamp. |
| `--valid-until <iso>` | Add an expiration timestamp to signature metadata. |
| `--allow-key <path>` | Add another authorized signer to the initial allowlist. Repeatable. The primary signing key is included automatically. |
| `--required-signer <fingerprint>` | Commit a required signer identity in a new V2/V3 policy; repeat for multiple identities. V3 policy constraints are bound to trusted signer descriptors. |
| `--quorum <minimumSigners>` | Commit a minimum number of distinct signers in the new V2/V3 policy. |
| `--tsa-token <path>` | Read a pre-issued V2 TSA token from a JSON file; use `--v2` for one detached file per token. |
| `--continue-on-error` | Continue a folder, map, or co-sign batch after an individual file fails. |
| `--overwrite` | Permit replacing an existing output where the selected mode writes to a separate path. |
| `--json` | Print the structured operation result as JSON. |

### V2/V3 algorithm and hash identifiers

The default V3/V2 signature profile is Ed25519 plus ML-DSA-87. You may select a different registered signature-key set by repeating `--algorithm`:

```bash
mjksig sign ./document.pdf --key ./alice.json --algorithm classic:ed25519 --algorithm pq:ml-dsa-87
mjksig sign ./document.pdf --key ./alice.json --algorithm pq:ml-dsa-87
```

The supplied Majik Key must contain the private-key material needed for every selected signature algorithm. The first example explicitly selects the default hybrid profile; the second selects ML-DSA-87 only.

### Required-signer and quorum policy (V2 and V3)

Use `--required-signer` and/or `--quorum` when creating a new envelope to
commit participant requirements in the selected V2 or V3 policy schema. Each required fingerprint
must be represented by the primary signing key or a repeated `--allow-key`
entry. The public keys from those keys are committed with the policy. A
quorum-only policy does not require an allowlist.

```bash
mjksig sign ./contract.pdf --key ./alice.json \
  --allow-key ./bob.json --allow-key ./carol.json \
  --required-signer ALICE_FINGERPRINT \
  --required-signer BOB_FINGERPRINT \
  --quorum 3
```

These options establish policy only on the first signature. They cannot rewrite
an existing envelope or change an existing MJKSMAP during co-signing. Existing
V2 policy schema v0/v1 envelopes remain verifiable; the V3 policy has its own
versioned canonical commitment.


The current SDK registry provides **29 standalone signature algorithms** and **3 RFC 10073 composite handlers**. The full algorithm IDs, standards lineage, maturity status, and selection guidance are maintained in the canonical [Supported signature algorithms](./README.md#supported-signature-algorithms) table. The [RFC 10073 composite guide](./docs/ietf/composite-ml-dsa-65-ed25519.md) describes the three composite IDs.

You may select any non-empty, duplicate-free combination by repeating `--algorithm`, up to the protocol record limit of 32 entries. Each selected algorithm must have a matching private key in the supplied Majik Key. New keys include Ed25519 and ML-DSA-87 by default; additional algorithms must be included when the key is created/restored or added later through Majik Key. The CLI does not create a missing keypair or substitute another algorithm. Falcon-512 and Falcon-1024 remain experimental padded Round 3 implementations, not FN-DSA / FIPS 206. Reserved or unsupported IDs (including FN-DSA and LMS) cannot be selected; ML-KEM is for key encapsulation, not signing.

Examples:

~~~bash
mjksig sign ./document.pdf --key ./alice.json --algorithm classic:ed25519 --algorithm pq:ml-dsa-87 --algorithm pq:slh-dsa-sha2-128s
mjksig sign ./document.pdf --key ./alice.json --algorithm pq:ml-dsa-87 --algorithm pq:slh-dsa-shake-256s
~~~

The registered V2/V3 hash IDs are:

| ID | Digest |
| --- | --- |
| `hash:sha-256` | SHA-256 |
| `hash:sha-384` | SHA-384 |
| `hash:sha-512` | SHA-512 |
| `hash:sha3-256` | SHA3-256 |
| `hash:sha3-512` | SHA3-512 |

Example:

```bash
mjksig sign ./document.pdf --key ./alice.json --hash-algorithm hash:sha3-512
```

`--algorithm` and `--hash-algorithm` require V2 or V3. They cannot be combined with `--v1`.

### Signing modes and output behavior

| Mode | Example | Default output behavior |
| --- | --- | --- |
| Embedded file | `mjksig sign ./report.pdf --key ./alice.json` | Embeds the envelope in the input file. With no `--output`, the input file is updated in place. |
| Detached file | `mjksig sign ./report.pdf --key ./alice.json --detached` | Writes `./report.pdf.mjksig`; the source file remains unchanged. |
| Embedded folder | `mjksig sign ./project --key ./alice.json --v2` | Signs regular files recursively and writes signed files into the input folder by default. |
| Detached folder | `mjksig sign ./project --key ./alice.json --v2 --detached` | Writes one `.mjksig` sidecar per source file, preserving the source files. |
| MJKSMAP | `mjksig sign ./project --key ./alice.json --v2 --map` | Writes `signatures.mjksmap` in the input folder by default. |
| MJKSMAP co-sign | `mjksig sign ./project --key ./bob.json --v2 --cosign ./project/signatures.mjksmap` | Updates the supplied map in place by default. |

For file and folder embedded signing, `--output` selects a separate destination. For detached folder signing, it selects the sidecar output directory. For MJKSMAP creation, it selects the manifest output path. For map co-signing, it selects the updated map output path; without it, the existing map is updated.

When an output is written to a new path, an existing destination is protected unless `--overwrite` is supplied. The default in-place embedded and map co-sign operations intentionally replace their source artifact. When a separate folder output directory is selected, it must not be inside the source directory.

### Embedded signing

```bash
mjksig sign ./contract.pdf --key ./alice.json
mjksig sign ./contract.pdf --key ./alice.json --output ./signed/contract.pdf
mjksig sign ./contract.pdf --key ./alice.json --content-type application/pdf --timestamp 2026-12-01T12:00:00.000Z --valid-until 2027-01-01T00:00:00.000Z
mjksig sign ./final.pdf --key ./alice.json --seal
```

### Detached signing

```bash
mjksig sign ./contract.pdf --key ./alice.json --detached
mjksig verify ./contract.pdf --detached ./contract.pdf.mjksig
```

Choose a custom sidecar path with `--output`:

```bash
mjksig sign ./contract.pdf --key ./alice.json --detached --output ./signatures/contract.mjksig
mjksig verify ./contract.pdf --detached ./signatures/contract.mjksig
```

### Folder signing

Embedded folder signing modifies files in the input folder by default. To preserve the originals, specify an output directory outside the source folder:

```bash
mjksig sign ./project --key ./alice.json --v2 --output ./signed-project
```

Detached folder signing writes sidecars and leaves originals unchanged:

```bash
mjksig sign ./project --key ./alice.json --v2 --detached --output ./project-signatures
```

The CLI skips symlinks and existing Majik Signature artifacts while walking a folder. Folder operations process regular files recursively.

### MJKSMAP creation and bundles

Create a manifest for the directory:

```bash
mjksig sign ./project --key ./alice.json --v2 --map
mjksig verify ./project --v2 --map ./project/signatures.mjksmap
```

Create a manifest and a ZIP bundle:

```bash
mjksig sign ./project --key ./alice.json --v2 --map --bundle
```

The map records relative paths, content hashes, file sizes, MIME types, and envelopes. Verification reports missing, changed, relocated, or unlisted files. The map is a manifest of the original files; it is not a signature sidecar per file.

### Allowlists and co-signing

The first signer establishes the allowlist. The primary signing key is included automatically, and each `--allow-key` adds another permitted signer:

```bash
mjksig sign ./contract.pdf --key ./alice.json --allow-key ./bob.json --allow-key ./carol.json
```

For a folder manifest:

```bash
mjksig sign ./project --key ./alice.json --v2 --map --allow-key ./bob.json
mjksig sign ./project --key ./bob.json --v2 --cosign ./project/signatures.mjksmap
mjksig verify ./project --v2 --map ./project/signatures.mjksmap
```

A co-signer must be present in the existing allowlist and must have the matching public-key material. Do not try to replace the original allowlist during co-signing; the CLI rejects `--allow-key` with `--cosign`.

### Batch failures and overwriting

Folder and map workflows stop on the first per-file failure unless `--continue-on-error` is supplied. When continuation is enabled, the structured result includes per-file failures and the command returns a failing exit code if any file failed.

```bash
mjksig sign ./documents --key ./alice.json --v2 --detached --continue-on-error
mjksig sign ./documents --key ./alice.json --v2 --detached --continue-on-error --overwrite
```

### V3 timestamp request and attachment

V3 uses a requester-bound timestamp handoff rather than the V2 `--tsa-token`
input on the `sign` command. First create and save a V3 request. Its default
scope is `signature`, which commits to the completed signature record.
Retain the exact request file so the response can be checked against its
request ID, nonce, digest, and scope.

```bash
mjksig tsa-request ./report.pdf --output ./report.tsa-request.json
```

For a detached V3 envelope:

```bash
mjksig tsa-request ./report.pdf --detached ./report.pdf.mjksig \
  --signer SIGNER_FINGERPRINT --scope signature \
  --output ./report.tsa-request.json
```

Send the request JSON to the V3 timestamp authority. Save its returned
`MajikTimestampV3` token as JSON, then attach it using both the response and
the original request:

```bash
mjksig tsa-attach ./report.pdf \
  --token ./report.timestamp-v3.json \
  --request ./report.tsa-request.json \
  --signer SIGNER_FINGERPRINT
```

Add `--detached ./report.pdf.mjksig` to update a detached V3 envelope instead
of the embedded file. By default, attachment updates the selected artifact in
place; use `--output` to write a separate artifact. A sealed envelope cannot
be changed to attach a timestamp; create and attach timestamps before applying
the V3 envelope seal.

Verify with an independent V3 TSA descriptor:

```bash
mjksig verify ./report.pdf \
  --trusted-signer ./trust/signer.public.json --require-trusted \
  --trusted-tsa ./trust/tsa.public.json --require-trusted-tsa \
  --max-timestamp-age-ms 86400000
```

The CLI displays TSA metadata during V3 inspection. A timestamp token may be
cryptographically valid while its TSA identity remains untrusted. Requiring
trusted timestamps needs the separate `--trusted-tsa` descriptor and checks
signature-scope tokens, not content-scope tokens. The token's signed
`accuracyMs` field is not independent clock-accuracy proof.

### V2 TSA token input

The CLI reads `--tsa-token` as a **JSON file containing a pre-issued Majik Timestamp object**; it does not read a raw binary token file.

For V2, the legacy token is bound to one signature digest. Supply it only when signing one detached file with `--v2`:

```bash
mjksig sign ./report.pdf --key ./alice.json --v2 --detached --tsa-token ./timestamp.json
```

Do not reuse that token for another file. V2 CLI TSA-token input is rejected for folder and map workflows. In the legacy V1 path, a V1 TSA token is accepted for detached signing or MJKSMAP co-signing, but not initial map creation. V1/V2 tokens are not silently upgraded or reinterpreted as V3 tokens.

## `verify`

Verify an embedded signature, a detached `.mjksig` envelope, or a directory against an `.mjksmap` manifest.

### Syntax

```bash
mjksig verify <input> [options]
```

### Options

| Option | Description |
| --- | --- |
| `-k, --key <path>` | Optional Majik Key JSON backup used to pin one trusted signer identity. |
| `--trusted-signer <path>` | Public-key-only `ExpectedSignerV2` or `ExpectedSignerV3` JSON descriptor; repeat for each trusted signer. Supplying V3 descriptors requires all V3 signers to be trusted by default. |
| `--require-trusted` | Explicitly require every signature to match a caller-supplied trusted public key. V3 verification already uses this fail-closed behavior by default. |
| `--allow-embedded-signers` | Explicitly permit V3 cryptographic verification using embedded keys for signers without caller trust. This does not authenticate identity or authorization. Required-signer and quorum constraints still count trusted identities only. |
| `--trusted-sealer <path>` | Public-key-only `ExpectedSignerV3` descriptor for the participant that authenticated the V3 envelope seal. |
| `--require-sealed` | Fail unless a valid V3 envelope seal is present. Presence alone does not authenticate the sealer. |
| `--expected-policy-hash <path>` | Require the V3 issuer policy hash to match a canonical `{ "alg": "...", "hash": "..." }` JSON file. |
| `--require-trusted-sealer` | Fail unless a V3 seal is present and matches the caller-trusted sealer. Requires `--trusted-sealer`. |
| `--trusted-tsa <path>` | Public-key-only `ExpectedSignerV3` descriptor for the V3 timestamp authority. |
| `--require-trusted-tsa` | Require a trusted, signature-scope V3 timestamp token for every signer. Requires `--trusted-tsa`. |
| `--max-timestamp-age-ms <milliseconds>` | Optional maximum age for each attached V3 timestamp token. |
| `--max-timestamp-future-skew-ms <milliseconds>` | Maximum future timestamp skew; defaults to zero. |
| `--required-signer <fingerprint>` | Additional signer identity that must be present; repeat for multiple identities. V2/V3 only. |
| `--quorum <minimumSigners>` | Additional minimum number of distinct verified signers. V2/V3 only. |
| `--detached <path>` | Detached `.mjksig` envelope to verify against the input file. |
| `--map <path>` | MJKSMAP manifest used to verify the input directory. |
| `--order <signers>` | Comma-separated signer fingerprints in expected chronological order. |
| `--strict` | Requires `--order`; fails when any signer is outside the expected sequence. The verifier also checks chronological order. |
| `--v3` | Explicitly select the default V3 single-file verifier. |
| `--v2` | Select the V2 verifier, including MJKSMAP/order support. |
| `--v1` | Select the legacy V1-only verifier. |
| `--json` | Print the structured verification result as JSON. |

### Embedded verification

```bash
mjksig verify ./contract.pdf
mjksig verify ./contract.pdf --key ./alice.json
```

For V3, verification fails closed unless every signer matches caller-supplied trust. Provide `--trusted-signer` descriptors or `--key`; supplying these trust inputs is sufficient and does not require a separate `--require-trusted` flag. The JSON result reports `cryptographicallyValid` and `trusted` separately.

To explicitly accept embedded public keys for V3 compatibility workflows, pass
`--allow-embedded-signers`. This accepts cryptographic integrity against the
keys carried in the envelope but does not establish the signer's real-world
identity. Do not use this mode where signer identity, authorization, or
participant policy matters. V2 retains its historical embedded-key fallback;
select V3 explicitly or rely on the CLI's V3 default when applying the stricter
behavior.

For V3 envelopes, use `--require-sealed` when a seal must be present.
This checks seal presence and cryptographic validity, not the sealer's identity.
For an identity-sensitive workflow, also supply `--trusted-sealer` and
`--require-trusted-sealer`. Use `--expected-policy-hash` to pin the
canonical issuer policy digest expected by your application.

For V3 envelopes that have been sealed, seal integrity and sealer identity are evaluated separately. Supply `--trusted-sealer` to pin the participant that applied the seal, and add `--require-trusted-sealer` when the seal must be trusted rather than merely cryptographically valid. A trusted signer descriptor can also be used as the trusted sealer descriptor when the same participant performed both roles:

~~~bash
mjksig verify ./contract.pdf \
  --trusted-signer ./trust/alice.public.json \
  --require-trusted \
  --trusted-sealer ./trust/alice.public.json \
  --require-trusted-sealer
~~~

For multi-signer workflows, prefer public-key-only descriptor files instead of distributing private-key backups. A V3 descriptor has the same shape returned by `MajikSignature.expectedSignerFromKey()`; a V2 descriptor is returned by `MajikSignature.v2.expectedSignerFromKey()`. Both contain only the signer fingerprint and algorithm-indexed public keys:

```json
{
  "signerId": "<base64 signer fingerprint>",
  "keys": [
    {
      "id": "classic:ed25519",
      "publicKey": "<canonical base64 public key>"
    },
    {
      "id": "pq:ml-dsa-87",
      "publicKey": "<canonical base64 public key>"
    }
  ]
}
```

Only include the exact algorithm/key set belonging to that signer. The descriptor parser rejects unknown fields, duplicate algorithm IDs, empty keys, and non-canonical Base64.

```bash
mjksig verify ./contract.pdf \
  --trusted-signer ./trust/alice.public.json \
  --trusted-signer ./trust/bob.public.json \
  --require-trusted
```

The existing `--key` option remains supported. It loads public keys from a Majik Key JSON backup without requiring the private key to be unlocked. When `--require-trusted` is enabled, every signer in the envelope must be represented by caller-supplied trusted keys.

The additional `--required-signer` and `--quorum` verification options are
additive to any requirements committed by the issuer. They cannot weaken the
envelope policy. In V3, required signer identities and quorum count only
caller-trusted signers, even when `--allow-embedded-signers` is enabled for
other participants. The CLI reports `policyIntegrity` and
`policyEvaluation` in JSON output; missing trusted required identities or
trusted quorum make the overall `valid` result false even when
`cryptographicallyValid` is true.

```bash
mjksig verify ./contract.pdf \
  --trusted-signer ./trust/alice.public.json \
  --trusted-signer ./trust/bob.public.json \
  --required-signer COMPLIANCE_FINGERPRINT \
  --quorum 3 --require-trusted --json
```

The command's `--required-signer` is a fingerprint constraint, not a way to
supply or trust a key. Use `--trusted-signer` or `--key` to independently
authenticate public keys. V2 policy schema v2 required identities are bound to
the issuer's signer allowlist. V3 carries its own mandatory policy commitment.

### Detached verification

```bash
mjksig verify ./contract.pdf --detached ./contract.pdf.mjksig
```

The first argument is the original file; `--detached` points to its detached envelope.

### MJKSMAP verification

```bash
mjksig verify ./project --v2 --map ./project/signatures.mjksmap
mjksig verify ./project --v2 --map ./project/signatures.mjksmap --key ./alice.json
```

The input must be a directory when `--map` is used. The CLI checks files against the manifest, including content hashes, and reports files that are missing, changed, relocated, or not represented by the map.

### Signing-order verification

Pass the actual signer fingerprints, not display names such as `alice` or `bob`. A fingerprint is exposed as `signerId` in the signing result and signature metadata.

```bash
mjksig verify ./contract.pdf --v2 --order FINGERPRINT_A,FINGERPRINT_B
mjksig verify ./contract.pdf --v2 --order FINGERPRINT_A,FINGERPRINT_B --strict
```

Without `--strict`, the listed fingerprints must appear in the requested relative order; other signers may also be present. With `--strict`, the list must match the complete chronological signer sequence. `--strict` without `--order` is rejected. For MJKSMAP verification, the order is checked for each mapped envelope.

`--map` and `--detached` are different verification targets and cannot be combined in one command.

## `seal`

Apply a signer-authenticated V3 seal by default to an existing signed embedded file or detached `.mjksig` envelope. The sealer must be an authorized V3 envelope participant. Use `--v2` for a V2 hash-based integrity seal, or `--v1` for a legacy V1 seal.

### Syntax

```bash
mjksig seal <input> --key <path> [options]
```

### Options

| Option | Description |
| --- | --- |
| `-k, --key <path>` | **Required.** Majik Key JSON backup used to seal. |
| `-o, --output <path>` | Optional output destination. Without it, the input artifact is updated in place. |
| `--timestamp <iso>` | Explicit ISO 8601 seal timestamp. |
| `--hash-algorithm <hashId>` | V2/V3 seal commitment hash ID. |
| `--v3` | Apply a V3 authenticated participant seal (the default). |
| `--v2` | Apply a V2 hash-based integrity seal. |
| `--v1` | Seal a legacy V1 envelope. |
| `--overwrite` | Permit replacing an existing separate output. |
| `--json` | Print the structured seal result as JSON. |

The V2 hash seal can use the registered hash IDs listed under [V2 algorithm and hash identifiers](#v2-algorithm-and-hash-identifiers). V3 uses its authenticated seal payload and participant rules. `--hash-algorithm` is available to V2/V3 and cannot be combined with `--v1`.
V2 hash-seal verification always reports `authenticated: false`; a matching
digest is only an integrity check. Applications must not use that result as
proof of signer identity or approval.


```bash
# Embedded file
mjksig seal ./final.pdf --key ./alice.json

# Detached envelope
mjksig seal ./final.pdf.mjksig --key ./alice.json

# Write a separate sealed artifact
mjksig seal ./final.pdf.mjksig --key ./alice.json --output ./sealed/final.pdf.mjksig

# Select the V2 hash-based seal explicitly
mjksig seal ./final.pdf --key ./alice.json --v2 --hash-algorithm hash:sha-256
```

The input must already contain a supported signature envelope. An unsigned file cannot be sealed. A V3 seal requires the supplied key to be an eligible envelope participant; an already sealed envelope cannot be sealed again.

## `can-sign`

Check whether the supplied Majik Key is permitted to add a signature to an embedded file.

### Syntax

```bash
mjksig can-sign <input> --key <path> [--json]
```

The key is required and must be signing-capable. An unsigned file can be signed by a valid key. For a signed file, the command checks whether the envelope is sealed and whether the key matches the existing signer policy or allowlist.

```bash
mjksig can-sign ./contract.pdf --key ./bob.json
mjksig can-sign ./contract.pdf --key ./bob.json --json
```

This command evaluates the embedded signing policy; it does not create a signature.

## `inspect`

Inspect signature metadata without modifying or cryptographically verifying the file.

### Syntax

```bash
mjksig inspect <input> [--json]
```

The input may be a file with an embedded envelope or a detached `.mjksig` file:

```bash
mjksig inspect ./contract.pdf
mjksig inspect ./contract.pdf.mjksig --json
```

Inspection reports envelope presence, protocol version, algorithms, and seal metadata when available. A successful inspection means the envelope could be parsed; it does **not** mean the signature has been verified or that the signer is trusted.

## JSON output and automation

Pass `--json` to any operation command to emit its structured result to standard output:

```bash
mjksig sign ./contract.pdf --key ./alice.json --json
mjksig verify ./contract.pdf --json
mjksig seal ./contract.pdf --key ./alice.json --json
mjksig can-sign ./contract.pdf --key ./alice.json --json
mjksig inspect ./contract.pdf --json
```

Each result includes common fields such as `ok`, `command`, and `message`, plus command- and mode-specific fields. The exact result fields vary by operation; consumers should branch on the command, `ok`, and operation-specific fields rather than relying on human-readable terminal formatting. Batch results include per-file details and failures. Progress and diagnostic messages may be written to standard error.

Example PowerShell automation:

```powershell
mjksig verify .\release.pdf --json
if ($LASTEXITCODE -ne 0) {
    throw "Majik Signature verification failed"
}
```

Example Bash automation:

```bash
if mjksig verify ./release.pdf --json; then
  echo "Verification passed"
else
  echo "Verification failed" >&2
  exit 1
fi
```

## Exit codes

| Exit code | Meaning |
| ---: | --- |
| `0` | The operation completed successfully. |
| `1` | Operational failure or unsuccessful verification. Commander parsing errors, such as missing required options, also return a non-zero error status. |
| `2` | Explicit CLI validation failure for incompatible or unsupported option combinations, or a startup failure. |

A parseable but unsigned file is an unsuccessful verification result and therefore returns a non-zero exit code. A successful `inspect` of an unsigned file is not a cryptographic verification.

## Common end-to-end recipes

### Sign and verify an embedded document

```bash
mjksig sign ./contract.pdf --key ./alice.json
mjksig verify ./contract.pdf --key ./alice.json
```

### Create and verify a detached signature

```bash
mjksig sign ./contract.pdf --key ./alice.json --detached
mjksig verify ./contract.pdf --detached ./contract.pdf.mjksig --key ./alice.json
```

### Create an allowlisted, multi-signer document

```bash
mjksig sign ./contract.pdf --key ./alice.json --allow-key ./bob.json
mjksig sign ./contract.pdf --key ./bob.json
mjksig verify ./contract.pdf --key ./alice.json
```

### Create and verify a portable folder manifest

```bash
mjksig sign ./release --key ./release-key.json --v2 --map --bundle
mjksig verify ./release --v2 --map ./release/signatures.mjksmap
```

### Co-sign a folder manifest

```bash
mjksig sign ./release --key ./alice.json --v2 --map --allow-key ./bob.json
mjksig sign ./release --key ./bob.json --v2 --cosign ./release/signatures.mjksmap
mjksig verify ./release --v2 --map ./release/signatures.mjksmap
```

### Run a V2 detached TSA workflow

```bash
mjksig sign ./release.pdf --key ./alice.json --v2 --detached --tsa-token ./release-timestamp.json
mjksig verify ./release.pdf --v2 --detached ./release.pdf.mjksig --key ./alice.json
```

### Run non-interactively in CI

Store the passphrase in your CI provider's secret manager, expose it to the process as `MAJIK_KEY_PASSPHRASE`, then run a pinned CLI version:

```bash
export MAJIK_KEY_PASSPHRASE="value-from-ci-secret-store"
npx --yes @majikah/majik-signature@latest sign ./release --key ./keys/release.json --v2 --map --bundle --json
npx --yes @majikah/majik-signature@latest verify ./release --v2 --map ./release/signatures.mjksmap --json
```

## Operational guidance

- Prefer an exact package version in CI and release automation.
- Keep Majik Key JSON backups private; they may contain encrypted private-key material.
- Use a CI secret store for `MAJIK_KEY_PASSPHRASE`; never echo it.
- Use `--overwrite` only when replacing a destination is intentional.
- Use `verify` before distributing files or bundles. Use `--key` when signer identity must be pinned to a separately trusted key.
- Use `inspect` for metadata discovery, not as a replacement for verification.
- Use `--json` for automation and parse operation-specific results rather than terminal prose.

For the SDK API and wire-format specifications, see [README.md](./README.md), [MJKSIG_SPEC.md](./MJKSIG_SPEC.md), and [MJKSMAP_SPEC.md](./MJKSMAP_SPEC.md).

**Sign. Anchor. Verify. Trust the Chain. Just like Majik.**

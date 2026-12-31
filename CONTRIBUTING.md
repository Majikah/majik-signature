# Contributing to Majik Signature

Thank you for considering a contribution to Majik Signature. This repository
contains the TypeScript SDK, its CLI, versioned signature protocols, file
handlers, serialization formats, and security tests.

Before making a change, read:

- [README.md](./docs/README.md) for the package overview and supported algorithms.
- [INSTALLATION_GUIDE.md](./docs/INSTALLATION_GUIDE.md) for application-level usage.
- [API_REFERENCE.md](./API_REFERENCE.md) for public API contracts.
- [SECURITY.md](./SECURITY.md) before changing cryptographic, parsing, or key-trust code.
- [AGENTS.md](./AGENTS.md) for repository-specific engineering instructions.

## Development requirements

- Node.js 22.12.0 or newer.
- npm compatible with the lockfile.
- Git.
- A working TypeScript/ESM environment.

Clone the repository and install the locked dependencies:

~~~bash
git clone https://github.com/Majikah/majik-signature.git
cd majik-signature
npm ci
~~~

## Checks

Run the relevant checks before opening a pull request. For a complete
repository change, run:

~~~bash
npm run typecheck
npm run lint
npm test
npm run build
npm run test:package
~~~

The browser smoke test can be run when a change affects browser compatibility
or runtime-specific APIs:

~~~bash
npm run test:browser
~~~

The package smoke check builds the package and tests the installed package
surface. Do not replace it with tests that import only internal source files.

For focused work, run the relevant Vitest file while iterating, then run the
complete test suite before requesting review. Include the commands you ran
and their outcomes in the pull-request description. Do not claim a check
passed unless it was actually run.

## What to contribute

Useful contributions include:

- Bug fixes and security hardening.
- Tests for malformed input, boundary values, tampering, compatibility, and
  adversarial cases.
- Improvements to supported file handlers and stream workflows.
- Documentation improvements and copy-ready examples.
- Performance improvements supported by repeatable measurements.
- Platform and runtime compatibility fixes.

## Cryptographic changes

Cryptographic and protocol changes require particular care:

1. Treat Majik Key's permanent KeyId namespace and registry as the source of
   truth for key IDs, purpose, status, and availability.
2. A new signature handler must match a registered Majik Key algorithm with
   signature purpose and an eligible status. Do not make a reserved or
   unsupported ID usable by adding a local adapter alone.
3. Preserve canonical payload and wire-format compatibility. Do not change
   V1 behavior as a side effect of V2 work.
4. Never silently add, remove, or replace algorithms selected by a caller.
5. Validate key, signature, payload, metadata, collection, and stream bounds
   before expensive work.
6. Add positive tests and negative tests for tampered payloads, wrong keys,
   missing keys, malformed encodings, duplicates, unsupported algorithms,
   resource limits, and version-dispatch behavior.
7. Document the algorithm's maturity and interoperability limits. Falcon's
   current padded Round 3 implementation must not be described as FN-DSA or
   FIPS 206.

Do not describe a successful signature check as proof of identity,
authorization, revocation status, trusted time, or file safety. Preserve the
trust distinctions documented in SECURITY.md.

## Documentation changes

Public examples should:

- Use the V3-default root API for new raw-record and single-file integrations.
- Use the versioned V3 SDK APIs for new MJKSMAP/batch, SignRoom, TSA, revision-chain, signing-order, and chain-anchor integrations. Use `MajikSignature.v2` for historical V2 artifacts and legacy V2 workflow compatibility; do not silently upgrade or reinterpret them. The CLI currently exposes only a subset of V3 operations, so follow [CLI_README.md](./CLI_README.md) for its exact routing.
- Use `MajikSignature.v1` only for intentional V1 compatibility workflows.
- Use version-matched `ExpectedSignerV2` or `ExpectedSignerV3` descriptors for verification.
- Obtain expected public keys from a trusted source rather than trusting
  envelope-embedded keys.
- Explain when optional keys must be added to a Majik Key.
- Distinguish a stream-based record signature from file embedding.
- Explain that strict order checking validates the final sequence; it is not
  a live participant access-control system.

Keep the README concise and put long examples in the installation guide or
API reference. Update links and tables when a public API, command, supported
algorithm, or security boundary changes.

## Pull requests

Before opening a pull request:

1. Use a focused branch and a descriptive title.
2. Explain the user-visible change and why it is needed.
3. List important implementation and compatibility decisions.
4. Add or update tests for code behavior.
5. Include the exact validation commands and results.
6. Update affected documentation and the changelog when appropriate.
7. Call out any experimental behavior, migration requirement, or limitation.

Keep changes scoped. Avoid unrelated formatting churn, generated build
artifacts, dependency upgrades, and changes to protocol behavior in a
documentation-only pull request.

## Security reports

Do not open a public issue for an unpatched security vulnerability. Follow
the private reporting process in [SECURITY.md](./SECURITY.md).

# Security Assurance and Release Publishing

This guide describes repeatable repository security checks and the operational controls required for package publication. It complements the vulnerability-reporting and security model in [SECURITY.md](.../SECURITY.md). Passing automated checks is not a cryptographic audit and does not prove that an implementation is vulnerability-free.

## Security assurance and release evidence

This document describes the repository's repeatable security-assurance checks. It complements [SECURITY.md](../SECURITY.md); passing these automated checks is not a cryptographic audit or proof that the implementation is vulnerability-free.


## Latest validated CI evidence

Recorded for PR #37 final implementation head `3749dc58e8f24f534c50a1cae1591852d244aabb` on 2027-01-01:

- [Final PR CI run](https://github.com/Majikah/majik-signature/actions/runs/53010219579): both Node 22.12 and Node 24 build/test jobs, both installed-package consumer tests, and the security-sensitive parser coverage job passed.
- [Final PR Security Assurance run](https://github.com/Majikah/majik-signature/actions/runs/53010219462): dependency audit and CycloneDX SBOM workflow passed with the configured high/critical gate.
- The full suite reported 53 Vitest files, 1,032 passed and 7 skipped on both Node versions. Coverage was 84.19% lines, 82.5% statements, 98.56% functions, and 78.72% branches.
- [Coverage artifact](https://github.com/Majikah/majik-signature/actions/runs/53010219579/artifacts/18349026169) contains the security-sensitive parser coverage report.

The current audit result retains two moderate development-toolchain advisories through TypeDoc/minimatch and reports zero high or critical findings. The TypeDoc-compatible remediation is not yet available; do not force the incompatible minimatch v11 override.

Recorded baseline evidence for commit `5ea9e044f967230bc2990f860653eaa94155a5e9` on 2026-12-31:

- [Main CI run](https://github.com/Majikah/majik-signature/actions/runs/52977982405): all five jobs passed, covering Node 22.12 and Node 24 typecheck/lint/test/build, both installed-package consumer checks, and the security-sensitive coverage job.
- Coverage suite: 45 test files passed; 984 tests passed and 7 skipped. Scoped coverage: 83.38% lines, 82.20% statements, 97.48% functions, and 76.78% branches. The configured aggregate and per-file thresholds passed.
- [Coverage artifact](https://github.com/Majikah/majik-signature/actions/runs/52977982405/artifacts/18335412567): `parser-coverage-node-22`, containing `coverage-summary.json` and `lcov.info`.
- [Dependency assurance run](https://github.com/Majikah/majik-signature/actions/runs/52977982323): audit/SBOM workflow passed and uploaded [the dependency-assurance artifact](https://github.com/Majikah/majik-signature/actions/runs/52977982323/artifacts/18333863928).
- The captured audit reported two moderate, zero high, and zero critical findings. The moderate TypeDoc/minimatch findings remain documented and are not being hidden by a breaking dependency override.

These results validate this source commit. Subsequent documentation-only commits may trigger fresh CI; they do not retroactively change the recorded test result.

## Deterministic parser fuzzing

The full Vitest suite includes `test/parser-fuzz.test.ts`. The separate command is:

```bash
npm run test:fuzz
```

The suite uses fixed, recorded seeds and bounded input sizes. It covers deterministic-CBOR round-trips and malformed encodings, V3 record and envelope mutation, V3 content verification after accepted mutations, MJKSMAP container mutation, and malformed V3 JSON schemas. A regression must be fixed with an ordinary deterministic test or minimized fixture; do not replace a failing seed with a new random seed.

The fuzz suite is intentionally a bounded regression/property suite, not an unbounded coverage-guided fuzzer. Seeds and mutation counts are checked into source. It does not claim exhaustive parser exploration.

## Coverage

Run:

```bash
npm run test:coverage
```

This installs the Vitest V8 coverage provider at the exact version matching the repository's Vitest release without changing `package.json` or `package-lock.json`, then runs the complete suite. The coverage report is scoped to the security-sensitive CBOR, input-validation, V2 manifest, and V3 record/envelope modules listed in `vitest.config.ts`.

The configured aggregate thresholds are 60% lines/statements, 55% functions, and 45% branches. Each included file must also meet the per-file floors. Adjust thresholds only after reviewing the generated report and adding behavioral tests; do not lower them merely to silence a failing gate.

CI uploads `coverage-summary.json` and `lcov.info` as the `parser-coverage-node-22` artifact.

## Dependency audit and SBOM

Run the dependency audit locally with:

```bash
npm audit --audit-level=high
npm audit --json
```

The CI job captures the complete JSON audit report, generates a CycloneDX SBOM from the installed lockfile-resolved dependency tree, and uploads both as the `dependency-assurance` artifact. The job fails when npm reports a high or critical vulnerability. Moderate and low findings remain visible in the JSON report and still require maintainer review; the high/critical threshold is not a claim that lower-severity issues are harmless.

The SBOM is a dependency inventory. It does not prove that a dependency is safe, that a particular binary was built from these sources, or that the published package has a specific provenance unless that provenance is independently verified.

### Known moderate findings: TypeDoc / minimatch

The current dependency audit reports two moderate advisories through the development-only TypeDoc dependency tree:

- `GHSA-g3hv-75wg-m249` — glob-parts amplification in affected `minimatch` releases; the advisory identifies 11.0.1 as the first fixed release.
- `GHSA-c859-jr93-m5j4` — `minimatch.escape()` may not produce literal-only matches; fixed in 11.0.8.

The locked dependency is `typedoc@0.28.20` with `minimatch@10.2.6`. A trial override to `minimatch@11.0.8` was rejected after a real TypeDoc run failed with `TypeError: mini.matchOne is not a function`: TypeDoc 0.28.20 uses a Minimatch method removed in v11. Do not force this major-version override or downgrade TypeDoc to satisfy the audit. Keep the full audit report visible and retain the high/critical CI failure threshold. For PR #37, the reviewed disposition is to retain these two moderate findings as a visible development-toolchain exception: they are reached through the TypeDoc development dependency tree rather than the SDK's declared runtime dependencies, there are zero high/critical findings, and the compatible TypeDoc upgrade is not currently available. This is not a clean audit, not a claim that the advisories are harmless, and not a waiver for production release; rerun the full audit and revisit the exception before publishing 3.0.0 or when a compatible fix becomes available.

These are development-tooling findings in the TypeDoc dependency tree, not evidence of a vulnerability in the SDK's runtime signing path. That distinction does not remove the need to track and remediate them.

## Full-source static analysis

GitHub's managed CodeQL **default setup is already enabled for this repository**. An attempted advanced workflow upload was rejected by GitHub with the configuration error that advanced CodeQL analyses cannot be processed while default setup is enabled. To avoid creating a conflicting duplicate scanner, this PR leaves the repository's managed default setup in place and does not add a second advanced CodeQL workflow.

Review CodeQL findings in the repository's **Security → Code scanning** view. The existing project-specific `scripts/security-lint.mjs` remains a narrower complementary guard over 20 critical modules; it is not represented as a full-source static analyzer.

A completed CodeQL scan means the configured queries ran; it is not a formal proof of correctness or a substitute for manual review, dependency auditing, adversarial testing, or independent cryptographic assessment.

## Browser smoke

`npm run test:browser` remains available for optional local/manual validation. The current Chrome `--dump-dom` smoke test is deliberately excluded from required GitHub-hosted CI because the runner's Chrome process timed out. Do not treat browser smoke as a passing release gate unless it is actually run successfully in the relevant environment.


---

## Release publishing security setup

The publish workflow now requests GitHub OIDC tokens only from the `publish`
job and targets a protected GitHub environment named `npm`. Workflow YAML
cannot create the environment or configure npm's trusted publisher. Repository
and package administrators must complete these steps before creating the next
release tag.

## GitHub environment

1. Open the repository's **Settings → Environments**.
2. Create an environment named exactly `npm`.
3. Configure required reviewers and deployment restrictions according to the
   project's release policy. Restrict deployments to release tags matching
   `v*` where the environment UI supports tag restrictions.
4. Ensure only maintainers responsible for releases can approve deployments.

## npm trusted publishing

1. Open the `@majikah/majik-signature` package settings on npm.
2. Configure GitHub Actions trusted publishing with owner `Majikah`,
   repository `majik-signature`, and workflow
   `.github/workflows/publish.yml`.
3. Set the trusted-publisher environment to `npm`, matching the GitHub job's
   `environment.name`.
4. Confirm npm trusted publishing is enabled for the package and that no
   broad, long-lived publish token is needed by the workflow.
5. Perform a controlled release validation after the environment and publisher
   are configured.

The workflow's publish job has `id-token: write` and `contents: read`.
The Slack notification job has no GitHub token permissions and its action is
pinned to an immutable commit SHA. CI is read-only.

## Operational caveat

A workflow run can fail to publish until the GitHub environment and npm
trusted-publisher settings agree. This is intentional fail-closed behavior.
Do not work around a configuration failure by restoring workflow-wide
`id-token: write` or adding a long-lived npm token to the repository secrets.

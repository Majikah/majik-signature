# Release publishing security setup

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

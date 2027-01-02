# Contributing to Ilune

Thank you for contributing to Ilune. Because Ilune inventories privileged non-human identities and
credentials, every change undergoes thorough security and correctness review. Ilune is currently in
pre-release (`v0.x`), and internal interfaces evolve rapidly.

## Read first

- [AI_POLICY.md](AI_POLICY.md) if you use AI tools: disclose AI usage, run and verify every change
  yourself, and ensure an accepted issue exists before opening an AI-assisted pull request.
- [SECURITY.md](SECURITY.md) if you discover a security vulnerability (**never open a public GitHub
  issue for security reports**).
- [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md) for community standards.

## Reporting bugs and proposing features

Open a GitHub issue. Include the following details in bug reports:

- Output of `ilune --version`
- Operating system and deployment mode (CLI binary, container, or Docker Compose)
- Target integration and upstream platform version (where applicable)
- Output of `ilune check` and the scan trailer line (or the HTTP API request and response)
- Steps to reproduce and expected behavior

**Never paste real credentials, tokens, tenant or subscription UUIDs, account IDs, `ilune.yaml`
files, or `.ndjson` scan files.** Even though scan files omit secret values, they contain internal
resource names from your environment. Redact identifiers or use synthetic examples instead.

## Discuss non-trivial changes first

For anything beyond a typing error, documentation clarification, or isolated bug fix, open an issue
and align on the design before submitting a pull request, particularly for:

- New connectors or new areas in an existing connector
- Changes to the NDJSON record schema (`record/`), connector SDK (`sdk/`), or conformance suite
- Authentication plugins, `ilune.yaml` schema fields, or transport guards in `internal/scanconfig`
- Changes to permissions requested by a connector
- Control-plane authentication, RBAC role checks, audit logging, or workspace isolation
- Adding a new external dependency

## Developer Certificate of Origin (DCO)

Ilune accepts contributions under the
[Developer Certificate of Origin](https://developercertificate.org). Sign off every commit with
`-s`:

```sh
git commit -s
```

CI rejects pull requests containing unsigned commits.

## Before opening a pull request

1. Run `prek install` to enable local pre-commit and commit-message hooks.

2. Run `go test -race ./...` and `go tool -modfile=tools/go.mod golangci-lint run` with zero
   errors or warnings (set `ILUNE_TEST_DATABASE_URL` to run the tests that need PostgreSQL, as
   described in [Development](docs/contribute/development.md)).

3. Test failure paths and edge cases alongside the happy path. Every bug fix requires a regression
   test that fails without the fix.

4. Keep each commit focused on one logical change with a
   [Conventional Commits](https://www.conventionalcommits.org/en/v1.0.0/) subject of 72 characters
   or fewer (`<type>(<optional_scope>): <imperative lowercase description>`). Supported types are
   `feat`, `fix`, `docs`, `test`, `refactor`, `perf`, `build`, `ci`, `chore`, `style`, and
   `revert`. Append `!` and include a `BREAKING CHANGE:` footer for incompatible changes:

   ```text
   feat(github): record Dependabot and Codespaces secrets
   fix(ingest): reap a stuck run before creating a new one
   docs(permissions): list Key Vault reader roles per subscription
   chore(deps): update golangci-lint to v2.15.0
   feat(api)!: page runs with after instead of before
   ```

   Squash any local `fixup!` or `squash!` commits (`git rebase --autosquash`) before requesting
   review.

5. Scope each pull request to one change, format the PR title as a Conventional Commit subject, and
   explain both what problem it solves and why.

6. Update `README.md` and `docs/` in the same pull request whenever user-visible behavior changes,
   following the [Style guide](docs/contribute/style.md).

## What code review checks

- Scanners and the runtime stay read-only and never mutate target sources (`GET` and `HEAD` only,
  unless the connector declares the request in `sdk.Metadata.ReadOnlyPosts` or `ReadOnlyTargets`
  and the runtime's read-only guard enforces it).
- Source secrets, private keys, and tokens are never read, logged, stored, hashed, or emitted.
- Coverage stays honest: an area asserts `complete` only when every page succeeded without
  throttling or truncation, and the scan covered everything in that area. Ilune then marks missing
  records `absent`. If permissions, a filter or a narrower scope could have hidden records, emit
  what was read and assert another status.
- Connector code and setup documentation request the same minimum permissions
  (`go test ./internal/docscheck/...`).
- All automated tests run against fake sources without live cloud credentials.
- Incompatible changes to `record/`, `sdk/`, `api/openapi.yaml`, or `ilune.yaml` document migration
  paths and carry a `BREAKING CHANGE:` footer.

## Writing a connector

1. Search open issues labeled `connector` first. If no proposal exists, open one with the "Propose
   a connector" issue template and ask to be assigned before starting implementation (issues with
   no activity for 30 days can be unassigned after a check-in comment).

2. Implement the contract in `sdk/` inside `connectors/<name>/` and add a conformance test running
   `sdk/conformance` against a local fake HTTP source (see
   `connectors/entra/conformance_test.go`):

   ```go
   func TestConformance(t *testing.T) {
   	conformance.Run(t, conformance.Fixture{Setup: newFakeSource, Config: testConfig})
   }
   ```

   `conformance.Run` verifies read-only behavior, retry and throttling handling,
   incomplete-coverage honesty, deterministic record keys, context cancellation, and secret
   stripping. Include the literal canary string `SECRET-VALUE-MUST-NEVER-APPEAR` as plain text
   (without base64 encoding or compression) in fake API fields where the real platform could return
   secret material. The suite fails if that marker is absent from fake responses or is displayed
   anywhere in emitted records, warnings, coverage reasons, or `Check` predictions.

3. Document setup, areas, required permissions, and copyable IAM policies or roles, and add a
   matching test in `internal/docscheck/permissions_test.go`. A new connector starts as
   experimental: register it in `internal/integrations/experimental.go`, add its ID to
   `internal/experimental`, keep its setup guide in `connectors/<name>/SETUP.md`, and add a short
   status page in `docs/connect/`, listed under `unlisted_pages` in `zensical.toml`.

   When a connector is finished, a pull request stops it being experimental. Move its registration
   to `internal/integrations/integrations.go` and remove its ID from `internal/experimental`. Move
   `SETUP.md` over its `docs/connect/` page, list that page under `Connect a source` in
   `zensical.toml`, update all `connectors/<name>/SETUP.md` references (`rg` finds them), and
   regenerate the [published schema and command reference](docs/contribute/development.md#experimental-connectors).

4. State plainly in your pull request whether you tested against a live target environment or only
   against the fake source so the maintainer can determine whether live verification is needed
   before merging.

### Check the real API

`conformance.Run` tests your connector against a fake source that you write. The fake behaves as you
expect the service to behave, so it cannot show where your expectation is wrong. Check these four
points in the service's own API documentation, and link the pages in a code comment or in your pull
request. The points are guidance. The [rules](AGENTS.md#rules) on read-only access, secrets and
honest coverage are fixed.

1. **Can a list be incomplete without an error?** A credential with too few permissions can get an
   error, such as `403`, or only the items that it may see. In the second case, a successful answer
   does not show that you read everything. Before `Check` predicts `sufficient` or `Discover`
   reports `complete`, test that the credential sees everything, for example with a request that
   only an administrator can make. If you find no way to test it, discuss it in your issue first.
   Example: GitLab's [list of personal access
   tokens](https://docs.gitlab.com/api/personal_access_tokens/) returns every token to an
   administrator, but only their own tokens to other users.

2. **Can two items get the same record key?** Ilune stores only one record for each key and gives no
   error. Find out whether the service can return more than one entry for the same resource, role
   and identity. Give each entry its own key, or combine them without losing access that has no
   condition. Example: a Google Cloud
   [allow policy](https://docs.cloud.google.com/iam/docs/policies) can give a service account the
   same role twice, with a condition and without one. The account then always has the role.

3. **Which responses hold secrets?** Read the whole response of each address that you use, also when
   its name does not suggest a secret. Leave secret fields out of the type that you decode into, and
   see [`GET` requests that return credentials](#get-requests-that-return-credentials). Example:
   GitLab's
   [list of CI/CD variables](https://docs.gitlab.com/api/project_level_variables/) returns each
   value next to its name.

4. **How does a list continue, and what are the limits?** Find out how the service points to the
   next page (such as a `Link` header or a token), how large a page can be, and how it reports a
   rate limit. A mistake here can lose records or give the wrong reason for incomplete coverage.
   Example: GitHub can report a
   [rate limit](https://docs.github.com/en/rest/using-the-rest-api/rate-limits-for-the-rest-api)
   with `403`, which looks like a missing permission. The `sdk/fetch` package retries `429`, reads
   `Retry-After` and GitHub's rate-limit headers, and its `NewPages` stops pages that loop.

### Runtime read-only exceptions

If an upstream API exposes a read-only metadata query exclusively over HTTP `POST` (such as
HashiCorp Vault's AppRole secret-ID accessor lookup), declare its exact path suffix in
`sdk.Metadata.ReadOnlyPosts` with a comment explaining why it mutates nothing. If the API sends
every call as a `POST` that names its operation in the `X-Amz-Target` header (the AWS JSON
protocol), declare each read-only operation, such as `secretsmanager.ListSecrets`, in
`sdk.Metadata.ReadOnlyTargets` instead.

### `GET` requests that return credentials

Some upstream `GET` requests return a live credential. The runtime refuses the ones listed in
`secretReads` (`internal/discovery/readonly.go`), such as a VPN connection's `sharedKey`. Only that
address and anything below it is refused. The resource itself stays readable, so a connector can
still record that the connection exists. `conformance.Run` applies the same list: it fails a
connector that requests one of these addresses, even if the connector ignores the refusal. If a new
connector could reach another address that returns a credential, add it to the list with a test.

Record what the source says about a credential, such as its name, creation date, or expiry, and
never its value. If the source offers no way to list credentials without their values, report that
they were not checked. Do not leave the reader to assume that there are none.

A resource can also include a credential among its other properties. The runtime does not refuse
these, because that would hide the resource, so the connector must leave the credential out. For
example, a connector that reads Azure Application Insights components
(`Microsoft.Insights/components/{name}`) must drop `InstrumentationKey` and `ConnectionString`
before it emits records.

## Review cadence

Ilune is maintained by a single maintainer (see [GOVERNANCE.md](GOVERNANCE.md)), who aims to respond
to issues and pull requests within 14 days. Feel free to post a brief reminder after 14 days of
inactivity.

## Releasing

Ilune ships macOS binaries, but its tests run on macOS only once a day. Before a release, run them
on the latest commit of `main` and wait until they pass:

```sh
gh workflow run macos.yml --repo ilunesec/ilune --ref main
```

If GitHub cancels a job because it has no free Mac, rerun it with
`gh run rerun <run_id> --repo ilunesec/ilune --failed`.

Before each release, open a small pull request that sets the version in both Ilune `image:` lines of
`deploy/compose.yaml`, and merge it. The release stops before it builds anything if they don't match
the version you type. Until the first release they say `0.0.0-build-from-source`.

The pull request for the first release also turns installs from building to downloading. The release
stops if either of the first two is missed:

- Remove the three `pull_policy: never` lines and the comment about them from `deploy/compose.yaml`.
- Remove `deploy/compose.build.yaml` from the command in `deploy/scanner/start.sh`, with
  `name_version`, which names that build, and their tests in `tools/scanner-start.bats`.
- In the docs, give installs and upgrades `deploy/compose.yaml` alone, without `--build`.
  `rg compose.build.yaml README.md docs` finds the places. Development and the load test keep both
  files.

The maintainer triggers releases from `main` through the **Release** GitHub Actions workflow (omit
the leading `v` in `version`; versions with suffixes such as `0.1.0-rc.1` publish as pre-releases):

```sh
gh workflow run release.yml --repo ilunesec/ilune --ref main -f version=0.1.0
```

The workflow runs against the `main` commit current when the run started:

1. Verifies that the workflow ran on `main`, that the `release` GitHub environment requires
   reviewer approval, that no `v<version>` release already exists (and any existing `v<version>`
   tag points to this exact commit), that `deploy/compose.yaml` names the version, that no container
   image of this version exists for another commit, and that every required CI check (**Lint**,
   **Test**, **Test on PostgreSQL 17**, **Test on Windows**, **Test on macOS** for both processors,
   **Web UI**, **Secrets in history**, **Containers**, and **Package a release**) passed on `main`
   for that commit.
2. Pauses for maintainer approval in the `release` environment.
3. Builds the server and scanner images for `amd64` and `arm64` and scans all four. A fixable high
   or critical vulnerability stops the release here, before anything is uploaded.
4. Builds `ilune` (`linux`, `darwin`, and `windows` on `amd64` and `arm64`) and `ilune-server`
   (`linux` on `amd64` and `arm64`), generates SPDX SBOMs, and uploads assets to a draft GitHub
   release. Each archive holds the third-party license texts
   ([Third-party licenses](docs/contribute/development.md#third-party-licenses)).
5. Signs all archives and SBOMs with keyless Sigstore SLSA build provenance attestations, uploads
   the scanned images under the commit and signs them too (verifiable as shown in
   [Verify a release](docs/get-started/verify.md)).
6. Gives the images their version tags, pushes the `v<version>` Git tag and publishes the release.

If a release run fails before publication, retry the same commit with
`gh run rerun <run_id> --repo ilunesec/ilune --failed`. An image that already has its version tag is
kept, and scanned again. If it now fails the scan, or if you release from another commit, choose the
next version: a version tag is never moved.

### Once, after the first release: make the images public

GitHub makes a new package private. On the organization's **Packages** page, open `ilune-server`
and `ilune`, and under **Package settings** change the visibility to **Public**. This cannot be
undone. The organization must allow public packages. Then check that a signed-out download works:

```sh
docker logout ghcr.io
docker pull ghcr.io/ilunesec/ilune-server:<version>
docker pull ghcr.io/ilunesec/ilune:<version>
```

### One-time `release` environment setup

Before cutting the first release, configure the protected `release` environment restricting
deployments to `main` with the maintainer (`<maintainer>`) as required reviewer:

```sh
reviewer_id=$(gh api users/<maintainer> --jq .id)
jq -n --argjson id "$reviewer_id" '{
  reviewers: [{type: "User", id: $id}],
  prevent_self_review: false,
  deployment_branch_policy: {protected_branches: false, custom_branch_policies: true}
}' | gh api -X PUT repos/ilunesec/ilune/environments/release --input -
gh api -X POST repos/ilunesec/ilune/environments/release/deployment-branch-policies \
  -f name=main -f type=branch
```

## License

Ilune is licensed under [Apache-2.0](LICENSE). By submitting a contribution, you agree to license
your work under Apache-2.0.

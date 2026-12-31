# Development

Building and testing Ilune requires Go (the version declared in `go.mod`) and
[prek](https://github.com/j178/prek) for Git pre-commit and commit-msg hooks. Go developer tools
(such as `golangci-lint`, `sqlc`, and `betterleaks`) are pinned in `tools/go.mod` and
invoked with `go tool -modfile=tools/go.mod`. The `zizmor` hook, which checks the workflows, runs
through [uv](https://docs.astral.sh/uv/) 0.13.7+ from the lockfile in `tools/workflows`. The
`actionlint` hook needs `actionlint` on your `PATH`. Container and OpenAPI security checks
(`hadolint` and `checkov`) run in digest-pinned Docker images via `tools/check-docker.sh`.

```sh
prek install                                       # install pre-commit and commit-msg hooks
go test -race ./...                                # run unit tests
go tool -modfile=tools/go.mod golangci-lint run    # lint Go packages
go tool -modfile=tools/go.mod golangci-lint fmt    # format Go code
tools/check-docker.sh                              # lint Dockerfile, Compose, and OpenAPI contract
tools/check-docker.sh --image ilune-server:dev      # scan a built image for fixable vulnerabilities
```

## Experimental connectors

Releases hold the Microsoft Entra ID and Azure connectors. The others are experimental: their code
is in `connectors/`, but `ilune` and `ilune-server` register them only when built with the
`experimental` tag. Build the scanner and the control plane the same way, because a control plane
refuses scans from a connector that it doesn't have.

```sh
go build -tags experimental ./cmd/ilune
go build -tags experimental ./cmd/ilune-server
(cd deploy && GO_TAGS=experimental docker compose -f compose.yaml -f compose.build.yaml up --build)
```

To keep the setting for later Compose commands, add `GO_TAGS=experimental` to `deploy/.env`.

`go test ./...` tests every connector package without the tag. The tag changes which connectors
are registered, so also run the packages that use the registry with it, and lint the files that it
adds:

```sh
go test -race -tags experimental ./internal/integrations ./cmd/ilune ./cmd/ilune-server
go tool -modfile=tools/go.mod golangci-lint run --build-tags experimental
```

The published `ilune.yaml` schema and command reference describe a release. Regenerate them without
the tag:

```sh
go run ./cmd/ilune validate --schema >docs/reference/ilune.schema.json
ILUNE_WRITE_REFERENCE=1 go test ./cmd/ilune -run TestCLIReferenceIsCurrent
```

To edit a file for an experimental connector, `ilune validate --schema` from your own build prints
its schema.

## Local control plane stack

To run `ilune-server`, PostgreSQL 18, and Dex locally with a pre-seeded development user
(`admin@example.test` with password `ilune-dev-password`), generate `deploy/.env` and layer
`deploy/compose.build.yaml`, which builds your checkout, and `deploy/compose.dev.yaml` onto the base
Compose stack:

```sh
openssl version && (umask 077; set -C
  for v in POSTGRES_PASSWORD ILUNE_DB_PASSWORD DEX_DB_PASSWORD; do
    echo "$v=$(openssl rand -hex 24)"; done > deploy/.env)
printf '\nCOMPOSE_FILE=compose.yaml:compose.build.yaml:compose.dev.yaml\n' >> deploy/.env
(cd deploy && docker compose up --build --remove-orphans)
```

`COMPOSE_FILE` uses paths relative to `deploy/` (separated by `;` on Windows) when you run `docker
compose` inside `deploy/`. From the repository root, pass explicit `-f` flags instead:
`docker compose -f deploy/compose.yaml -f deploy/compose.build.yaml
-f deploy/compose.dev.yaml up --build`.
Never enable `compose.dev.yaml` on a network-accessible host because `admin@example.test` uses a
public password.

`--build` builds your checkout under the image name in `deploy/compose.yaml`. Without `--build`,
Compose keeps using that build. See
[Name the version](../operate/upgrade.md#name-the-version).

If your Docker volume predates `deploy/.env`, rotate the database role passwords as shown in
[Rotate secrets](../operate/secrets.md#change-the-database-passwords).

With the stack running, `ilune-server` serves both the embedded web UI and `/api/v1` at
`http://localhost:8080`. Claim initial `administrator` access by running
`docker compose -f deploy/compose.yaml exec ilune-server /ilune-server bootstrap-token`, signing in
as `admin@example.test`, and pasting the token on the **Waiting for access** screen.

### Server environment variables

`ilune-server` reads configuration from environment variables and verifies that PostgreSQL is
version 17 or later (connected as a non-superuser role that enforces row-level security):

| Variable | Description |
| --- | --- |
| `ILUNE_DATABASE_URL_FILE` | Path to a file containing the PostgreSQL connection string (preferred over `ILUNE_DATABASE_URL` so credentials stay out of process environments) |
| `ILUNE_DATABASE_URL` | Direct PostgreSQL connection string (set either this variable or `ILUNE_DATABASE_URL_FILE`, never both) |
| `ILUNE_OIDC_ISSUER` | OIDC provider issuer URL matching issued ID tokens |
| `ILUNE_OIDC_AUDIENCE` | OAuth client ID used by the web interface |
| `ILUNE_OIDC_KEYS_URL` | Optional internal JWKS endpoint when `ilune-server` reaches Dex at an internal container URL different from the browser-facing `ILUNE_OIDC_ISSUER` |
| `ILUNE_ALLOWED_ORIGINS` | Comma-separated external origins permitted for CORS when hosting the web UI separately. `deploy/compose.dev.yaml` sets it for `pnpm dev` |
| `ILUNE_TRUSTED_PROXIES` | Optional comma-separated reverse proxy IPs or CIDR prefixes trusted for `X-Forwarded-For` client IP resolution |
| `ILUNE_REQUIRE_TOTP` | Optional (`true` or `false`). Reflects whether Dex requires TOTP on local accounts and must match Dex's configuration |
| `ILUNE_WEB_DIR` | Optional directory of static web assets (`web/dist`) served on non-API paths (configured automatically in the container image) |

### Database tests and code generation

Tests that need PostgreSQL, in `internal/store` and several other packages, run whenever
`ILUNE_TEST_DATABASE_URL` is set. Without it, they are skipped. To use the database of the
[local control plane stack](#local-control-plane-stack), start it with `deploy/compose.dev.yaml`,
because only that file publishes PostgreSQL's port, on `127.0.0.1:5432`. If you set `POSTGRES_PORT`
in `deploy/.env`, use that port in the URL too:

```sh
password=$(grep ^ILUNE_DB_PASSWORD= deploy/.env | cut -d= -f2)
export ILUNE_TEST_DATABASE_URL="postgres://ilune:$password@127.0.0.1:5432/ilune_test?sslmode=disable"
go test -race ./...
```

After editing SQL queries or schema migrations under `internal/store/`, regenerate Go database
bindings with `sqlc`:

```sh
go tool -modfile=tools/go.mod sqlc generate -f internal/store/sqlc.yaml
```

## Fuzz tests

Packages parsing untrusted external inputs carry Go fuzz targets verifying round-trip and safety
invariants:

- `FuzzParse` in `internal/scanconfig/` (`ilune.yaml` parser)
- `FuzzDecode` in `record/` (NDJSON record line decoder)
- `FuzzVerifyStream` in `internal/ingest/` (full scan stream verifier)

`go test` runs every fuzz target against its seed corpus and committed regression inputs under
`testdata/fuzz/`. Run continuous fuzzing against one target with `-fuzz`:

```sh
go test -run '^$' -fuzz '^FuzzDecode$' -fuzztime 5m ./record/
```

The weekly [Fuzz workflow](https://github.com/ilunesec/ilune/blob/main/.github/workflows/fuzz.yml)
runs each fuzz target for 5 minutes and uploads any crashers in the `fuzz-failing-inputs` artifact.
To reproduce a weekly failure locally:

1. Download `fuzz-failing-inputs` from the workflow run and copy the failing file to its matching
   repository path (for example, `record/testdata/fuzz/FuzzDecode/<input_name>`).

2. Re-run the single corpus entry:

    ```sh
    go test -run '^FuzzDecode/<input_name>$' ./record/
    ```

3. Fix the bug, add a unit test, and commit the corpus file alongside the fix so `go test` guards
   against regressions.

## Smoke test

`tools/smoke/run.sh` builds `ilune` and the `ilune-server` image with the experimental tag and runs
an end-to-end scan and upload in an isolated Compose project (`ilune-smoke`) against an ephemeral
HashiCorp Vault dev container, requiring no cloud account:

```sh
tools/smoke/run.sh
```

The script requires Docker with Compose 2.24+, `buildx`, Git, Go, `curl`, `jq`, and `openssl`. It
provisions a least-privilege Vault token from
[`connectors/vault/SETUP.md`](https://github.com/ilunesec/ilune/blob/main/connectors/vault/SETUP.md#permissions),
bootstraps the first Administrator, registers the source and scanner, runs `ilune scan --upload`,
verifies `complete` coverage and zero leaked secret values via `/api/v1`, and tears down all
containers, volumes, and images on exit. Override default ports (`18080`, `25556`, `18200`) with
`SMOKE_SERVER_PORT`, `SMOKE_DEX_PORT`, or `SMOKE_VAULT_PORT` if needed.

### Browser test

With `--browser`, the script also tests the web UI in Chromium, with
[Playwright](https://playwright.dev/). An Administrator and a Viewer sign in through Dex, open the
pages and sign out. The test fails on an error in the browser's console, a failed or blocked request,
or a restricted action that the Viewer can see.

It also needs Node.js 24, Corepack and `unzip`. Install the packages and the browser once, then run
the script:

```sh
(cd web && corepack pnpm install && corepack pnpm exec playwright install --only-shell chromium)
tools/smoke/run.sh --browser
```

If Chromium doesn't start because a system library is missing, see
[Playwright's system requirements](https://playwright.dev/docs/browsers#install-system-dependencies).

After a failure, the script keeps a folder for each failed test under `web/browser/results/`, with a
screenshot, the list of faults and a trace. Open a trace with
`(cd web && corepack pnpm exec playwright show-trace <path>)`. A trace has no network traffic and
covers neither the sign-in nor the sign-out, so that it holds no password or token. The script
searches the files and keeps none if it finds one.

In CI, the browser test runs on every push to `main` and when the Smoke test workflow is started by
hand, but not on pull requests.

## Web UI development

The React and TypeScript web interface under `web/` builds with Vite and requires Node.js 24 and
the `pnpm` version pinned in `web/package.json` (enabled through
[Corepack](https://github.com/nodejs/corepack)):

```sh
cd web
corepack enable pnpm
pnpm install
pnpm dev
pnpm test
pnpm lint && pnpm format:check && pnpm typecheck
```

`pnpm dev` serves the UI on `http://127.0.0.1:5173` pointing at the local Compose control plane and
Dex (`ILUNE_DEV_API` and `ILUNE_DEV_ISSUER` override those targets if you changed ports in
`deploy/.env`). Start that stack with `deploy/compose.dev.yaml`, as
[Local control plane stack](#local-control-plane-stack) shows, because only that file lets the
development server sign in through Dex and call the API. Whenever `api/openapi.yaml` changes,
regenerate TypeScript types and role maps with `pnpm api`.

## Third-party licenses

Release archives and container images include the license texts of the Go modules, Go's standard
library, the web app's packages, fonts and logos. `tools/licenses` collects them during the release
and the image build, so the file isn't committed. It collects the Go modules with the experimental
tag, so the same file is right for an image built with that tag. To write it yourself, run these
commands after `pnpm install` in `web/`:

```sh
(cd web && pnpm licenses list --prod --json) |
  go -C tools run ./licenses >THIRD_PARTY_LICENSES.txt
go -C tools test -count=1 ./licenses
```

The command fails, and so does CI, if a dependency has no license file, or one that it does not
recognize or that isn't allowed. The allowed licenses are Apache-2.0, BSD-2-Clause, BSD-3-Clause,
CC0-1.0, ISC, MIT, MPL-2.0, OFL-1.1, the PostgreSQL License and public domain. It recognizes a
license by its wording and can miss extra terms in an otherwise known license, so read the license
of each new dependency.

A web UI that you build with `pnpm build` has no `/licenses.txt`, and `ilune-server` answers 404 for
it. The container image adds the file.

## Website and documentation

`https://ilune.dev/` is one website, published from this repository. The home page is in `website/`,
as plain HTML and CSS. The documentation is under `/docs/`:
[Zensical](https://zensical.org/) builds it from `docs/` with `zensical.toml`, and
[rumdl](https://rumdl.dev/) lints its Markdown against `.rumdl.toml`. Both tools are hash-pinned in
`tools/docs/uv.lock` and run through [uv](https://docs.astral.sh/uv/) 0.13.7+ with Python 3.13.

To work on a documentation page, with a preview that reloads:

```sh
uv run --locked --project tools/docs zensical serve
```

To look at the whole website as it will be published:

```sh
uv run --locked --project tools/docs zensical build --strict
uv run --locked --project tools/docs python -I tools/docs/assemble_site.py
uv run --no-project python -m http.server --bind localhost --directory _site 8000
```

A local server does not show `website/404.html` for an unknown address, as GitHub Pages does. Open
`/404.html` to see it.

Check your change:

```sh
uv run --locked --project tools/docs python -I tools/docs/check_nav.py zensical.toml
uv run --locked --project tools/docs rumdl check .
```

`zensical build --strict` fails on any broken relative link or `#heading` anchor.
`check_nav.py` fails when a file in `docs/` is missing from `nav` in `zensical.toml` (or the other
way round), and when the `llms.txt` sections there differ from `nav`. `assemble_site.py` fails on a
broken link between the parts of the website, and when a page or a stylesheet loads something from
another host. It does not read scripts.

Mermaid draws the diagrams. A local build shows them as text until you download it:

```sh
uv run --locked --project tools/docs python -I tools/docs/fetch_mermaid.py
```

A push to `main` that changes the website publishes it (`.github/workflows/website.yml`). A reader's
browser must not contact another host, and the pages refuse to, so put images, scripts, and fonts in
the repository instead of linking to the web.

Under WSL, if Windows Hyper-V reserves port `8000`, use another port: `--dev-addr localhost:<port>`
for `zensical serve`, or the last number of the `http.server` command.

## Repository layout

Ilune is organized as a Go monorepo with separate Go modules for pinned developer tools (`tools/`)
and synthetic load testing (`tools/loadtest/`):

| Path | Contents |
| --- | --- |
| `cmd/ilune/` | Scanner CLI (`scan`, `check`, `upload`, `ping`, `run`, `validate`) |
| `cmd/ilune-server/` | Control plane server (`import`, `healthcheck`, `dex-certs`, `create-account`, `bootstrap-token`, `recover-admin`) |
| `internal/cli/` | Shared CLI exit codes, terminal error formatting, and secret file reading |
| `internal/integrations/` | Compiled-in connector registry and authenticated source client wiring |
| `internal/experimental/` | The IDs of the experimental connectors, and the message a build without one shows |
| `record/` | NDJSON record types, validators, and `record/schema/v0.json` |
| `sdk/` | Connector interface contract (`sdk/` and `record/` are the only Ilune packages connectors import) |
| `sdk/conformance/` | Reusable fake-source conformance and secret-leak test suite required for every connector |
| `connectors/<name>/` | Individual read-only discovery connectors (`entra`, `azure`, `vault`, `kubernetes`, `github`, `gitlab`, `aws`, `gcp`, `conjur`, `akeyless`, `delinea`) |
| `internal/discovery/` | Connector execution runtime, read-only HTTP verb guard, and stream emitter |
| `internal/scanconfig/` | `ilune.yaml` parser, JSON Schema generator, and host-restricted, signed HTTP transport |
| `internal/store/` | PostgreSQL migrations, `sqlc` queries, and generated data access code |
| `internal/server/` | Control plane HTTP handlers |
| `api/` & `internal/apiserver/` | `api/openapi.yaml` contract and generated Go server bindings |
| `internal/access/` | Bearer token authentication, RBAC roles, scanner tokens, bootstrap flow, and audit logging |
| `internal/ingest/` & `internal/system/` | Full-stream spooling, verification, source matching, deletion threshold, and reconciliation |
| `internal/findings/` & `internal/reports/` | Deterministic 15-check evaluator and tabular or CSV audit report builders |
| `internal/scheduler/` | Background schedule watcher opening scan requests |
| `internal/signin/` & `internal/dexadmin/` | External sign-in provider management and mTLS Dex gRPC admin client |
| `internal/docscheck/` | Automated tests verifying `docs/connect/` and `connectors/*/SETUP.md` permission tables and YAML examples against connector code |
| `web/` | React and TypeScript web interface embedded into `ilune-server` |
| `deploy/` | Hardened container image, Docker Compose stack, and development overrides |
| `tools/` | Pinned build linters, `tools/licenses/`, `tools/docs/` Zensical and `rumdl` environment, `tools/workflows/` `zizmor` environment, `tools/loadtest/`, and `tools/smoke/` |
| `website/` | The home page of `ilune.dev`, published with the documentation |
| `docs/` | User, operator, integration, reference, architecture, and contributor documentation |

# Scan from a pipeline

You can run `ilune scan --upload` inside a scheduled CI/CD pipeline job to scan sources and upload
record streams directly to the control plane. Source credentials stay inside the CI job (ideally as
short-lived federated OIDC tokens), while the control plane receives only the uploaded record
stream.

```text
CI job: ilune scan --upload ──HTTPS + scanner token──> control plane ──> PostgreSQL
```

!!! warning "Use a private repository"

    In a public repository, anyone can read `ilune.yaml` and the job's log. They hold no secrets,
    but they can show your tenant ID, application ID, subscriptions, key vault names and the areas
    that Ilune cannot read. A scan file (`.ndjson`) holds your whole inventory, so never keep one
    as an artifact that others can download.

`ilune scan --upload` writes each `.ndjson` stream locally before uploading it. When the network
that reaches a private source cannot reach the control plane directly, run `ilune scan` in one stage
and pass the artifact to `ilune upload -c ilune.yaml <file_or_directory>` in a second stage (where
`<file_or_directory>` is the `.ndjson` file or output folder).

Before storing any data, the control plane verifies the uploaded stream over its HTTP API: the
header, record counts, and trailer must agree, the stream must match the registered source's
integration and target identifier (such as `tenant_id`), and the scan timestamp must not predate
the source's latest stored run.

## What you need

- The control plane reachable over HTTPS from the CI runner. `ilune` refuses plain HTTP except on
  loopback (`localhost` or `127.0.0.1`) or when `server.plain_http: true` is set for a private
  internal network. If your control plane runs on a private network, use a self-hosted runner
  inside that network.
- The target source registered in Ilune (see [Your first scan](first-scan.md)).
- A dedicated **scanner** entry and scanner token registered for the pipeline (steps below).
- Read-only source credentials configured for CI, preferably short-lived workload identity
  federation tokens as shown under **Run in a pipeline** on each integration page in
  [Connect a source](../connect/index.md).

## 1. Register a scanner for the pipeline

Ilune tracks each automated pipeline as a named scanner with its own scoped token:

1. In the web interface, open **Scanner & Sources** > **Source configurations** and open the
   Microsoft Entra ID or Azure source that the pipeline scans. Select **Connect a scanner**, or
   **Connect another scanner** if a scanner reads it already. For an experimental integration,
   register the scanner through the API, as shown below.
2. If the page asks which scanner reads the source, choose **A new scanner**. Then choose
   **In a CI/CD pipeline**, enter a **Scanner name** (such as `ci-scan`), and select
   **Create token**.
3. Copy the token shown once on screen and save it in your CI platform's secret store as
   `ILUNE_TOKEN`.

The page then shows the file and the workflow to use. To let the pipeline scan one more source, open
that source, select **Connect a scanner**, and choose the pipeline's scanner. The new scanner
expects to hear from the pipeline every 24 hours; you can change that on the scanner's page.

??? note "Register the scanner via the API"

    Signed in with an OIDC user token in `$token` (API tokens cannot register new scanners), run the
    following command, replacing `<source_id>` with the source UUID from `GET /api/v1/sources`:

    ```sh
    curl -s -X POST http://127.0.0.1:8080/api/v1/scanners \
      -H "Authorization: Bearer $token" -H 'Content-Type: application/json' \
      -d '{"name": "ci-scan", "environment": "production", "expected_interval_hours": 24,
           "sources": ["<source_id>"]}' \
      | jq -r .token.token
    ```

A scanner token is restricted to listing its assigned sources, reporting scanner health, and
uploading streams for those sources. If leaked from CI, it cannot read the inventory, modify
sources, or upload data to unassigned sources. Scanner tokens expire after at most 90 days and are
automatically revoked if their creator's role drops below `operator`.

If your runner mounts secrets as files (for example, on Kubernetes or self-hosted runners), set
`ILUNE_TOKEN_FILE` to the mounted file path instead of setting `ILUNE_TOKEN` in the process
environment. Set only one of `ILUNE_TOKEN` or `ILUNE_TOKEN_FILE`; `ilune` exits with an error if
both are defined.

## 2. Commit `ilune.yaml` to the repository

Because `ilune.yaml` references environment variables or token files rather than literal secrets,
you can commit it alongside your workflow configuration (for example, at `ilune/ilune.yaml`):

```yaml
server:
  url: "${ILUNE_SERVER}"     # control plane HTTPS URL from a CI variable
  token: "${ILUNE_TOKEN}"    # variable reference; literal tokens here are rejected
sources:
  ci:
    integration: <integration_id>
    credential:
      type: <credential_type>
      # ...credential fields from the integration's "Run in a pipeline" section
    hosts: [<host>, ...]
    settings:
      # ...integration settings
```

Replace `<integration_id>`, `<credential_type>`, and `<host>` using the pipeline example on your
integration's setup page. Because `ilune` validates every entry in `ilune.yaml` at startup, any
`${VARIABLE}` used anywhere in the file must be set in the job environment. Keep a dedicated
`ilune.yaml` per pipeline if different jobs set different variables.

## 3. Configure the CI workflow

Each workflow below obtains short-lived source credentials, runs `ilune scan --upload`, and treats
exit code `2` (a partial scan, where a required area was not read in full) as an uploaded run so
complete areas still reconcile.

Set the job timeout to **`75 minutes`** (or your longest expected scan duration plus 45 minutes) so
the CI runner does not stop `ilune` while it retries transient server busy states or waits for
ingest verification on large uploads.

!!! note "Installing `ilune` before the first release"

    Until Ilune publishes its first tagged release, build `./cmd/ilune` from a checkout of this
    repository in the job (see [Install](install.md#3-build-the-ilune-scanner)). Once `v0.1.0` is
    tagged, use the release verification workflow below, where `<version>` is the release version
    without the leading `v` (such as `0.1.0`).

=== "GitHub Actions"

    ```yaml
    name: Ilune scan

    on:
      schedule:
        - cron: "0 5 * * *"
      workflow_dispatch:

    permissions:
      contents: read
      attestations: read

    jobs:
      scan:
        runs-on: ubuntu-latest
        timeout-minutes: 75
        env:
          ILUNE_SERVER: ${{ vars.ILUNE_SERVER }}
        steps:
          - uses: actions/checkout@v7
            with:
              persist-credentials: false
          - name: Install and verify ilune
            env:
              GH_TOKEN: ${{ github.token }}
              ILUNE_VERSION: <version>
            run: |
              bin="$RUNNER_TEMP/ilune-bin"
              mkdir -p "$bin"
              archive="ilune_${ILUNE_VERSION}_linux_amd64.tar.gz"
              commit=$(gh api "repos/ilunesec/ilune/commits/v${ILUNE_VERSION}" --jq .sha)
              gh release download "v${ILUNE_VERSION}" --repo ilunesec/ilune --pattern "$archive" \
                --dir "$RUNNER_TEMP"
              gh attestation verify "$RUNNER_TEMP/$archive" --repo ilunesec/ilune \
                --signer-workflow github.com/ilunesec/ilune/.github/workflows/release.yml \
                --source-ref refs/heads/main --source-digest "${commit:?}"
              tar -xzf "$RUNNER_TEMP/$archive" -C "$bin" ilune
              echo "$bin" >> "$GITHUB_PATH"
          # Obtain short-lived source credentials here, as shown under "Run in a pipeline"
          # on the integration's page.
          - name: Scan and upload
            env:
              ILUNE_TOKEN: ${{ secrets.ILUNE_TOKEN }}
            run: |
              ilune scan --source ci --config ilune/ilune.yaml \
                --output-dir "$RUNNER_TEMP" --upload || [ $? -eq 2 ]
    ```

    Store `ILUNE_SERVER` as a repository variable and `ILUNE_TOKEN` as an Actions secret, passing
    both via `env` rather than interpolating `${{ }}` into shell scripts.

=== "GitLab CI"

    ```yaml
    ilune-scan:
      image: golang:1
      rules:
        - if: $CI_PIPELINE_SOURCE == "schedule"
      timeout: 75 minutes
      script:
        - go install github.com/ilunesec/ilune/cmd/ilune@v<version>
        # Obtain short-lived source credentials here, as shown under "Run in a pipeline"
        # on the integration's page.
        - ilune scan --source ci --config ilune/ilune.yaml --upload || [ $? -eq 2 ]
    ```

    Define `ILUNE_SERVER` as a CI/CD variable and `ILUNE_TOKEN` as a masked, protected variable,
    then create a pipeline schedule for a protected branch. GitLab gives protected variables only
    to protected branches and tags.

## What an upload reports

After each source finishes uploading, `ilune` prints the run summary and per-area reconciliation:

```text
Run 6f1c...: complete.
  applications/tenant              complete  applied
  service_principals/tenant        complete  applied
  ...
Changes: 4 appeared, 2 changed, 1 absent, 0 reappeared; 0 warnings.
```

`ilune scan --upload` exits with the highest-severity status across selected sources:

- `0`: every run completed (with or without warnings)
- `2`: at least one required area was partial or incomplete (uploaded and stored without marking
  incomplete areas `absent`)
- `1`: a scan failed or the control plane rejected the stream
- `3`: configuration, source matching, or token authentication failed before scanning (fix the
  configuration rather than retrying)

### Upload retry and timeout thresholds

`ilune` retries transient connection failures or HTTP `503` busy responses up to three times with up
to 30 seconds of backoff between attempts:

| Phase | Per-attempt timeout | Behavior after retries are exhausted |
| --- | --- | --- |
| Listing assigned sources before scanning | 1 minute (up to 4 tries, 5.5 minutes max) | Fails the command. Verify `server.url` and control plane health |
| Streaming the scan file to the server | 1 minute without byte progress | Fails the upload. Re-run `ilune upload` once network connectivity recovers |
| Waiting for server ingest verification | 31 minutes on final attempt (37 minutes max) | Does not retry automatically because the server might have committed the run. Check **Scanner & Sources** > **History** before re-uploading |

The control plane enforces a 30-minute total wall-clock limit per upload request from first byte to
response.

## Running behind an outbound proxy

If your CI runner reaches target sources or the control plane through an HTTP proxy, export the
standard proxy environment variables before running `ilune`:

```sh
export HTTPS_PROXY=http://proxy.example.com:3128
export NO_PROXY=.internal.example.com
```

- Pass basic proxy credentials in the URL (`http://user:password@proxy.example.com:3128`) stored in
  a CI secret. NTLM and Kerberos proxy authentication require a local forwarding helper such as
  `cntlm`.
- Requests to `localhost` and `127.0.0.1` bypass the proxy automatically.
- For TLS-intercepting proxies, set `ca_file` on the source entry in `ilune.yaml` for source API
  calls, and install the proxy CA into the runner's system truststore (or `SSL_CERT_FILE` on
  Linux, including standard public roots) for control plane uploads.

## Recorded upload provenance

Every uploaded run records two provenance fields for audit visibility:

- Control-plane observed origin: the client user-agent (`ilune/<version>`) and source IP address
  seen by `ilune-server` (or read from `X-Forwarded-For` when the reverse proxy IP or CIDR is listed
  in `ILUNE_TRUSTED_PROXIES`).
- Scanner self-reported origin: the runner hostname and, in GitHub Actions, GitLab CI, or Azure
  Pipelines, a link to the CI job written into the NDJSON header from standard CI variables. Treat
  self-reported fields as unverified metadata.

## Replace the token

Rotate scanner tokens before their 90-day expiration from **Scanner & Sources** > **Scanners** by
selecting the scanner and choosing **Replace token** (or by calling
`POST /api/v1/scanners/<scanner_id>/token`). Replaced scanner tokens remain valid for a 24-hour
grace period so you can update `ILUNE_TOKEN` in CI without failing scheduled runs. If a token has
leaked, [stop it at once](../operate/secrets.md#if-a-scanner-token-leaks).

If a script uploads manually with a role-scoped API token instead of a scanner token, mint a
replacement token under **Your settings**, update the CI secret, and revoke the old token
(`<old_token_id>`):

```sh
curl -s -H "Authorization: Bearer $token" http://127.0.0.1:8080/api/v1/tokens \
  | jq '.[] | {id, name, expires_at}'
curl -X DELETE -H "Authorization: Bearer $token" \
  http://127.0.0.1:8080/api/v1/tokens/<old_token_id>
```

## Alternative ingestion modes

- Persistent worker (`ilune run`): run a long-lived scanner container beside the control plane or
  inside a private network to pick up scheduled and on-demand scan requests automatically (see
  [Install](install.md#4-run-a-scanner-beside-the-control-plane)).
- Direct database import (`ilune-server import`): import a local `.ndjson` stream directly on the
  control plane host. Never expose PostgreSQL directly to CI runners for `ilune-server import`.

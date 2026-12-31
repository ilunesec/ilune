# Ilune

[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/ilunesec/ilune/badge)](https://scorecard.dev/viewer/?uri=github.com/ilunesec/ilune)

Ilune is a free, open source, self-hosted platform for non-human identity (NHI) and AI agent
security posture management. Traditional IAM tools focus on human users, while service accounts,
applications, machine users, service principals, keys, tokens, and AI agents accumulate across
identity providers, cloud accounts, secret stores, clusters, and developer platforms without clear
ownership or lifecycle tracking.

Ilune inventories these identities across systems, maps their permissions and effective secret
access into one access graph, and flags credential, ownership, and privilege risks. It is agentless
and read-only by design. Scanners connect to sources with least-privilege read permissions, source
credentials stay on the host or pipeline running the scanner, and Ilune never logs, stores, or
hashes secret, private-key, or token values.

> [!WARNING]
> **Ilune is in early development and isn't ready for production use.** Settings, the record format
> and the API can change without notice. There are no releases yet, so you build it from source. Only
> the Microsoft Entra ID and Azure integrations are ready to try, and the others are experimental.

## Capabilities

- Maps a cross-source [access graph](docs/use/access-graph.md) linking human owners and sponsors,
  identities, credentials, compute and application workloads, permissions, and
  [effective access](docs/concepts/glossary.md#access) to secrets, keys, and certificates
  (including inherited roles).
- Discovers AI agent blueprints, agent identities, and agent users alongside traditional service
  identities, tracking their sponsors, credentials, and permissions.
- Classifies authentication posture (stored static secrets, workload federation, or
  platform-managed credentials) and identity [origin](docs/concepts/glossary.md#inventory)
  (internal, third-party vendor, or platform) to surface unfederated credentials and external
  access.
- Evaluates every scan against [15 deterministic checks](docs/reference/checks.md) aligned with the
  OWASP Non-Human Identities Top 10 and ranks findings with OCSF severities (`high`, `medium`, and
  `low`), covering expired and expiring credentials, secrets without expiration, keys not rotated in
  90 days, weak or exportable keys, missing SAS policies, stale identities, orphaned accounts,
  inactive owners, and unused or third-party privileged access.
- Tracks owners from upstream directories, highlights sole-owner blast radius on the **People**
  view, and lets operators assign [owners](docs/concepts/owners.md) in Ilune when a source records
  none, without modifying target systems.
- Reconciles scan coverage per [area](docs/concepts/glossary.md#sources-and-scans), marking records
  `absent` only after a complete, error-free read omits them and marking incomplete areas
  `unverified`.
- Generates [audit reports](docs/use/reports.md) for credential expiry, stale and orphaned NHIs,
  privileged grants, and scan-to-scan changes and coverage as tables in the web app or CSV exports.

```mermaid
flowchart LR
    Sponsor["Human owner or sponsor<br/>(Entra ID user)"]
    App["App registration or AI agent<br/>(Entra ID)"]
    SP["Service principal or Managed identity<br/>(Entra ID)"]
    Cred["Client secret, certificate,<br/>or OIDC federation trust"]
    Workload["Compute workload<br/>(Azure VM, AKS, Function App)"]
    Grant["Directory or Azure RBAC role<br/>(Key Vault Secrets User / Owner)"]
    Secret["Key Vault secret, key,<br/>or certificate (Azure)"]

    App -- "owned_by" --> Sponsor
    SP -- "instance_of" --> App
    SP -- "authenticates with" --> Cred
    SP -- "assigned_to" --> Workload
    SP -- "has_permission" --> Grant
    Grant -- "effective_access" --> Secret
```

## Architecture

An Ilune deployment separates scanning from storage and analysis:

```mermaid
flowchart LR
    Scanner["Scanner (ilune)<br/>Service, private network, or CI/CD<br/>Holds source credentials"]
    Sources["Target sources<br/>Identity providers, clouds,<br/>secret stores, developer tools"]
    Server["Control plane (ilune-server)<br/>Inventory, access graph, checks,<br/>web app, and API"]
    DB[("PostgreSQL")]

    Scanner -- "Read-only API calls (metadata only)" --> Sources
    Scanner -- "Record stream over HTTPS<br/>(HTTP only on loopback or with plain_http;<br/>scanner token, no secret values)" --> Server
    Server --> DB
```

- `ilune` (the scanner) runs beside the control plane (`ilune run`), inside a private network or
  cluster, or in [CI/CD pipelines](docs/get-started/pipeline.md) (`ilune scan --upload`) using
  short-lived federated credentials such as OIDC. Where a source API returns a secret value
  alongside metadata, `ilune` discards the value unread.
- `ilune-server` (the control plane) never connects to target sources or holds their credentials. It
  validates uploaded record streams, stores the inventory in PostgreSQL, schedules scan requests,
  evaluates security checks, and serves the web app and API.

See [Architecture](docs/architecture.md) for the internal component design and record stream
schema.

## Integrations

Ilune uses dedicated read-only accounts. Each integration page lists the exact permissions required
for every area.

### Available now

| Integration | Discovered resources |
| --- | --- |
| [Microsoft Entra ID](docs/connect/entra.md) | App registrations, service principals, managed identities, and AI agent identities, with credentials, federated credentials, owners and sponsors, directory permissions, and last sign-in activity |
| [Azure](docs/connect/azure.md) | Key Vault metadata (secrets, keys, certificates, cryptographic posture, and access policies), storage accounts and shared keys, subscription role assignments, and managed identities assigned to virtual machines, App Service, Functions, Logic Apps, and AKS |

### Experimental

These connectors are in the source code and are tested, but releases don't include them. To use
one, [build Ilune with the experimental tag](docs/contribute/development.md#experimental-connectors).

- Akeyless
- AWS
- CyberArk Conjur
- Delinea Secret Server
- GitHub
- GitLab
- Google Cloud
- HashiCorp Vault
- Kubernetes

Need an integration that is not listed?
[Propose a connector](https://github.com/ilunesec/ilune/issues/new?template=propose-connector.yml)
or build one with the connector SDK (`sdk/`).
[Writing a connector](CONTRIBUTING.md#writing-a-connector) explains the contract, and the
conformance suite tests connectors against fake sources without requiring a live cloud account.

## Quick start

Prerequisites: Docker (with Compose), Git, Go (version in `go.mod`), and OpenSSL.

1. Clone the repository, generate database passwords, start the control plane, create your first
   account, and build the `ilune` CLI:

   ```sh
   git clone https://github.com/ilunesec/ilune.git && cd ilune
   openssl version && (umask 077; set -C
     for v in POSTGRES_PASSWORD ILUNE_DB_PASSWORD DEX_DB_PASSWORD; do
       echo "$v=$(openssl rand -hex 24)"; done > deploy/.env)
   docker compose -f deploy/compose.yaml -f deploy/compose.build.yaml \
     up -d --build --remove-orphans --wait
   docker compose -f deploy/compose.yaml exec ilune-server \
     /ilune-server create-account --email you@example.com --username you
   go build -o ~/.local/bin/ilune ./cmd/ilune
   ```

   There is no release yet, so `compose.build.yaml` builds the images from your checkout.

2. Issue a one-time bootstrap token:

   ```sh
   docker compose -f deploy/compose.yaml exec ilune-server /ilune-server bootstrap-token
   ```

   Open `http://localhost:8080`, sign in with your email address and the password that
   `create-account` printed, and paste the token on the **Waiting for access** screen. Your account
   is now the first Administrator.

3. Set up a [read-only identity for your source](docs/connect/index.md), add it to
   `~/.config/ilune/ilune.yaml` as `my-tenant`, verify its permissions, and run a scan:

   ```sh
   ilune check --source my-tenant
   ilune scan --source my-tenant
   ```

4. In the web app, add the same source under **Scanner & Sources** > **Source configurations**.
   Then open the account menu, select **Your settings**, and create an API token with the
   **Operator** or **Administrator** role. Upload the scan with that token:

   ```sh
   printf 'API token: '; stty -echo; read -r token; stty echo; echo
   export ILUNE_TOKEN="$token"
   ilune upload --server http://127.0.0.1:8080 my-tenant.ndjson
   ```

For each step in detail, see [Install](docs/get-started/install.md) and
[Your first scan](docs/get-started/first-scan.md).

## Documentation

Read the documentation at [ilune.dev/docs](https://ilune.dev/docs/), where you can also search it. The
same pages are in this repository:

- [Introduction](docs/index.md): overview of Ilune's capabilities, checks, and architecture.
- [Install](docs/get-started/install.md) and [Your first scan](docs/get-started/first-scan.md):
  deploy Ilune and scan your first source.
- [Scan from a pipeline](docs/get-started/pipeline.md): run scheduled scans in CI/CD with
  `ilune scan --upload`.
- [Connect a source](docs/connect/index.md): setup guides and permission tables per integration.
- [Triage posture and findings](docs/use/triage.md),
  [Investigate identities and effective access](docs/use/access-graph.md),
  [Owners](docs/concepts/owners.md), and [Reports and change history](docs/use/reports.md): use the
  web app to prioritize risk, trace lineage, manage accountability, and export audit evidence.
- [Operate Ilune](docs/operate/index.md) and [Sign-in providers](docs/sign-in/index.md): configure
  ports and sizing, manage roles and OIDC sign-in, monitor health, back up databases, rotate
  secrets, and upgrade.
- [Security checks reference](docs/reference/checks.md),
  [Command reference](docs/reference/cli.md), [HTTP API reference](docs/reference/api.md),
  [Glossary](docs/concepts/glossary.md), and [Architecture](docs/architecture.md): exact check
  rules, CLI flags, API endpoints, terminology, and internal design.

## Contributing

Development requires Go (version in `go.mod`) and [prek](https://github.com/j178/prek):

```sh
prek install
go test -race ./...
```

See [Development](docs/contribute/development.md) for database tests, container checks, and
repository layout, and [CONTRIBUTING.md](CONTRIBUTING.md) for pull request guidelines. Open an
issue before starting work on a new integration.

## Governance and security

- [GOVERNANCE.md](GOVERNANCE.md): how project decisions are made and maintainer succession.
- [SECURITY.md](SECURITY.md): private vulnerability reporting (do not report security issues in
  public issues).
- [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md): community standards.
- [AI_POLICY.md](AI_POLICY.md): rules for AI-assisted contributions.

## License

Apache-2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE).

Copyright The Ilune Authors

Release archives and container images hold third-party code under its own licenses. Their texts are
in `THIRD_PARTY_LICENSES.txt` in each archive and in the scanner image. The `ilune-server` image
serves them at `/licenses.txt`.

## Trademarks

All third-party product names, logos, and brands mentioned in this repository or displayed in Ilune
are the property of their owners. Ilune uses them only to identify supported or planned
integrations, and their use does not imply affiliation with, sponsorship by, or endorsement by
their owners.

Source icons come from [theSVG](https://thesvg.org) and remain the property of their owners under
the terms recorded in [web/src/logos/SOURCES.txt](web/src/logos/SOURCES.txt). The IBM Plex fonts
are licensed under the SIL Open Font License 1.1 ([web/src/fonts](web/src/fonts)).

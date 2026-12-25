# Introduction

Ilune is a free, open source, self-hosted tool for discovering, mapping, and auditing non-human
identities (NHIs) across identity providers, cloud platforms, secret stores, clusters, and
developer tools. It inventories service accounts, applications, machine users, service principals,
managed identities, and AI agents, along with the secrets, keys, certificates, and tokens they use
to authenticate.

Ilune is read-only by design. It connects to each source with a dedicated account and read-only
permissions, and never modifies the systems it scans. Ilune records only metadata, such as creation
and expiration dates, cryptographic properties, owners, and permissions. It never logs, stores,
or hashes secret, private-key, or token values, and discards any secret value that a source returns
alongside metadata.

## Key capabilities

- Maps an [access graph](use/access-graph.md) across sources, linking each identity to its owners,
  credentials, assigned compute and application workloads, permissions, and
  [effective access](concepts/glossary.md#access) to secrets, keys, and certificates (including
  inherited permissions).
- Classifies how each identity authenticates (stored static credentials, workload federation, or
  platform-managed credentials) and whether its [origin](concepts/glossary.md#inventory) is
  internal, a third-party vendor, or the platform itself.
- Discovers AI agent blueprints, agent identities, and agent users alongside traditional service
  identities, recording their human sponsors, permissions, and credential hygiene.
- Tracks identity [owners](concepts/owners.md) from upstream directories, highlights sole-owner
  blast radius in the **People** view, and lets operators assign owners in Ilune when a source does
  not record them, without modifying the upstream system.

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

## How Ilune works

An Ilune deployment has two components: the `ilune` command (the scanner) and the control plane
(`ilune-server`).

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

The scanner connects to configured sources, reads identity and credential metadata, and uploads a
record stream to the control plane. Source credentials stay on the host that runs `ilune`.
The control plane never connects to your sources or holds their credentials. It stores the
inventory in PostgreSQL, schedules scan requests, reconciles results, evaluates checks, and serves
the web app and API.

Because the scanner and control plane are decoupled, you can run `ilune` wherever network access or
short-lived credentials exist:

- As a persistent worker (`ilune run`) beside the control plane or inside a private network or
  cluster, scanning internal systems without exposing them inbound
- In scheduled [CI/CD pipeline jobs](get-started/pipeline.md) (`ilune scan --upload`) using
  short-lived federated credentials such as OIDC, so the pipeline does not store long-lived source
  secrets
- Across separate hosts (`ilune scan` followed by `ilune upload`) when the environment that reaches
  a source cannot reach the control plane directly

During each scan, Ilune tracks whether it read every [area](concepts/glossary.md#sources-and-scans)
of a source in full, such as an application directory, a cloud subscription, or a secret vault.
Ilune marks an existing record [absent](concepts/glossary.md#coverage-and-reconciliation) only after
a complete, error-free read of that area no longer lists it. If a permission is missing or an API
call fails, Ilune keeps existing records in that area and marks them `unverified`.

## Security checks and reporting

After each scan, Ilune evaluates the inventory against
[15 deterministic checks](reference/checks.md) aligned with the OWASP Non-Human Identities Top 10
and prioritizes findings by OCSF severity level (`high`, `medium`, and `low`):

- Expired and [expiring](concepts/glossary.md#findings) credentials (within 30 days), long-lived
  secrets with no expiration date, and keys not rotated in the last 90 days
- Cryptographic and secret-store posture, including exportable keys, certificate renewal
  settings, shared storage keys, and missing SAS expiration policies
- [Stale](concepts/glossary.md#inventory) identities with no recorded authentication or activity in
  the last 90 days
- [Orphaned](concepts/glossary.md#findings) identities (no owner or removed owners) and identities
  whose human owners or sponsors have disabled or deleted accounts
- [Privileged](concepts/glossary.md#inventory) identities holding broad directory, cloud, cluster,
  or store permissions, including privileged third-party applications and stale privileged accounts

You can [triage posture and findings](use/triage.md), trace
[effective access](use/access-graph.md), and inspect or export pre-built
[audit reports and change history](use/reports.md) as tables in the web app or CSV files.

## Supported integrations

This release includes integrations for [Microsoft Entra ID](connect/entra.md) and
[Azure](connect/azure.md) (Key Vault, storage accounts, subscription role assignments, and
workload managed identities).

Ilune's connector SDK and record schema are built for multi-system inventories. Integrations for
secret managers, Kubernetes, cloud providers, and source-code platforms are experimental, and
releases don't include them. For discovered resources and required permissions, see
[Connect a source](connect/index.md).

## Getting started

1. [Install Ilune](get-started/install.md) to deploy the control plane and build the `ilune`
   command.
2. Configure a source and [run your first scan](get-started/first-scan.md).
3. [Connect more sources](connect/index.md) across your environment.
4. Optional: [Run scans from a CI/CD pipeline](get-started/pipeline.md).

## Additional resources

- [Triage posture and findings](use/triage.md) and
  [Investigate identities and effective access](use/access-graph.md): prioritize findings across
  sources and trace cross-source permissions and secret access.
- [Owners](concepts/owners.md) and [Reports and change history](use/reports.md): audit human
  accountability and export CSV compliance reports.
- [Security checks reference](reference/checks.md), [Command reference](reference/cli.md), and
  [HTTP API reference](reference/api.md): exact check thresholds, CLI commands, and API endpoints.
- [Glossary](concepts/glossary.md) and [Architecture](architecture.md): definitions of Ilune terms,
  record stream schema, and reconciliation model.

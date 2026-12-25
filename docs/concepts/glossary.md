# Glossary

Ilune aligns its terminology with the OWASP Non-Human Identities Top 10, the Open Cybersecurity
Schema Framework (OCSF), and standard cloud IAM concepts. Where Ilune defines an operational term of
its own, this page maps the on-screen UI term to the corresponding identifier in the HTTP API, the
NDJSON record schema, and the `ilune` CLI.

## Inventory

| Term | Definition | API and schema identifier |
| --- | --- | --- |
| Non-human identity (NHI) | Any software principal that authenticates without an interactive human user, including service principals, managed identities, app registrations, AI agents, service accounts, and machine users | `identity` |
| Application | An OAuth or directory client application definition (such as a Microsoft Entra app registration) instantiated by one or more service principals | category `application` |
| Credential | Metadata for a secret, key, certificate, or token used by an identity or resource to authenticate | `credential` |
| Secret, key, certificate, token | Credential kinds tracked by Ilune (metadata only, never secret or private-key values) | `secret`, `key`, `certificate`, `token` |
| Secrets and keys in a store | Metadata for a secret, cryptographic key, or X.509 certificate kept in a secret manager or vault, such as Azure Key Vault or HashiCorp Vault | `secret_entry` |
| Stored secret, federated, managed by the platform | Authentication posture classification on **Overview**: static stored credentials only, both static credentials and federation, workload federation only, platform-managed credentials (such as Azure managed identities), or no credentials recorded | `authentication`: `stored_only`, `stored_and_federated`, `federated_only`, `platform_managed`, `none_recorded` |
| Credential age, identity age | Elapsed time since the source recorded creation (or validity start date when creation time is absent, as in Entra ID). Because rotating a credential issues a new record, credential age measures time without rotation. Reported as unknown when omitted by the source | `credential_age`, `identity_age` |
| Long-lived secret | Static secret configured with no expiration date (OWASP NHI7) | check `secret_no_expiry` |
| Owner | Person, group, or parent identity accountable for an object, either ingested from the source (including AI agent sponsors) or assigned in Ilune. See [Owners](owners.md) | relationship `owned_by` |
| Origin: internal, third party, platform | Organization that owns the application definition: your own tenant, an external vendor, or the cloud provider itself (`unknown` when unreported or inapplicable, as on secret-store entries) | `origin`: `internal`, `third_party`, `platform`, `unknown` |
| Last used | Most recent sign-in or authentication timestamp reported by the source | `last_used_at` |
| Stale | Identity with measured usage showing zero authentication activity in the past 90 days (OWASP NHI1) | use state `stale`, check `stale` |
| Privileged | Permission or role granting broad administrative or data-access control over a directory, subscription, or store (OWASP NHI5). Evaluated per integration from role definitions or provider markers (see [Azure](../connect/azure.md#how-ilune-judges-roles)) | attribute `privileged` |
| Workspace | Isolated Ilune deployment scope containing its inventory, sources, users, tokens, and settings | None |

## Sources and scans

| Term | Definition | API and schema identifier |
| --- | --- | --- |
| Integration | Supported target platform type, such as Microsoft Entra ID, Azure, or HashiCorp Vault (implemented in Go by a connector package under `connectors/`) | `integration` |
| Source | Configured target environment instance, such as one Entra ID tenant or one Vault cluster | `source` |
| Area | Independently readable slice of a source governed by one API surface and permission set, such as `applications` or `secrets/<vault_name>` | `unit` (`coverage unit` in CLI help) |
| Fan-out | Source area kind whose sub-instances (such as individual Azure subscriptions or Key Vaults) are discovered at scan time | unit kind ending in `/*` |
| Authentication method | Request-signing plugin in `internal/scanconfig` (such as `azure`, `vault`, or `aws_default`) bound to a source entry's `credential.type` | `SignIn.AuthMethods` in `sdk` |
| Scan, run, attempt | Execution of `ilune` against a source. Each uploaded stream creates a stored `run`, while individual retries by a scanner are tracked internally as attempts | `/sources/{id}/scans`, `run` |
| Scan request | Queued on-demand or scheduled instruction waiting for an assigned scanner to pick it up on its next check-in | `/scan-requests`, `trigger`: `on_demand` or `scheduled` |
| Scheduler | Control-plane background worker that opens scan requests when source schedules fall due (never connects to target sources itself) | `scheduler` in `/health` |
| Scanner | Registered `ilune` instance authenticating with a scanner token, running as `ilune run` or inside a CI/CD pipeline (`ilune scan --upload`) | `/scanners` |
| Control plane | `ilune-server` process serving the HTTP API, web interface, ingest pipeline, check evaluator, and scheduler over PostgreSQL | None |
| Record, record stream | Single JSON metadata object emitted during discovery, and the newline-delimited JSON (`.ndjson`) file produced by one scan | `record`, NDJSON stream |
| Scanner token, API token | Source-scoped token restricted to health pings and scan uploads for assigned sources (`scanner`), versus a role-scoped token for general API calls (`role`) | scope `scanner`, `role` |

## Coverage and reconciliation

| Term | Definition | API and schema identifier |
| --- | --- | --- |
| Coverage: complete, partial, failed, skipped | Completeness assertion for one area in a scan. Ilune marks missing records `absent` only for `complete` areas | `complete`, `partial`, `failed`, `skipped` |
| Present, absent | Lifecycle presence state of a record. A record stays `present` until a reconciled `complete` scan of its area omits it (or a complete discovery omits a deleted Azure Key Vault; see [Azure](../connect/azure.md#limitations)), at which point it becomes `absent`. Failed or `cancelled` runs never mark records `absent`, and `absent` does not distinguish deletion from hidden visibility | `present`, `absent` |
| Unverified | Marker applied to `present` records whose area was not `complete` in the source's latest run | `unverified` |
| Reconciliation | Ingest step comparing a verified `complete` area stream against stored state to update records and mark omitted records `absent` | `reconciliation` |
| Deletion threshold | Circuit breaker that holds back reconciliation for an area (or retirement of fan-out instances) when a scan would mark 100% of present records `absent`, or at least 20 records and more than 25% of the area, until an Operator explicitly overrides it | `held_by_deletion_threshold`, `unseen_held`, `override_deletion_threshold`, `--override-deletion-threshold` |

## Access

| Term | Definition | API and schema identifier |
| --- | --- | --- |
| Permission | Directory permission, RBAC role assignment, or vault access policy granting an identity access to a target scope | relationship `has_permission` |
| Federation | Workload identity federation trust allowing an identity to accept external OIDC or JWT tokens without a stored secret | relationship `federated_with` |
| Assigned to | Link between a compute or application resource (virtual machine, Function App, AKS cluster) and the managed identity it runs as | relationship `assigned_to` |
| Effective access | Resolved set of identities capable of reading a secret, using a key, or reading a certificate's private key in a store through direct or inherited grants | `access_scopes`, `access`, `effective_access` |
| Access graph | Visual lineage connecting an object's human owners, credentials, federation trusts, permissions, and reachable targets | None |
| Role (in Ilune) | Built-in Ilune authorization level (`Viewer`, `Operator`, or `Administrator`) governing web UI and API actions | `viewer`, `operator`, `administrator` |
| Scope (of a token) | Capability boundary of an Ilune bearer token (`role` for general API calls or `scanner` for source-scoped uploads and pings) | `role`, `scanner` |

## Findings

| Term | Definition | API and schema identifier |
| --- | --- | --- |
| Check | Deterministic posture rule evaluated after each scan (see [Security checks reference](../reference/checks.md)) | `check` |
| Finding | Open or resolved match of one check against a specific identity, credential, or secret-store entry | `finding` |
| Severity: high, medium, low | Fixed OCSF urgency level (`high` = 4, `medium` = 3, `low` = 2, and `none` = 1 Informational when zero findings match) | `high`, `medium`, `low`, `none` |
| Open, resolved | Active finding versus a finding cleared by a subsequent `complete` scan or when its object becomes `absent` | `open`, `resolved` |
| Expiring | Credential or secret-store entry expiring within 30 days of its area's scan reference time (after expiration, `credential_expired` applies instead) | check `credential_expiring` |
| Orphaned | Identity in an owner-capable area with no recorded owner (`no_owner`) or whose previous owners were all removed (`owner_gone`) (OWASP NHI1) | checks `no_owner`, `owner_gone` |
| Owner disabled | Identity whose human owners (from the source or assigned in Ilune) all have `disabled` or `deleted` directory accounts | check `owner_disabled` |
| Privileged third-party app | External vendor identity (`origin=third_party`) holding at least one `privileged` permission or role in your environment (OWASP NHI3, NHI5) | check `external_privileged` |

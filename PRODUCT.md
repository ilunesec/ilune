# Ilune

Free, open source, self-hosted security posture management and inventory for non-human identities
(NHIs) and AI agents.

<!-- impeccable:product-schema 1 -->

## Platform

web

## Users

Ilune serves two user groups equally:

- **Generalist IT, cloud, and platform administrators** who manage identity hygiene alongside
  broader infrastructure work. They know their own cloud accounts and directories, not every
  identity-security term.
- **Security and identity engineers** fluent in service principals, workload federation, secret
  stores, and directory permissions, who use Ilune alongside their existing security tools.

Both need an accurate, auditable inventory of non-human access without handing cloud or vault
credentials to a third-party SaaS vendor or paying for an enterprise identity platform.

Users come to Ilune for three jobs, in priority order:

1. **Triage what needs attention:** see which identities and credentials have open findings,
   highest severity first, and what changed since the last scan. The home screen and identity list
   lead with this view.
2. **Investigate a single identity:** inspect what it is, who owns it, how it authenticates, which
   workloads run as it, what permissions and secrets it can reach, when it was last active, and
   how it has changed over time.
3. **Produce audit evidence:** prove that the inventory is complete and verifiable through
   per-area scan coverage, version history, CSV reports, and an audit log of access changes in
   Ilune.

## Product Purpose

Service accounts, applications, service principals, keys, tokens, and AI agents accumulate across
identity providers, cloud accounts, secret stores, clusters, and developer platforms. Native admin
consoles show these objects one system or subscription at a time. When engineers change teams or
projects end, credentials stay behind with active permissions, missing owners, and no expiration.
Teams cannot fix or retire them safely because they cannot see who owns an identity, whether
anything still uses it, or what breaks if it changes.

Ilune discovers non-human identities across sources with read-only access, normalizes their
metadata, credentials, owners, workloads, and permissions into one record model, evaluates
deterministic security checks, and preserves change history.

Success means an operator trusts the inventory enough to act on it: to confirm that an identity is
stale, orphaned, or over-privileged, know who is responsible for it, and remediate it in the
source system without guesswork.

## Positioning

Ilune is a self-hosted, read-only security posture management platform for non-human identities and
AI agents, built on an inventory rather than an active enforcement agent or black-box risk engine:

- **Credentials stay with the user:** scanners run inside the user's own environment or CI/CD
  pipeline, and Ilune never decodes, stores, or hashes secret, private-key, or token values.
- **Deterministic checks over opaque scores:** every finding comes from a named rule aligned with
  the OWASP Non-Human Identities Top 10 and carries a fixed OCSF severity (`high`, `medium`, or
  `low`), never a proprietary risk score.
- **Explicit completeness:** each scan reports coverage per area (`complete`, `partial`, `failed`,
  or `skipped`). Ilune marks a record `absent` only after a complete, error-free read of its area,
  and marks unread records `unverified`.

## Brand Personality

Calm, exact, operational. The voice of an experienced infrastructure engineer writing clear
reference documentation (modeled on Red Hat and IBM technical style).

Never blame or talk down to the reader when a permission is missing or a scan is partial. State
what was not read and which permission enables it.

## Operating Context

- **Decoupled scanning:** only the `ilune` CLI scans sources, running on an operator's workstation,
  inside a CI/CD pipeline (`ilune scan --upload`), across split hosts (`ilune scan` then
  `ilune upload`), or beside the server (`ilune run`). `ilune-server` never connects to sources or
  holds source credentials, and its scheduler opens scan requests that scanners pick up.
- **Sources:** each source represents one target environment, such as a directory tenant, a cloud
  account or tenant across subscriptions, a secret store, or a cluster.
- **Authentication and access:** users sign in through OpenID Connect via Dex, or with local
  accounts managed in Ilune. The first Administrator claims access with a one-time bootstrap token
  printed from the server container. Scanner tokens are scoped strictly to reporting scanner health
  and uploading streams for assigned sources.
- **Scale target:** hundreds to 100,000 identities and roughly 1,000,000 related records per
  source.

## Capabilities and Constraints

- **Record model:** identities, credential metadata, stored secret, key, and certificate metadata,
  relationships (`owned_by`, `federated_with`, `has_permission`, `assigned_to`), effective access
  on secret-store entries (`effective_access`), and last-used timestamps. Every object carries a
  stable ID, presence state (`present` or `absent`), `unverified` flag, version history, and
  lifecycle events (`appeared`, `changed`, `absent`, `reappeared`).
- **Zero secret values:** scanners and the control plane never read, store, hash, or display
  secret, private-key, or token values from scanned sources. Ilune's own API and scanner tokens are
  shown once at creation.
- **15 named checks (`high`, `medium`, `low`):** credential expired, credential expiring within 30
  days, long-lived secret (no expiration), stale identity (not used in 90+ days), privileged and
  stale, no owner, owner removed, owner disabled, key not rotated in 90 days, storage account
  without a SAS expiration policy, privileged third-party NHI, key too small, certificate signed
  with a weak algorithm, certificate not set to auto-renew, and private key exportable. Each
  finding cites its check, severity, and triggering records, and resolves only after a complete
  scan of its area.
- **Unknown last use is distinct:** when Ilune cannot tell when an identity was last used, it shows
  **Last use unknown**, or the reason where there is room, and never counts it as stale.
- **Privilege model:** binary `privileged` marker determined per integration from source role and
  permission definitions, with no composite privilege tiers.
- **Ownership:** read from upstream sources (including AI agent sponsors) or assigned in Ilune by
  an Operator from known directory users. Manual assignments are stored separately and audited.
- **Role-based access:** `viewer`, `operator`, and `administrator`. Every API operation declares
  its minimum role (`x-ilune-role`), and the UI hides unauthorized actions. First-time OIDC users
  wait in a pending state until an Administrator grants a role. Because Dex cannot disable local
  accounts cleanly, unwanted local accounts are deleted.
- **Integrations:** the Microsoft Entra ID and Azure integrations work today. Nine additional
  integrations (Akeyless, AWS, CyberArk Conjur, Delinea Secret Server, GitHub, GitLab, Google
  Cloud, HashiCorp Vault, and Kubernetes) are experimental, and releases don't include them.
- **v1 web surfaces:** overview dashboard, NHI list and detail pages, scan coverage and history,
  reports with CSV export, Users, API tokens, and source configuration, plus a per-identity access
  graph (`owners → identity → credentials → permissions and reachable targets`).
- **Never invented:** copy and UI MUST NOT invent risk scores, percentages, letter grades, or a
  `critical` severity level; MUST NOT name or disparage competing NHI or IAM vendors; and MUST NOT
  fabricate customers, logos, testimonials, benchmarks, or release tags that do not exist yet.
- **Out of scope:**
  - Not an active remediation or enforcement tool: scanners and the server never create, rotate,
    revoke, or delete identities, credentials, or roles in target sources.
  - Not a runtime threat-detection, UEBA, or anomaly-scoring engine, and does not track sign-in
    activity by IP address or geolocation.
  - Not a secret-leak scanner for source code, logs, or container images.
  - Not a full IAM policy simulator or multi-hop attack-path analyzer (Ilune computes
    `effective_access` on secret-store entries, not arbitrary transitive cloud exploit paths).

## Brand Commitments

Keep the name **Ilune**, the three-ray mark, the navy and gold palette, and **IBM Plex Sans** and
**IBM Plex Mono** as defined in `DESIGN.md`. Follow `docs/contribute/style.md` for all UI, CLI,
and documentation copy.

## Product Principles

1. **Never overstate certainty.** Visually and textually separate complete reads from `partial`,
   `failed`, `skipped`, and `unverified` data on every count, badge, and detail view. Never show
   an unknown last use as stale.
2. **Every flag is explainable.** Every finding and status states in plain language what it means,
   which records triggered it, and what action resolves it.
3. **Plain language first, exact identifiers second.** Lead with human-readable descriptions, and
   keep check IDs, API field names, and source permission strings accessible beside them.
4. **Attention first, everything reachable.** Default views surface the highest-severity open
   findings and recent changes first, with one-click paths to the identity, its access graph, its
   history, and the scan run that recorded it.
5. **Sensitive by default.** Treat inventory and permission data as privileged security metadata:
   expose, cache, or export nothing beyond what an authorized role explicitly requests.

## Accessibility & Inclusion

Target WCAG 2.2 AA across the web app and documentation. Support full keyboard navigation. Always
express severities, scan outcomes, and verification states (`high`, `medium`, `low`, `partial`,
`failed`, `unverified`, `last use unknown`) in text labels, never by color or icon alone. Honor
`prefers-reduced-motion` and `prefers-color-scheme`.

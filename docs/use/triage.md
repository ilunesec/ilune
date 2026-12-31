# Triage posture and findings

Ilune organizes its web interface around prioritizing risk across all connected sources: surfacing
which non-human identities and stored secrets have open security findings, how they authenticate,
and what changed since the previous scan.

## Review posture on Overview

The **Overview** page (`/`) summarizes inventory health and posture across every registered source,
comparing current totals against counts from 7 days earlier:

- **Summary strip and daily trend:** tracks total present identities, open `high` and `medium`
  findings, privileged identities, and week-over-week deltas as scans run.
- **Open findings and credential health:** groups active findings by check (see
  [Security checks reference](../reference/checks.md)), highlighting expired credentials,
  credentials expiring within 30 days, secrets without expiration dates, storage keys not rotated
  in 90 days, and weak cryptographic keys or certificates.
- **Authentication posture:** classifies identities by how they authenticate (`stored_only`,
  `stored_and_federated`, `federated_only`, `platform_managed`, or `none_recorded`) so teams can
  track migration away from static client secrets toward workload identity federation and managed
  identities.
- **Credential age, ownership, and usage:** breaks down how long active credentials have gone
  without rotation, counts orphaned identities or disabled owners, and separates active identities
  from those unused for 90 or more days.
- **Identities needing attention and top owners:** lists the highest-severity records for immediate
  triage alongside the human owners responsible for the largest number of identities.
- **Recent changes and scan health:** summarizes lifecycle events (`appeared`, `changed`, `absent`,
  `reappeared`) from the past 7 days and flags any late scanners or sources with incomplete scan
  areas.

## Filter the Identities explorer

The **Identities** page (`/identities`) combines non-human identities, resources (such as Azure
storage accounts), and secret-store entries (Key Vault secrets, keys, and certificates) into one
searchable inventory, ordered with the highest-severity open findings first.

Use the controls around the table to narrow the inventory:

1. **Source strip:** select one or more source cards across the top of the page to scope counts and
   rows to specific tenants, subscriptions, or environments, and inspect each source's latest scan
   state at a glance.
2. **Type filter and search:** filter by a specific object kind (such as **App registration**,
   **Service principal**, **Managed identity**, **Agent blueprint**, **Agent identity**,
   **Agent user**, **Storage account**, or **Key Vault certificate**) and search by display name or
   human owner.
3. **Faceted legend:** toggle multi-select filters in the left legend across record type, OCSF
   severity (`high`, `medium`, `low`, or nothing flagged), individual security checks, owner state,
   90-day usage state, record presence (`present` or `absent`), and verification state.

Above the table, Ilune displays a live plain-language summary of active filters and matching record
counts. Every filter updates the browser URL query string so you can bookmark or share filtered
triage views with teammates.

## AI agent discovery and posture

Where an integration supports agentic workloads (such as Microsoft Entra ID), Ilune inventories AI
agent blueprints, agent identities, and agent users alongside traditional service principals:

- Tracks human **sponsors** as ownership relationships (`owned_by`), flagging agents whose sponsors
  were removed (`owner_gone`) or whose sponsor accounts are disabled or deleted (`owner_disabled`).
- Evaluates agent credentials and permissions against the same checks applied to service
  identities, surfacing static secrets without expiration dates, unfederated credentials, and
  privileged directory or cloud roles.

## Honest coverage and unknown states

Ilune never displays unread or unsupported telemetry as healthy, zero, or deleted:

- **Incomplete scan areas (`unverified`):** when a scan area finishes as `partial`, `failed`, or
  `skipped`, Ilune displays a coverage notice naming the affected sources and areas. Existing
  records in those areas remain `present` and carry an `unverified` marker until a subsequent scan
  reads the area completely. Use the **From an area not read completely** filter in the legend to
  audit unverified records directly. The coverage notice also names areas whose removals the
  deletion threshold held back, but their records are not marked `unverified`.
- **Unknown last use (`Last use unknown`):** when Ilune cannot tell when an identity was last used,
  it labels the identity **Last use unknown** in the list and in filters, and never flags it
  `stale` or `privileged_stale`. The identity's page shows **Unknown** under **Last used** with the
  reason, such as the permission to grant (`AuditLog.Read.All`) or a missing Microsoft Entra ID P1
  or P2 license. Pages of stored entries and storage accounts have no **Last used** card. Their last
  line shows the last use if Ilune read it, and otherwise that it is unknown. Ilune does not read it
  from Azure. **No use in window** means that Ilune read the use and found none. If that is not
  enough to call the identity stale, for example because it is new, the **Last use unknown** filter
  includes it too.
- **Numbers that may be short (`At least`):** when an area that holds roles or permissions was not
  read, the identity's page shows **At least** before the number, and **Unknown** instead of zero.
  Its number of credentials reads the same way while the identity is unverified.
  A person's page does the same with what they own, and says when there may be more access than it
  shows.
- **Checks not run (`Nothing flagged, some checks not run`):** an identity without findings reads
  this way when Ilune lacked the data for a check, such as whether it was used in the last 90 days
  or whether an owner's account is disabled. The **Findings** tab of its page lists each such check
  under **Checks not run**, with the reason and, when there is something to do, what to do, such as
  the permission to grant. A record
  that the last scan did not verify has one line: whether anything changed since the last complete
  scan. In the legend, these records still count as **Nothing flagged**.
- **Unrecorded ownership (`Owner not recorded by the source`):** resources from systems without a
  native owner field (such as Azure Key Vault entries) show **Not recorded** rather than triggering
  false `no_owner` findings, while still allowing Operators to assign an owner in Ilune (see
  [Owners](../concepts/owners.md)).

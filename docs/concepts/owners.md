# Owners

An owner is the person, group, or parent identity accountable for a non-human identity: who
confirms whether the identity is still needed and who rotates or revokes its credentials when they
expire or leak. Ilune ingests ownership from upstream directories, flags orphaned identities and
departed human owners, provides a person-centric blast-radius view, and lets Operators assign
owners in Ilune without modifying target systems.

## Where ownership records come from

Ilune reads ownership directly from target sources rather than guessing owners from naming patterns.
In the current release, [Microsoft Entra ID](../connect/entra.md) emits `owned_by` relationships
for:

- Owners of app registrations and service principals
- Human sponsors of AI agent blueprints, agent identities, and agent users

An owner recorded by a source can be a human user, a directory group, or another non-human identity.
Ilune records more about each human owner when it has extra Microsoft Graph permissions. With
`User.ReadBasic.All`, it records the owner's display name and email address. With `User.Read.All`,
it also records whether the owner's account is `enabled` or `disabled`. A deleted owner leaves the
source's list of owners, and when no recorded owner is left, Ilune reports `owner_gone`. Without
those extra permissions, Ilune still records owner relationships by directory object ID.

Sources that have no native ownership field for an object type (such as Azure storage accounts and
Key Vault entries) show the owner state **Not recorded** and never trigger missing-owner findings.

## Owner states and security checks

For every identity from a scan area that emits ownership relationships, Ilune derives one of five
owner states:

| Owner state | Meaning | Triggered check and severity |
| --- | --- | --- |
| Has an owner | At least one active owner is recorded from the source or assigned in Ilune | None |
| Orphaned: no owner | No owner has ever been recorded from the source and none is assigned in Ilune | `no_owner` (`medium`) |
| Orphaned: owner removed | The source previously listed one or more owners and now lists none | `owner_gone` (`high`) |
| Owner disabled | Every human owner (from the source or assigned in Ilune) has a `disabled` or `deleted` directory account | `owner_disabled` (`high`) |
| Not recorded | The source does not track owners for this record kind, or the record is `absent` | None |

`no_owner` evaluates every identity in an owner-capable area regardless of origin, including
third-party multitenant applications consented in your directory, platform service principals, and
managed identities (which Entra ID does not allow assigning owners to natively). Operators can
assign a local owner in Ilune for managed identities or vendor applications they oversee.

Identities owned exclusively by directory groups or by other service principals do not trigger
`owner_disabled`, because Ilune evaluates account enablement on human user accounts only.

Without `User.Read.All`, a scan cannot read whether an owner's account is enabled, so Ilune cannot
tell which owners are disabled. The overview and the identities list then show **Unknown** or
**At least** for disabled owners. They and the reports name the permission. This changes with the
next scan after you grant it.

## Audit human owners in the People view

Open **Identities** and select the **People** subtab (`/identities/people`) to inspect ownership
from a human perspective across your inventory:

- **Departed owners first:** Ilune sorts people whose directory accounts are `disabled` or `deleted`
  to the top of the table because every identity they own requires reassignment.
- **Sole-owner blast radius:** for each person, the table compares **Owns** (total identities and
  entries they co-own) against **Owns alone** (identities that would become completely orphaned if
  that person left the organization), alongside counts of owned records with `high` or `medium`
  findings and privileged access.
- Select any person's row to open their detail page (`/identities/people/<key>`) and review every
  identity and secret-store entry they own.

## Remediate ownership in the source first

Because Ilune is strictly read-only, the durable fix for an unowned application or service principal
is to assign an owner in the upstream system (such as Microsoft Entra ID). On the next complete
scan of that area, Ilune ingests the new `owned_by` relationship and resolves `no_owner` or
`owner_gone` automatically.

## Assign an owner in Ilune

When an upstream source does not support owners (such as Azure managed identities, storage
accounts, or Key Vault entries) or when you need to record accountability immediately between
scans, an Operator or Administrator can assign an owner in Ilune. The ownership checks
(`no_owner`, `owner_gone`, and `owner_disabled`) cover only kinds whose source records owners:
app registrations, service principals (managed identities included), and AI agent objects from
Microsoft Entra ID. An owner you assign to a storage account or Key Vault entry records who is
accountable, but no check evaluates it.

1. Open the identity, resource, or Key Vault entry from **Identities**.
2. On the **Overview** tab, locate the **Ownership** section and select **Assign an owner** (or
   **Add an owner** if one is already listed).
3. Search by name or email address and select **Assign** next to the person.

To automate owner assignment through the HTTP API, look up known directory users via
`GET /api/v1/people`, then send the person's `key` to `POST /api/v1/objects/<object_id>/owners`
(where `<object_id>` is the object UUID). Remove a manually assigned owner by selecting **Remove**
in the **Ownership** section or calling `DELETE /api/v1/objects/<object_id>/owners?key=<owner_key>`.

Manual owner assignments follow four rules:

- Ilune stores manual assignments separately from scanned records and writes an audit log entry for
  every addition or removal. Upstream source systems are never modified.
- On the kinds those checks cover, manual owners satisfy ownership checks in the same way as
  upstream owners, clearing `no_owner`
  and `owner_gone` while still triggering `owner_disabled` if that person's upstream directory
  account later becomes disabled or deleted.
- Owners ingested from a target source cannot be deleted inside Ilune; remove them in the source
  system instead.
- The owner picker lists active human users that at least one scan has already observed as an owner
  or sponsor in a connected source (excluding current owners of the object and disabled or deleted
  accounts). To assign someone who has never appeared in Ilune, add them as an owner on at least one
  application in the source directory first.

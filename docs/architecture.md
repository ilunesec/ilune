# Architecture

Ilune separates target discovery (`cmd/ilune`) from storage, reconciliation, and analysis
(`cmd/ilune-server`). Both binaries share a layered Go package structure in which each layer depends
only on packages below it.

```mermaid
flowchart TD
    subgraph CLI["Scanner binary (cmd/ilune)"]
        Discovery["internal/discovery<br/>Executes one connector and enforces runtime guards"]
        ScanConfig["internal/scanconfig<br/>Loads ilune.yaml, signs requests, restricts hosts"]
    end

    subgraph Server["Control plane binary (cmd/ilune-server)"]
        APIServer["internal/server & internal/apiserver<br/>OpenAPI HTTP handlers and embedded web UI"]
        Access["internal/access & internal/signin<br/>OIDC, Dex admin, RBAC, tokens, audit log"]
        Ingest["internal/ingest & internal/findings<br/>Stream verification, reconciliation, 15 checks"]
        Store["internal/store<br/>PostgreSQL queries and workspace row-level security"]
    end

    Connectors["connectors/*<br/>Per-platform read-only discovery packages"]
    SDK["sdk<br/>Connector contract, attribute schema, conformance suite"]
    Record["record<br/>NDJSON record types and JSON Schema (v0)"]

    Discovery --> Connectors
    ScanConfig --> SDK
    APIServer --> Access
    APIServer --> Ingest
    Access --> Store
    Ingest --> Store
    Store --> Record
    Ingest --> SDK
    Connectors --> SDK
    SDK --> Record
```

## Runtime overview

```mermaid
flowchart LR
    Config["ilune.yaml + local env/files"] --> Guard["Host-pinned, read-only<br/>HTTP client"]
    Guard -- "GET / HEAD, or a declared read-only POST<br/>(HTTPS only)" --> Targets["Target sources<br/>(Entra ID, Azure, vaults, clouds)"]
    Targets -- "Metadata responses<br/>(secret values dropped)" --> Emitter["Discovery emitter<br/>(.ndjson record stream)"]
    Emitter -- "HTTPS upload + scanner token<br/>(or ilune-server import)" --> Verify["Full-stream spool &<br/>schema verification"]
    Verify --> Reconcile["PostgreSQL store,<br/>reconciliation & checks"]
    Reconcile --> WebAPI["Web UI, REST API,<br/>& CSV reports"]
```

Source credentials remain exclusively on the machine or CI runner executing `ilune`. The control
plane never connects to target sources or stores source credentials. Instead, `internal/scheduler`
inside `ilune-server` opens scan requests when schedules fall due, and persistent scanners (`ilune
run`) pick up those requests on check-in (`POST /api/v1/ping`).

A scanner also tests the sign-in of each source, when `ilune run` starts and in `ilune ping`, and
reports one fixed word for the result. An upload updates it from how the areas of the scan ended. A
test or a scan changes the result only if it proves something. The API returns the latest result on
each source of a scanner.

## The record stream

Every scan writes a newline-delimited JSON (`.ndjson`) stream with four ordered sections:

1. **Header (`header`):** schema version, connector ID and version, scanner runtime version, source
   metadata, and requested area scope.
2. **Data records:** `identity`, `credential`, `secret_entry`, `relationship` (`owned_by`,
   `federated_with`, `has_permission`, `assigned_to`), and `usage` records.
3. **Diagnostics:** per-area `coverage` assertions and structured `warning` records.
4. **Trailer (`trailer`):** total record counts by type, every area's final coverage assertion, and
   the derived run outcome (`complete`, `complete_with_warnings`, `partial`, `failed`, or
   `cancelled`).

The stream schema is published in `record/schema/v0.json`, and automated tests verify that the JSON
Schema and the Go validators in `record/` accept and reject identical inputs.

The control plane stores dates in UTC. If it cannot use a date, such as one in year 0 or year 1, it
stores it as unknown and adds an `unreadable_date` warning to the scan. It leaves out a usage record
with such a last use, so that the last use is unknown.

### Provisional record types and secret-store entries

Human-held credentials (such as personal access tokens), resource-held credentials (such as deploy
keys or storage account keys), and secret-store entries (`secret_entry`) are marked **provisional**
in `v0` while additional secret-manager connectors exercise their fields.

A `secret_entry` records metadata for an item stored in a vault or secret manager (name, parent
`store` resource reference, timestamps, expiration, and enablement state), never its secret payload:

- Every entry carries a normalized `class` (`secret`, `key`, or `certificate`).
- Keys and certificates populate `key_info` (`algorithm`: `rsa`, `ec`, or `symmetric`, plus bit
  `size`, elliptic `curve`, `hardware_backed`, and `exportable`).
- Certificates populate `certificate` (`subject`, `alt_names`, `issuer`, `signature_algorithm`,
  `renewable`, and `auto_renew`).
- Security checks and web UI views read only these normalized fields; provider-specific properties
  remain inside the connector's typed `attributes` map.

### Resolving effective access on secret-store entries

Because each secret store enforces its own inheritance and policy rules, the connector determines
which scopes govern each `secret_entry` while the control plane joins grants across sources:

1. **Connector scope emission:** on each `secret_entry`, the connector emits `access_scopes`
   (ordered from the entry outward, followed by unordered scopes sorted lexicographically, capped
   at 10,000 unique scope keys). On each `has_permission` relationship, the connector lists in
   `access` which entry classes (`secret`, `key`, or `certificate`) that grant can read or use at
   its target scope.
2. **Control-plane join:** `ilune-server` counts a `has_permission` grant toward an entry's
   `effective_access` whenever the grant targets one of the entry's `access_scopes` and includes the
   entry's `class`, without hardcoding provider role names in the server.
3. **Preserving inherited scopes on partial parent reads:** if a connector cannot read parent
   scopes above a store (such as management-group role assignments in Azure), it sets
   `inherited_access_unread=true` on affected entries. During ingestion, `ilune-server` retains
   parent scopes known from the entry's previous stored record in `earlier_access_scopes` (keeping
   the combined scope count within 10,000), marks grants reaching the entry via those retained
   scopes with `earlier_read=true`, and surfaces an unread-inheritance notice in the API and web UI.

## Coverage and fan-out reconciliation

Each connector partitions a source into **areas** (`unit` in the Go code and NDJSON schema), where
each area represents records fetched together under one permission set (such as `applications` or
`sign_in_activity`).

Every requested area in a stream receives exactly one coverage assertion: `complete`, `partial`,
`failed`, or `skipped`. If a connector omits an assertion for a requested area, the discovery
runtime records it as `failed`. Ilune never infers completeness, and `record.DeriveOutcome` is the
sole function that computes a run's overall outcome from its area assertions.

### Dynamic fan-out areas and instance retirement

Multi-container platforms (such as Azure tenants with many subscriptions and Key Vaults) declare
**fan-out area kinds** requested in the header with a wildcard suffix (such as
`role_assignments/*` or `secrets/*`). During a scan, a discovery area lists the live containers and
announces each concrete area instance (such as `role_assignments/<subscription_id>`) before
emitting records into it. Refused subscriptions or vaults therefore appear as individual `skipped`
or `partial` instances in the trailer without blocking sibling instances.

When a `complete` discovery scan no longer lists a previously seen fan-out instance, Ilune
reconciles the unseen instance according to whether the connector can distinguish deletion from lost
access:

| Scenario | Area retirement in `/health` | Effect on stored records | Upload response field |
| --- | --- | --- | --- |
| Discovery not `complete`, kind requested whole (`/*`) | Not retired; shown as not read in that run (`skipped`, reason `not_listed`) | Kept `present` as last seen | Listed in `coverage` as `skipped` |
| Discovery `complete` but run `failed` or `cancelled`, or kind not requested whole | Not retired | Kept `present` as last seen | None, except that a `cancelled` run reports them as unseen |
| Unseen instance of a standard fan-out kind (deleted container and lost access look identical, such as an Azure subscription) | Retired from active coverage until seen again | Kept `present` as last seen | Reported as unseen |
| Unseen instance of a kind declared `AbsentWhenUnlisted` in `sdk.UnitKind` (such as an Azure Key Vault inside a subscription Ilune still lists with `Reader`) | Retired from active coverage | Marked `absent` and open findings resolved (unless a parent subscription without `AbsentWhenUnlisted` also left visibility) | `unseen_absent` |
| Retirement would remove 100% of a kind's instances, or at least 20 instances and over 25% of the kind | Held back (`held_units` in `/health`; source marked incomplete) | Kept `present` until an Operator overrides `--override-deletion-threshold` or a subsequent scan lists them | `unseen_held` |

The same deletion-threshold rule (100% of records, or at least 20 records and more than 25% of an
area) also holds back record-level `absent` reconciliation within any single complete area.

## Runtime and ingestion guarantees

Both the scanner runtime (`internal/discovery`) and server ingestion (`internal/ingest`) enforce
identical structural and security invariants before any record enters PostgreSQL:

- Every emitted record must belong to an area inside the requested scan scope, match a record type
  (and relationship kind) declared by that area, use an allowlisted connector namespace, keep keys
  within 2,048 bytes, and bound upstream string lengths and list attributes (at most 10,000 items).
- Both sides validate connector attributes through `sdk.Metadata.CheckAttributes`, ensuring a
  hand-edited `.ndjson` file cannot inject undeclared attributes or out-of-scope records.
- `internal/ingest` spools each upload to a temporary file under `TMPDIR` (`/tmp` by default, capped
  at 1 GiB per upload) and verifies every line from header to trailer before opening a database
  write batch. A stream that fails verification changes no inventory record. If its header was
  accepted, its run is recorded as `failed`.
- To bound disk and memory usage (`4 GiB` maximum spool space), `ilune-server` verifies at most 4
  uploads concurrently, allows at most 16 concurrent connections waiting on their initial header
  (30-second header deadline), caps each caller token at 2 simultaneous uploads, aborts uploads
  stalled for 1 minute, and commits verified records in bounded batches of at most 1,000 rows.

## Credentials and guarded transport

Connectors never read credential files, environment variables, or OAuth tokens directly. Instead,
`internal/scanconfig` hands each connector a pre-configured HTTP client, and `internal/discovery`
wraps it in a read-only guard. Together they enforce four rules on every request:

1. Rejects any target hostname (including HTTP redirect targets) not matched by the source entry's
   `hosts` allowlist.
2. Rejects plain `http://` URLs.
3. Rejects any HTTP method other than `GET` or `HEAD`, and refuses a short list of addresses whose
   `GET` response contains a credential. Only that address and anything below it is refused, never
   the resource it belongs to. For example, a connector can read a Cosmos DB account, which
   includes the dates its keys were generated, but not the account's `readonlykeys`, which returns
   the keys themselves. The read-only guard allows a `POST` only when the connector declares it with
   a rationale: a path suffix in `sdk.Metadata.ReadOnlyPosts` (such as Vault AppRole accessor
   metadata lookups) or an `X-Amz-Target` operation in `sdk.Metadata.ReadOnlyTargets` (such as
   `secretsmanager.ListSecrets` for AWS).
4. Signs allowed requests through a compiled-in authentication method plugin (`azure`, `vault`,
   `aws_default`, `google_default`, `github_app`, `bearer`, and others). Each plugin mutates the
   outbound `http.Request` directly so header-token auth and request-signature schemes such as AWS
   SigV4 share one guarded transport.

Before making any network call, `internal/scanconfig` verifies that the source entry's
`credential.type` belongs to an authentication method declared in the connector's
`sdk.Metadata.SignIn`.

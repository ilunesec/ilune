# HTTP API reference

The Ilune control plane (`ilune-server`) exposes a JSON HTTP API under `/api/v1` and serves its full
OpenAPI 3.0.3 contract at `GET /api/v1/openapi.yaml` (generated from `api/openapi.yaml` in the
repository). Both the Go server handlers and the TypeScript web client types are generated directly
from this specification.

## Probes and OpenAPI specification

Three unauthenticated endpoints support container orchestration and client discovery:

| Endpoint | Response | Purpose |
| --- | --- | --- |
| `GET /healthz` | `200 ok` | Process liveness probe |
| `GET /readyz` | `200 ready` or `503 database unavailable` | Database readiness probe (2-second query timeout) |
| `GET /api/v1/openapi.yaml` | OpenAPI 3.0.3 YAML | Complete machine-readable request, response, and role schema |

## Authentication and authorization

Every operation under `/api/v1` (except `/api/v1/openapi.yaml`) requires a bearer token in the
`Authorization` header:

```sh
curl -s -H "Authorization: Bearer $ILUNE_TOKEN" http://127.0.0.1:8080/api/v1/health | jq
```

`ilune-server` accepts three kinds of bearer tokens:

1. **OIDC user tokens:** issued by the bundled Dex service (or an external `ILUNE_OIDC_ISSUER`) to
   an interactive user session. Required for self-service `/api/v1/me/*` routes, `/bootstrap/claim`,
   creating API tokens, and registering or rotating scanners.
2. **Role-scoped API tokens:** created by an Operator or Administrator under `POST /api/v1/tokens`
   (or **Your settings** in the web interface) with a fixed role (`viewer`, `operator`, or
   `administrator`) up to the creator's own role and a maximum lifetime of 90 days.
3. **Source-scoped scanner tokens:** issued per scanner (`POST /api/v1/scanners` and
   `POST /api/v1/scanners/{id}/token`), restricted strictly to `POST /api/v1/ping`, listing the
   scanner's assigned sources (`GET /api/v1/sources`), and uploading scan streams to those sources
   (`POST /api/v1/sources/{id}/uploads`).

Each operation in `openapi.yaml` declares its minimum required role in `x-ilune-role`:

- `signed-in`: any authenticated user (including pending users without a role, for `GET /api/v1/me`
  and `POST /api/v1/bootstrap/claim`)
- `viewer`: read-only access to inventory, identities, people, findings, reports, runs, and health
- `operator`: managing sources, schedules, scanners, scan requests, stream uploads, and manual
  owner assignments
- `administrator`: managing users, roles, local accounts, sign-in providers, source purging, all
  API tokens, and the audit log

## Endpoint groups

All paths below are relative to `/api/v1`:

| Group | Endpoints | Minimum role | Purpose |
| --- | --- | --- | --- |
| Self-service and bootstrap | `GET/PATCH /me`, `POST /me/password`, `POST /me/mfa-reset`, `POST /bootstrap/claim` | `signed-in` | Inspect current user session, manage own local password or TOTP device, or claim initial Administrator access |
| Users and roles | `GET/POST/DELETE /users`, `PUT/DELETE /users/role`, `POST /users/password`, `POST /users/mfa-reset`, `POST /users/disable` | `administrator` | List users, create or remove local Dex accounts, grant or revoke roles, and reset local credentials |
| Sign-in providers | `GET/POST /sign-in/providers`, `PUT/DELETE /sign-in/providers/{id}` | `administrator` | Configure external OIDC, Entra ID, Google Workspace, GitHub, and Okta providers in Dex |
| API tokens and audit | `GET /tokens` (`viewer`), `POST /tokens` (`operator`), `DELETE /tokens/{id}` (`viewer` for own, `administrator` for any), `GET /audit` (`administrator`) | `viewer` to `administrator` | Create, list, and revoke API tokens, and query the security audit log |
| Integrations and sources | `GET /integrations`, `GET /sources` (`viewer` or scanner), `POST /sources`, `GET/PUT /sources/{id}`, `DELETE /sources/{id}` (`administrator`), `GET /sources/{id}/scanner-entry`, `PUT /sources/{id}/schedule`, `POST /sources/{id}/purge` (`administrator`) | `viewer` to `administrator` | Inspect supported integrations, register sources, configure scan schedules, generate `ilune.yaml` snippets, or permanently purge deleted sources |
| Scanners, scans, and uploads | `GET/POST /scanners`, `GET/PUT/DELETE /scanners/{id}`, `POST /scanners/{id}/token`, `POST /scanners/{id}/scans`, `POST /ping`, `POST /sources/{id}/scans`, `POST /sources/{id}/uploads`, `GET /runs`, `GET /runs/{id}`, `POST /scan-requests/{id}/cancel` | `viewer`, `operator`, or scanner | Register scanners, check in (`ilune ping`), queue or cancel scan requests, upload NDJSON streams, and inspect run coverage and warnings |
| Inventory and ownership | `GET /identities`, `GET /identities/facets`, `GET /identities/summary`, `GET /identities/breakdown`, `GET /identities/daily-counts`, `GET /identities/{id}`, `GET /objects/{id}`, `GET /objects/{id}/history`, `GET /records`, `GET /people`, `GET/POST/DELETE /objects/{id}/owners` | `viewer` (`operator` to edit owners) | Query filtered identities, secret-store entries, facet counts, daily posture trends, relationship graphs, object change timelines, human owner blast radius, and manual owner assignments |
| Findings, reports, and events | `GET /findings`, `GET /findings/summary`, `GET /reports`, `GET /reports/{name}`, `GET /reports/{name}/download`, `GET /events` | `viewer` | Query open or resolved findings, view pre-built audit report tables, export neutralized CSV reports, and list workspace change events |
| System health | `GET /health` | `viewer` | Inspect build version, PostgreSQL pool metrics, schema version, scheduler heartbeat, expiring API tokens, and per-source coverage health |

## Pagination, errors, and timeouts

- **Opaque cursor pagination (`after` / `next_after`):** `/identities`, `/findings`, and `/runs`
  (`limit` default `100`, max `500`), plus `/records` (`limit` default `100`, max `1000`), accept
  `limit` and an opaque `after` cursor. Pass the previous response's `next_after` string as `after`
  (preserving `sort` and `order` on `/identities`) until `next_after` is omitted.
- **ID cursor pagination (`before_id` / `next_before_id`):** `/events` and `/audit` return entries
  newest first (`limit` default `100`, max `500`). Pass the previous response's `next_before_id`
  integer as `before_id` to walk backward through older entries until `next_before_id` is omitted.
- **Bounded single-page lists:** `/users` and `/people` accept `limit` (default `100`, max `500`)
  with no continuation cursor, and `/objects/{id}/history` takes no paging parameters and returns
  at most `100` content versions newest first. Smaller administrative lists (`/sources`,
  `/scanners`, `/tokens`, `/integrations`, and `/reports`) return all entries in a single response.
- **Unknown fields:** a request with a JSON body is refused with `400` if it has a field that the
  API contract does not list. The `detail` names the field, never its value.
- **Problem details (RFC 9457):** error responses return `application/problem+json` bodies with
  `status`, `title`, and a human-readable `detail` field explaining why the request failed.
  When `POST /api/v1/sources` refuses a source for its name or settings, `errors` also lists each
  problem with its `field`: `name` or a setting. A conflict adds the other `source`, unless that
  source was added at the same moment.
- **Timeouts and upload limits:** interactive API queries enforce a 1-minute SQL statement limit
  and a 90-second transaction limit (returning HTTP `503` if exceeded). Stream uploads to
  `POST /api/v1/sources/{id}/uploads` accept up to 1 GiB of NDJSON per run, allow up to 4 concurrent
  verifications (returning HTTP `503` when busy), cut off stalled uploads after 1 minute without
  bytes, and enforce a 30-minute total request deadline.

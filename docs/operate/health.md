# Check health

`ilune-server` exposes unauthenticated probes for container orchestrators and load balancers, an
authenticated `/api/v1/health` summary for operators, and structured JSON container logs.

## Probe liveness and readiness

Two HTTP endpoints respond without authentication:

| Endpoint | HTTP response | Meaning |
| --- | --- | --- |
| `GET /healthz` | `200 ok` | The `ilune-server` process is running |
| `GET /readyz` | `200 ready` or `503 database unavailable` | PostgreSQL responded to a health query within 2 seconds |

```sh
curl http://127.0.0.1:8080/readyz
```

Because the minimal `ilune-server` container image excludes a shell and `curl`, Docker's container
health check invokes `ilune-server healthcheck` (which queries `/readyz` and exits `0` or `1`). Run
`docker compose -f deploy/compose.yaml ps` to verify that all services report `healthy`.

## Inspect the authenticated health report

Every Ilune role (`viewer`, `operator`, and `administrator`) can query `GET /api/v1/health`. The web
interface surfaces database and scheduler status under **Scanner & Sources** > **Scanners** and
per-source coverage health on each source's detail page.

Query the full JSON report with an API token in `$token` (see
[Manage users and access](accounts.md#give-others-access)):

```sh
curl -s http://127.0.0.1:8080/api/v1/health -H "Authorization: Bearer $token" | jq .
```

```json
{
  "api_tokens": { "expired_in_use": 0, "expiring": 0 },
  "build": {
    "commit": "1a2b3c4d5e6f7a8b9c0d1e2f3a4b5c6d7e8f9a0b",
    "commit_date": "2026-11-21T17:42:53Z",
    "version": "0.1.0-4-g1a2b3c4"
  },
  "database": {
    "connections_in_use": 1,
    "connections_max": 16,
    "reachable": true,
    "schema_version": 35,
    "size_bytes": 9615039
  },
  "scheduler": { "last_heartbeat_at": "2026-11-21T15:23:32.557052Z", "state": "running" },
  "sources": []
}
```

| Field | Operational check |
| --- | --- |
| `build.version` | Running server build. `dev` with an empty `commit` indicates an image built without Git version variables (see [Upgrade](upgrade.md#name-the-version)) |
| `database.reachable` | `false` means `ilune-server` cannot query PostgreSQL. Check the `postgres` container and server logs |
| `database.schema_version` | Highest applied database migration number |
| `database.connections_in_use` | Sustained values near `connections_max` indicate connection pool contention (see [Configure the deployment](configure.md#change-the-connection-pool)) |
| `scheduler.state` | `running`, `not_responding`, or `never_started` (see [Monitor the scheduler](#monitor-the-scheduler)) |
| `api_tokens.expiring` | Count of API and scanner tokens expiring within 30 days (including replaced scanner tokens during their 24-hour grace window). Rotate tokens as shown in [Rotate secrets](secrets.md) |
| `api_tokens.expired_in_use` | Count of expired tokens presented by callers in the past 30 days (named individually in the audit log) |
| `sources[].latest_run` | Outcome and timestamps of the source's most recent run |
| `sources[].problem` | Failure reason from the latest run's last attempt |
| `sources[].units_not_complete` | Areas not `complete` in the latest run, with reasons |
| `sources[].held_units` | Areas held back by the deletion threshold (see [Investigate a scan](scans.md#apply-a-held-reconciliation)) |

If all database pool connections are busy when `/api/v1/health` is requested, `ilune-server` returns
HTTP `503` rather than falsely reporting `database.reachable: false`.

## Read container logs

Services log to standard output under Docker Compose. `ilune-server` emits structured JSON log lines
for runtime events (startup configuration errors and panics write plain text):

```sh
docker compose -f deploy/compose.yaml logs --since 1h ilune-server
docker compose -f deploy/compose.yaml logs --no-log-prefix ilune-server \
  | jq -cR 'fromjson? | select(.level == "ERROR" or .level == "WARN")'
```

Inspect the persistent scanner and OIDC service logs with `logs ilune-scanner` and `logs dex`.

By default, `deploy/compose.yaml` retains up to three 10 MB log files per container, and re-creating
a container clears its local Docker log buffer. Configure a Docker logging driver in a Compose
override file to forward logs to centralized storage for long-term retention. `ilune-server` never
writes bootstrap tokens, passwords, API tokens, or source credentials to logs.

## Monitor the scheduler

The background scheduler inside `ilune-server` checks for due source schedules once per minute,
opens scan requests for assigned active scanners, and writes a database heartbeat every 20 seconds:

| `scheduler.state` | Meaning | Action |
| --- | --- | --- |
| `running` | Heartbeat recorded within the past 60 seconds | None |
| `not_responding` | No heartbeat for over 60 seconds, pausing scheduled scans | Verify `ilune-server` is running and inspect logs for `scheduler` errors |
| `never_started` | No `ilune-server` instance has initialized the scheduler on this database | Start `ilune-server` |

Only one `ilune-server` process holds the scheduler lock at a time. Any standby instance sharing the
database logs `another control plane runs the scheduler` and takes over automatically if the active
instance stops.

A source is due for a scheduled scan one interval after the later of these:

- its last scheduled request
- the start of its last scan that was complete or partial, however it was started

A failed or cancelled scan does not count. A source with neither a request nor a scan is due at
once. So while a pipeline scans a source more often than its interval, the scheduler does not need to
ask for a scan.

The scan that answers a scheduled request counts from the request, so that a long scan does not move
the next request later. If that scan started an interval or more after the request, for example
because the scanner was offline, it counts from its start.

If a source is due while an earlier scan request or upload is still in progress, the scheduler does
not open a second request. It logs `scan.scheduled` (`denied`) in the audit log once per interval and
checks the source again every minute.

## Follow a requested scan

The source and scanner pages show what Ilune knows about a pending request:

- **Waiting for `<scanner>`**: the scanner has not picked up the request.
- **`<scanner>` is working on it**: the scanner picked it up and has been in contact within the last
  2 minutes. The scan might still wait behind the scanner's other scans.
- **`<scanner>` picked it up, but has not been in contact since `<time>`**: Ilune does not know
  whether the scan is still running. Check the scanner's output.

`ilune run` checks in every 30 seconds while it scans. An older `ilune` does not, so during a long
scan its requests show the last message even though the scan might still be running.

## Cancel a stuck scan request or abandoned upload

A source blocks new scan requests while an existing request is open or an upload run remains
unfinished:

- Open scan requests: Ilune creates one request per assigned scanner and closes all sibling requests
  once any scanner uploads the source (or marks a request `failed` after three check-in responses
  without an upload). If a scanner was stopped offline, cancel the open request on the source's
  page in **Scanner & Sources** by selecting **Cancel**, or call the API with `<request_id>` from
  `GET /api/v1/scanners`:

    ```sh
    curl -X POST http://127.0.0.1:8080/api/v1/scan-requests/<request_id>/cancel \
      -H "Authorization: Bearer $token"
    ```

- Abandoned upload runs: active uploads commit batches every few seconds and finish within 30
  minutes. Any run that commits zero batches for 1 hour is treated as abandoned and automatically
  marked `failed` (`abandoned: nothing was stored for 1h0m0s`) the next time a scan request,
  upload, or source deletion checks the source. Requesting a new scan after 1 hour closes the
  abandoned run immediately.

# Configure the deployment

You can customize Ilune's listening ports, external browser URLs, reverse proxy headers, and
PostgreSQL memory allocation through `deploy/.env` and Docker Compose override files.

## Change the address or ports

By default, `deploy/compose.yaml` binds all published ports to `127.0.0.1` on the host running
Docker. Configure the following variables in `deploy/.env` to change host ports or external browser
URLs:

| Variable | Default | Description |
| --- | --- | --- |
| `ILUNE_WEB_PORT` | `8080` | Host port mapped to `ilune-server` (serves the web interface and HTTP API) |
| `ILUNE_DEX_PORT` | `15556` | Host port mapped to the bundled Dex OpenID Connect service |
| `POSTGRES_PORT` | `5432` | Development only: host port that `deploy/compose.dev.yaml` maps to PostgreSQL |
| `ILUNE_WEB_URL` | `http://localhost:<ILUNE_WEB_PORT>` | External URL where users open Ilune in a browser and where Dex redirects after sign-in |
| `ILUNE_DEX_URL` | `http://localhost:<ILUNE_DEX_PORT>` | External base URL for Dex (Dex's OIDC issuer URL is `<ILUNE_DEX_URL>/dex`) |
| `COMPOSE_PROJECT_NAME` | `ilune` | Docker Compose project prefix for container and volume names |

Format `ILUNE_WEB_URL` and `ILUNE_DEX_URL` in lowercase as `<scheme>://<host>` (including `:<port>`
only when non-default for `http` or `https`), with no URL path and no trailing slash, such as
`https://ilune.example.com` or `http://localhost:9080`. Write literal IPv4 addresses in dotted
decimal (`127.0.0.1`). The only IPv6 address Dex accepts is `[::1]`, in brackets. Dex refuses
other formats at startup.

Open the web interface at the exact origin configured in `ILUNE_WEB_URL`. Dex restricts browser
requests to that origin, so visiting `http://127.0.0.1:8080` when `ILUNE_WEB_URL` is
`http://localhost:8080` fails during sign-in. Keep `localhost` rather than `127.0.0.1` for local
`http` testing if you configure Microsoft Entra ID sign-in, because Entra accepts plain `http`
redirect URIs only on `localhost`.

### Run a second stack on the same host

To run an isolated test stack alongside your primary deployment, set a distinct project name and
port range in the second checkout's `deploy/.env`:

```sh
printf '\nCOMPOSE_PROJECT_NAME=ilune-test\nILUNE_WEB_PORT=9080\nILUNE_DEX_PORT=9556\n' \
  >> deploy/.env
docker compose -f deploy/compose.yaml up -d --remove-orphans --wait
```

Changing `COMPOSE_PROJECT_NAME` creates separate containers and empty volumes while leaving any
previous project's volumes intact. To stop an older stack and free its host ports without deleting
its volumes, pass `-p`:

```sh
docker compose -p ilune -f deploy/compose.yaml down
```

### Recover after changing `ILUNE_DEX_URL`

Ilune identifies users by the pair `(issuer, subject)`. If you change `ILUNE_DEX_URL` (or change
`ILUNE_DEX_PORT` when `ILUNE_DEX_URL` is unset) after bootstrapping your deployment, Dex's issuer
URL changes. Existing users then sign in as new pending accounts with no role, and external sign-in
providers fail until their callback URLs are updated.

To recover access after an issuer URL change:

1. Sign in once with a local account (if you do not have one, create one with
   `ilune-server create-account`, as shown in
   [Install](../get-started/install.md#2-become-the-administrator)).
2. Restore your `administrator` role from the server container with `ilune-server recover-admin`, as
   shown in [Manage users and access](accounts.md#recover-from-the-control-planes-container).
3. Open **User management** > **Sign-in**. Any external provider saved under the old Dex URL
   displays a notice with the updated [redirect URI](../sign-in/index.md#the-redirect-uri).
   Register the new redirect URI with your identity provider, then select **Edit** and
   **Save changes** on that row so Dex reloads it and clears the notice.
4. Re-grant roles to your other users under **User management** > **Users**.

## Run behind a reverse proxy

Because `deploy/compose.yaml` binds container ports to `127.0.0.1`, serving Ilune to other hosts or
over IPv6 (`[::1]`) requires an HTTPS reverse proxy in front of `ilune-server` and Dex:

1. End TLS at your reverse proxy and forward traffic for `ILUNE_WEB_URL` to
   `127.0.0.1:<ILUNE_WEB_PORT>` and traffic for `ILUNE_DEX_URL` (or the `/dex` path if sharing one
   hostname, such as `https://ilune.example.com` and `ILUNE_DEX_URL=https://ilune.example.com`) to
   `127.0.0.1:<ILUNE_DEX_PORT>`.
2. Set `ILUNE_TRUSTED_PROXIES` on `ilune-server` (via a Compose override file) to a comma-separated
   list of the addresses or CIDR ranges your reverse proxy connects from, as `ilune-server` sees
   them. Ilune then records the client IP from `X-Forwarded-For` for each upload rather than the
   proxy address. Docker can translate the source address of a connection to a published port, so
   this address is not always `127.0.0.1`, even when the proxy runs on the Docker host. To find it,
   upload a scan through the proxy before setting the variable. Then open the run from
   **Scanner & Sources** > **History** and read **IP address** under **Seen by Ilune**.

## Size the database

Ilune's default Compose configuration allocates 2 GB of RAM and 1 CPU to PostgreSQL and 1 GB of RAM
and 1 CPU to `ilune-server`.

The tables below show 95th-percentile query latencies and upload durations measured with
`tools/loadtest` on a 4-core laptop under Compose's default CPU limits, using one synthetic
Microsoft Entra ID source with 10 related records (credentials, grants, owners, and usage) per
identity across 29 UI list queries. Because list views span all sources, size PostgreSQL for your
combined identity count across all connected sources (see [Load test](../contribute/load-test.md)
to benchmark your own hardware).

| Total identities | PostgreSQL memory | List queries exceeding 1 second (p95) |
| --- | --- | --- |
| 5,000 (55,000 records) | 1 GB or 2 GB | None (occasional 1.2 s on the stale and orphaned report) |
| 20,000 (220,000 records) | 2 GB (default) | Identity summary (1.1 s), privileged report (1.5 to 2.2 s), and occasionally 500-row pages (1.2 s) |
| 20,000 (220,000 records) | 1 GB | Seven queries up to 2.4 s (privileged filter, facets, summary, 500-row page, privileged grants, and reports) |
| 100,000 (1,100,000 records) | 1 GB | Most list queries (3 to 30 s); privileged filter and stale and orphaned report time out |

| Records in scan | First upload duration | Subsequent upload duration |
| --- | --- | --- |
| 55,000 (5,000 identities) | 2 to 3 minutes | 0.5 to 1.5 minutes |
| 220,000 (20,000 identities) | 8 minutes | 1.5 to 2 minutes |
| 1,100,000 (100,000 identities) | 15 minutes | 11 minutes |

For inventories exceeding 20,000 identities, increase PostgreSQL's memory settings in
`deploy/.env`, then re-create `postgres` and restart dependent services:

| Total identities | `POSTGRES_MEMORY` | `POSTGRES_SHARED_BUFFERS` | `POSTGRES_WORK_MEM` | `POSTGRES_SHM_SIZE` |
| --- | --- | --- | --- | --- |
| Up to 20,000 | `2g` (default) | `512MB` (default) | `32MB` (default) | `256m` (default) |
| Above 20,000 | `4g` | `1GB` | `64MB` | `512m` |

```sh
docker compose -f deploy/compose.yaml up -d postgres
docker compose -f deploy/compose.yaml restart ilune-server dex
```

At 100,000 identities on a 1-CPU container limit, raising PostgreSQL memory to 4 GB reduces the
main identity list query from roughly 10 seconds to 4 to 7 seconds. The effect of more CPU cores
has not been measured.

## Change the connection pool

`ilune-server` opens up to 16 PostgreSQL connections by default, leaving headroom for Dex and
`ilune-server import` within PostgreSQL's default `max_connections` limit of 100. To raise the pool
size when `database.connections_in_use` in `GET /api/v1/health` stays near `connections_max`, append
`pool_max_conns` in a custom Compose override file (passed with a second `-f` flag):

```yaml
services:
  ilune-server:
    environment:
      ILUNE_DATABASE_URL: "postgres://ilune:${ILUNE_DB_PASSWORD}@postgres:5432/ilune?sslmode=disable&pool_max_conns=24"
```

`ilune-server` bounds interactive API statements to 1 minute and transactions to 90 seconds,
returning HTTP `503` if exceeded. Stream ingestion, background scheduling, schema migrations, and
`ilune-server import` run without statement timeouts because large uploads take several minutes. Do
not set a role-wide `statement_timeout` on the `ilune` PostgreSQL role.

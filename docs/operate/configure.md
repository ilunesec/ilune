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
over IPv6 (`[::1]`) requires an HTTPS reverse proxy in front of `ilune-server` and Dex. These steps
use Nginx on the Docker host, with one host name for both.

1. Set both addresses in `deploy/.env`, then re-create the services. On an install that people
   already use, read [Recover after changing `ILUNE_DEX_URL`](#recover-after-changing-ilune_dex_url)
   first.

    ```sh
    printf '\nILUNE_WEB_URL=https://ilune.example.com\nILUNE_DEX_URL=https://ilune.example.com\n' \
      >> deploy/.env
    docker compose -f deploy/compose.yaml up -d --wait
    ```

2. Save this file as `/etc/nginx/conf.d/ilune.conf`. Replace the host name and the certificate
   paths, and the ports if you changed `ILUNE_WEB_PORT` or `ILUNE_DEX_PORT`. Then run
   `nginx -t` and reload Nginx.

    ```nginx
    # Only POST requests are counted, because they carry the guesses. An empty key is not limited.
    map $request_method $ilune_attempt {
        POST    $binary_remote_addr;
        default "";
    }
    limit_req_zone $binary_remote_addr zone=ilune_api:10m      rate=20r/s;
    limit_req_zone $binary_remote_addr zone=ilune_sign_in:10m  rate=1r/s;
    limit_req_zone $ilune_attempt      zone=ilune_attempts:10m rate=10r/m;

    server {
        listen 80;
        listen [::]:80;
        server_name ilune.example.com;
        return 301 https://$host$request_uri;
    }

    server {
        listen 443 ssl;
        listen [::]:443 ssl;
        server_name ilune.example.com;

        ssl_certificate     /etc/nginx/tls/fullchain.pem;
        ssl_certificate_key /etc/nginx/tls/privkey.pem;

        add_header Strict-Transport-Security "max-age=31536000" always;

        proxy_http_version 1.1;
        proxy_set_header Host            $host;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        limit_req_status 429;

        # The web interface.
        location / {
            proxy_pass http://127.0.0.1:8080;
        }

        location /api/v1/ {
            limit_req zone=ilune_api burst=100 nodelay;
            proxy_pass http://127.0.0.1:8080;
        }

        # Scan uploads can be large and slow. Nginx passes them on as they arrive,
        # so Ilune refuses a bad token before the file is received.
        location ~ ^/api/v1/sources/[^/]+/uploads$ {
            limit_req zone=ilune_api burst=100 nodelay;
            client_max_body_size    1g;
            proxy_request_buffering off;
            proxy_send_timeout      31m;
            proxy_read_timeout      31m;
            proxy_pass http://127.0.0.1:8080;
        }

        location /dex/ {
            proxy_pass http://127.0.0.1:15556;
        }

        # Sign-in: /dex/auth, /dex/auth/local/login (password), /dex/mfa/totp
        # (one-time code) and /dex/token.
        location ~ ^/dex/(auth|mfa|token|device) {
            limit_req zone=ilune_sign_in  burst=30 nodelay;
            limit_req zone=ilune_attempts burst=10 nodelay;
            proxy_pass http://127.0.0.1:15556;
        }
    }
    ```

    The `Strict-Transport-Security` header tells browsers to use only HTTPS for this host name for a
    year.

3. Set `ILUNE_TRUSTED_PROXIES` on `ilune-server` to the address Nginx connects from, so that Ilune
   records each client's address and not the proxy's. Docker can translate the source address of a
   connection to a published port, so this is not always `127.0.0.1`. To find it, upload a scan
   through the proxy, open the run from **Scanner & Sources** > **History** and read **IP address**
   under **Seen by Ilune**. Put the address in a file such as `deploy/compose.proxy.yaml`, and add
   `-f deploy/compose.proxy.yaml` to your `docker compose` commands from now on:

    ```yaml
    services:
      ilune-server:
        environment:
          ILUNE_TRUSTED_PROXIES: 172.18.0.1
    ```

With another proxy, do the same: end TLS, forward `/dex` to Dex and everything else to
`ilune-server`, append the client's address to `X-Forwarded-For`, and set the same limits.

### Before you open Ilune to the internet

Use an [external sign-in provider](../sign-in/index.md) with multi-factor authentication, or set
[`ILUNE_REQUIRE_TOTP=true`](accounts.md#require-a-one-time-code) for local accounts. The bundled Dex
does not limit sign-in attempts or lock accounts. The limits in the example slow down the guessing
of passwords and one-time codes, but do not stop it.

Each client address can send 10 sign-in `POST` requests a minute, with 10 more at once. One sign-in
sends up to three. If people who share an address get HTTP `429 Too Many Requests`, raise `rate` or
`burst`.

### Uploads fail with 413 or 504

By default, Nginx refuses a request larger than 1 MB and waits 60 seconds for an answer. Scans are
often larger and can take longer. `ilune` then reports one of these errors:

- `413 Request Entity Too Large`: raise `client_max_body_size`. Ilune accepts up to 1 GiB.
- `504 Gateway Timeout` (`504 Gateway Time-out` in a browser): raise `proxy_read_timeout`. Ilune
  takes up to 30 minutes for an upload. Check the source's run history before you upload again.

The example sets both for the upload path only. If you still see an error, check any load balancer
or other proxy in front of Nginx.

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
| 100,000 (1,100,000 records) | 4 GB | Most identity and people lists (2 to 6 s) and the reports (1.5 to 4.5 s, privileged report up to 10 s); none time out |

| Records in scan | First upload duration | Subsequent upload duration |
| --- | --- | --- |
| 55,000 (5,000 identities) | 2 to 3 minutes | 0.5 to 1.5 minutes |
| 220,000 (20,000 identities) | 8 minutes | 1.5 to 2 minutes |
| 1,100,000 (100,000 identities), 4 GB for PostgreSQL | 12 minutes | 8 minutes |

Ilune stops an upload that takes longer than 30 minutes.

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
main identity list query from roughly 10 seconds to 4 to 6 seconds. The effect of more CPU cores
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

## Use an external PostgreSQL

`ilune-server` can keep the inventory in a PostgreSQL 17 or later server of your own. The bundled
`postgres` service still runs, because Dex uses it.

1. On your server, create the role and its database. The role must not be a superuser or have
   `BYPASSRLS`, and `ilune-server` refuses to start if it is. Give it the password that
   `ILUNE_DB_PASSWORD` has in `deploy/.env`.

    ```sql
    CREATE ROLE ilune LOGIN PASSWORD 'replace-with-the-password';
    CREATE DATABASE ilune OWNER ilune;
    ```

2. Save the certificate of the CA that signed the database server's certificate as
   `deploy/database-ca.pem`. The server's user in the container must be able to read it:
   `chmod 644 deploy/database-ca.pem`.

3. Save this file as `deploy/compose.database.yaml`, with your server's host name. It must be a name
   that the server's certificate lists.

    ```yaml
    services:
      ilune-server:
        environment:
          ILUNE_DATABASE_URL: "postgres://ilune:${ILUNE_DB_PASSWORD}@db.example.com:5432/ilune\
            ?sslmode=verify-full&sslrootcert=/etc/ilune/database-ca.pem"
        volumes:
          - ./database-ca.pem:/etc/ilune/database-ca.pem:ro
    ```

4. Start the stack, and use `compose.database.yaml` in later `docker compose` commands too.
    `compose.build.yaml` builds the images if this host does not have them yet:

    ```sh
    docker compose -f deploy/compose.yaml -f deploy/compose.build.yaml \
      -f deploy/compose.database.yaml up -d --wait
    ```

`sslmode=verify-full` encrypts the connection and checks the server's certificate and host name.
Ilune does not move data from the bundled database, so set this up on a new install, before anyone
signs in. Back up the database on your server too.

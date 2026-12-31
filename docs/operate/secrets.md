# Rotate secrets

Every credential and token in an Ilune deployment can be rotated without losing inventory history.

| Secret | Storage location | Rotation procedure |
| --- | --- | --- |
| PostgreSQL role passwords | `deploy/.env` and PostgreSQL | [Change the database passwords](#change-the-database-passwords) |
| Role-scoped API token | Calling script or automation | [Replace an API token](#replace-an-api-token) |
| Scanner token | Scanner host file or CI secret | [Replace a scanner token](#replace-a-scanner-token) |
| Target source credential | Scanner host (`ilune.yaml` variable or file), never on the control plane | [Replace a source's credential](#replace-a-sources-credential) |
| Initial bootstrap token | Terminal output only (until claimed) | [Issue a new bootstrap token](#issue-a-new-bootstrap-token) |
| Internal mTLS certificates (`ilune-server` ↔ Dex) | `dex-certs` Docker volume | Auto-rotated on Compose startup within 30 days of expiration (or replaced manually if using custom PKI; see [Manage users and access](accounts.md#create-local-accounts)) |
| External sign-in provider client secret | `dex` PostgreSQL database | [Sign-in providers](../sign-in/index.md#the-client-secret) |

## Change the database passwords

PostgreSQL persists the role passwords set when its volume was initialized. Editing `deploy/.env`
alone changes only the passwords that `ilune-server` and Dex send, locking them out of the database.

To rotate `POSTGRES_PASSWORD`, `ILUNE_DB_PASSWORD`, and `DEX_DB_PASSWORD` together:

1. Update the three password values in `deploy/.env` (keep `chmod 600 deploy/.env`).

2. Ensure `postgres` is running, export your image version metadata (see
   [Upgrade](upgrade.md#name-the-version) so `--build` does not stamp `dev`), apply `ALTER ROLE`
   atomically inside a single transaction, and re-create the dependent containers:

    ```sh
    docker compose -f deploy/compose.yaml up -d --wait postgres
    (. deploy/.env; docker compose -f deploy/compose.yaml exec -T postgres \
      psql -U postgres -v ON_ERROR_STOP=1 <<SQL
    SET log_min_error_statement = panic;
    BEGIN;
    ALTER ROLE postgres PASSWORD '$POSTGRES_PASSWORD';
    ALTER ROLE ilune PASSWORD '$ILUNE_DB_PASSWORD';
    ALTER ROLE dex PASSWORD '$DEX_DB_PASSWORD';
    COMMIT;
    SQL
    ) && docker compose -f deploy/compose.yaml -f deploy/compose.build.yaml \
      up -d --build --remove-orphans --wait
    ```

Passing the SQL over standard input keeps passwords out of host process arguments, and
`SET log_min_error_statement = panic` prevents PostgreSQL from logging a failed `ALTER ROLE`
statement containing a password.

## Replace an API token

Role-scoped API tokens expire after at most 90 days. `GET /api/v1/health` reports tokens expiring
within 30 days under `api_tokens.expiring` and expired tokens still being presented under
`api_tokens.expired_in_use`.

Create a replacement token under **Your settings**, update the script or integration that presents
the old token, and select **Revoke** on the old token row (or follow the API commands in
[Scan from a pipeline](../get-started/pipeline.md#replace-the-token)). Administrators can view and
revoke tokens created by any user under **User management** > **Tokens**.

A revoked token stops working at once. If something still presents it, such as a script that you
missed or someone who holds a leaked copy, the audit log shows **Used a revoked token**, at most
once every 5 minutes for each token.

## Replace a scanner token

Scanner tokens also expire after at most 90 days. Signed in to the web interface as an Operator or
Administrator (API tokens cannot rotate scanner tokens):

1. Open **Scanner & Sources** > **Scanners**, select the scanner, and select **Replace token** (or
   call `POST /api/v1/scanners/<scanner_id>/token` with an OIDC session bearer token in `$token`,
   where `<scanner_id>` is the scanner UUID):

    ```sh
    curl -sf -X POST http://127.0.0.1:8080/api/v1/scanners/<scanner_id>/token \
      -H "Authorization: Bearer $token" -H 'Content-Type: application/json' -d '{}' \
      | jq -er .token
    ```

    The previous scanner token continues working for up to 24 hours so in-flight or scheduled scans
    do not fail during rollout.

2. Deploy the new token to the scanner. For a CI/CD pipeline, update the `ILUNE_TOKEN` secret in
   your CI platform. For the persistent `ilune-scanner` service beside the control plane, write the
   new token to `deploy/scanner/token` and re-create the container so it reloads the file:

    ```sh
    docker compose -f deploy/compose.yaml --profile scanner up -d --force-recreate ilune-scanner
    ```

### If a scanner token leaks

Replace the token and stop the old one in the same step. Do not select **Revoke** on the scanner's
only token first: that retires the scanner, and a retired scanner cannot be brought back.

1. In the **Replace token** panel, select **The old token has leaked. Stop it now.** With the API,
   send `{"revoke_earlier_tokens": true}` as the body of the request above. You can do this even if
   someone else created the token.

    All earlier tokens of the scanner stop working at once. A running upload stops, and the scanner
    fails until it has the new token. The scanner and the scans requested of it stay.

2. Put the new token in place, as in step 2 above.

3. Check what the old token was used for:

    - Under **Scanner & Sources** > **History**, open each run that the scanner uploaded since the
      leak, and check where it came from. If a run is not yours, the inventory of that source may be
      wrong: scan it again.
    - Ask an Administrator to check **User management** > **Audit log** for **Uploaded a scan**,
      **Made a request Ilune refused** and **Used a revoked token**. The audit log does not record
      the scanner's check-ins.

## Replace a source's credential

Source credentials live exclusively on scanner hosts (`ilune.yaml`, mounted key files, or scanner
environment variables). Rotate them on each scanner following the integration's zero-downtime
rotation steps:

- [Microsoft Entra ID](../connect/entra.md#replace-the-credential)
- [Azure](../connect/azure.md#replace-the-credential)

For the persistent `ilune-scanner` container, run
`./deploy/scanner/start.sh --replace <name>`, where `<name>` is the variable in `secret_env`. For a
new certificate or key file, run `./deploy/scanner/start.sh deploy/scanner/ilune.yaml` and give the
file's path when asked. Both restart the scanner. Then run `ilune check` to confirm every expected
area remains `sufficient`.

## Issue a new bootstrap token

The bootstrap token is active only before the first Administrator claims access. `ilune-server`
stores only its hash, never logs the token value, invalidates unclaimed tokens on server restart,
and replaces any previous unclaimed token when you issue a new one:

```sh
docker compose -f deploy/compose.yaml exec ilune-server /ilune-server bootstrap-token
```

Once an Administrator exists in Ilune, `ilune-server bootstrap-token` exits with an error directing
new users to request a role from an Administrator.

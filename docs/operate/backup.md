# Back up and restore

Ilune stores all persistent state in PostgreSQL across two databases:

- `ilune`: inventory records, version history, findings, manual owner assignments, user roles, API
  token hashes, and the security audit log
- `dex`: local user password hashes, enrolled TOTP secrets, external sign-in provider configurations
  (including client secrets), and active sign-in sessions

Back up both databases on a regular schedule (for example, nightly via `cron` and `pg_dump`). Ilune
does not run an internal backup scheduler.

## What to back up

| Artifact | Purpose |
| --- | --- |
| `pg_dump` of the `ilune` database | Complete inventory, history, roles, token hashes, and audit trail |
| `pg_dump` of the `dex` database | Local accounts, MFA enrollments, and OIDC sign-in provider settings |
| `deploy/.env` | PostgreSQL role passwords and custom port or URL settings |
| `deploy/scanner/` | Persistent scanner `ilune.yaml`, scanner token, and source credential files (if used) |
| Deployed Git commit SHA | Needed to check out a matching or newer `ilune-server` version during restore (`git rev-parse HEAD`) |

You do not need to back up the `ilune-server-tmp`, `scanner-tmp`, or automatically generated
`dex-certs` Docker volumes (`ilune-server dex-certs` regenerates internal mutual TLS certificates
automatically if the volume is empty, so back up `dex-certs` only if you supplied custom PKI
certificates).

!!! warning "Encrypt database backups at rest"

    The `dex` dump contains password hashes and external sign-in provider client secrets stored in
    cleartext by Dex, and the `ilune` dump contains privileged infrastructure metadata and token
    hashes. Restrict backup permissions (`0600`) and encrypt backup archives at rest.

## Back up the databases

`pg_dump` captures a consistent transactional snapshot of each database online without stopping
`ilune-server`, Dex, or active scanners:

```sh
mkdir -p ~/ilune-backups && chmod 700 ~/ilune-backups
day=$(date +%F)
(umask 077
for db in ilune dex; do
  docker compose -f deploy/compose.yaml exec -T postgres \
    pg_dump -U postgres -d "$db" -Fc > ~/ilune-backups/"$db-$day.tmp" &&
    mv ~/ilune-backups/"$db-$day.tmp" ~/ilune-backups/"$db-$day.dump" || exit 1
done)
```

Writing to a `.tmp` file first and renaming on zero exit status ensures a failed dump never
overwrites an earlier valid `.dump` file. Because `ilune` and `dex` are dumped sequentially moments
apart, run scheduled backups during quiet administrative windows so local account creations do not
straddle the two snapshots.

## Restore the databases

The steps below restore both databases onto either an existing Compose volume or a fresh host with
`deploy/.env` and the matching (or newer) repository commit checked out. Replace `<day>` with the
backup date stamp (such as `2026-11-21`):

1. Stop `ilune-server` and `dex`, and `ilune-scanner` if you run the persistent scanner, so no scan
   uploads a run that is not in the backup:

    ```sh
    docker compose -f deploy/compose.yaml stop ilune-server dex ilune-scanner
    ```

2. Ensure `postgres` is running and initialize roles and databases if restoring onto an empty
   volume:

    ```sh
    docker compose -f deploy/compose.yaml up -d --wait postgres
    docker compose -f deploy/compose.yaml run --rm postgres-setup
    ```

3. Verify that `pg_restore` can read both dump archives before dropping existing databases:

    ```sh
    docker compose -f deploy/compose.yaml exec -T postgres \
      pg_restore --list < ~/ilune-backups/ilune-<day>.dump > /dev/null
    docker compose -f deploy/compose.yaml exec -T postgres \
      pg_restore --list < ~/ilune-backups/dex-<day>.dump > /dev/null
    ```

4. Drop and re-create clean `ilune` and `dex` databases:

    ```sh
    docker compose -f deploy/compose.yaml exec -T postgres \
      psql -U postgres -v ON_ERROR_STOP=1 <<'SQL'
    DROP DATABASE ilune WITH (FORCE);
    CREATE DATABASE ilune OWNER ilune;
    DROP DATABASE dex WITH (FORCE);
    CREATE DATABASE dex OWNER dex;
    SQL
    ```

5. Restore both custom-format dumps:

    ```sh
    docker compose -f deploy/compose.yaml exec -T postgres \
      pg_restore -U postgres -d ilune --exit-on-error < ~/ilune-backups/ilune-<day>.dump
    docker compose -f deploy/compose.yaml exec -T postgres \
      pg_restore -U postgres -d dex --exit-on-error < ~/ilune-backups/dex-<day>.dump
    ```

6. Start the Compose stack. `deploy/compose.build.yaml` builds the images if this host does not
    have them yet. If the commit that you checked out has no `deploy/compose.build.yaml`, leave the
    second `-f` out.

    ```sh
    docker compose -f deploy/compose.yaml -f deploy/compose.build.yaml up -d --wait
    ```

    If you run the persistent scanner, start the stack with its profile instead, or the scanner
    stays stopped:

    ```sh
    docker compose -f deploy/compose.yaml -f deploy/compose.build.yaml \
      --profile scanner up -d --wait
    ```

If you restored onto an existing PostgreSQL volume whose role passwords differ from the restored
`deploy/.env`, synchronize the role passwords as shown in
[Rotate secrets](secrets.md#change-the-database-passwords).

## Verify the restore

Sign in to Ilune, mint a fresh API token if your previous token was created after the backup (see
[Manage users and access](accounts.md#require-a-one-time-code)), and check `schema_version` and
each source's `latest_run` timestamp in `GET /api/v1/health`:

```sh
curl -s http://127.0.0.1:8080/api/v1/health -H "Authorization: Bearer $token" \
  | jq '{database, runs: [.sources[] | {name, latest_run}]}'
```

Test restores periodically on an isolated host to verify backup integrity.

## Limitations

- Scans, manual owner edits, user role grants, and API tokens created after the backup timestamp
  are lost on restore. Subsequent scans bring current inventory state up to date, while intermediate
  change history remains absent.
- Restore dumps into the same Ilune version or a newer version (which migrates the schema forward at
  startup). Older `ilune-server` binaries refuse databases with a newer `schema_version` (see
  [Upgrade](upgrade.md)).
- If you archived `.ndjson` scan files produced after the backup's latest run, you can replay them
  in chronological order (oldest first) with `ilune upload`, because `ilune-server` accepts streams
  newer than the source's latest stored run.

# Upgrade

Until Ilune publishes prebuilt container images and binaries, you upgrade a deployment by pulling a
newer commit of this repository and rebuilding the control plane and scanners from source.

## Upgrade the control plane

1. Back up both the `ilune` and `dex` PostgreSQL databases as shown in
   [Back up and restore](backup.md#back-up-the-databases), because Ilune does not run schema
   migrations backward and rolling back requires restoring a backup.

2. Record your currently deployed commit SHA so you can check it out if you roll back, then pull
   the latest changes:

    ```sh
    git rev-parse HEAD
    git pull
    ```

3. Export the Git version variables (see [Name the version](#name-the-version)) and rebuild the
   Compose services:

    ```sh
    export ILUNE_VERSION="$(git describe --tags --always --dirty)" \
      ILUNE_COMMIT="$(git rev-parse HEAD)" ILUNE_COMMIT_DATE="$(TZ=UTC git log -1 --format=%cd \
      --date=format-local:%Y-%m-%dT%H:%M:%SZ)"
    docker compose -f deploy/compose.yaml -f deploy/compose.build.yaml \
      up -d --build --remove-orphans --wait
    ```

    With `deploy/compose.yaml` alone, Compose starts your previous build, because the image's name
    does not change with your checkout. If you have no build under that name yet, it stops with
    `No such image`.

4. Verify `/readyz` and confirm the updated `build` metadata and `database.schema_version` in the
   health report (with an API token in `$token`, see
   [Manage users and access](accounts.md#require-a-one-time-code)):

    ```sh
    curl http://127.0.0.1:8080/readyz
    curl -s http://127.0.0.1:8080/api/v1/health -H "Authorization: Bearer $token" \
      | jq '{build, schema_version: .database.schema_version}'
    ```

5. If you run the persistent `ilune-scanner` container beside the control plane, rebuild it with the
   same version variables:

    ```sh
    docker compose -f deploy/compose.yaml -f deploy/compose.build.yaml \
      --profile scanner up -d --build ilune-scanner
    ```

6. Rebuild the `ilune` CLI binary on any other hosts or pipelines that scan sources, following
   [Install](../get-started/install.md#3-build-the-ilune-scanner).

## PostgreSQL's port

`deploy/compose.yaml` no longer publishes PostgreSQL on the host, so `POSTGRES_PORT` in
`deploy/.env` has no effect on an install. The commands in these guides connect with
`docker compose exec`, which needs no published port. If another tool on the host connects to the
database, publish the port in a Compose file of your own:

```yaml
services:
  postgres:
    ports:
      - "127.0.0.1:5432:5432"
```

Add it with a second `-f` after `deploy/compose.yaml`, in every command that starts the stack.
Do not use `deploy/compose.dev.yaml` for this, because it adds a user with a public password.

## Name the version

Container builds do not copy `.git` into the build context, so `deploy/compose.build.yaml` stamps
build provenance from three environment variables exported after each `git pull` or `git checkout`:

```sh
export ILUNE_VERSION="$(git describe --tags --always --dirty)" \
  ILUNE_COMMIT="$(git rev-parse HEAD)" ILUNE_COMMIT_DATE="$(TZ=UTC git log -1 --format=%cd \
  --date=format-local:%Y-%m-%dT%H:%M:%SZ)"
```

If these variables are unset, `ilune-server` reports version `dev` with an empty commit hash. Re-run
the `export` command after switching branches or commits so stale shell variables do not stamp an
older commit onto a new build.

Check the running version via `GET /api/v1/health`, in the startup log line (`control plane
starting`), or directly from the binaries:

```sh
docker compose -f deploy/compose.yaml exec ilune-server /ilune-server --version
ilune --version
```

`deploy/compose.yaml` names the images, and `deploy/compose.build.yaml` builds them under those
names. There is no release yet, so each name ends in `0.0.0-build-from-source`, and there is nothing
to download. `--version` shows the commit that an image was built from.

From the first release, `deploy/compose.yaml` names that release, and Compose downloads its images.
A build of your own gets the same name, although it isn't that release, and Compose keeps using it.
To replace it with the published image, download that image and start it:

```sh
docker compose -f deploy/compose.yaml --profile scanner pull
docker compose -f deploy/compose.yaml up -d --wait
docker compose -f deploy/compose.yaml --profile scanner up -d ilune-scanner  # if you run it here
```

## Database migrations

`ilune-server` (and `ilune-server import`) automatically applies pending PostgreSQL migrations at
startup before accepting HTTP requests, and there is no separate `migrate` subcommand. Concurrent
server instances coordinate through a database lock and wait up to 5 minutes for an active
migration to finish.

If a migration fails, `ilune-server` logs the error, exits with a nonzero status, and causes
`docker compose up --wait` to report a startup failure. Inspect recent container logs to diagnose
the failure:

```sh
docker compose -f deploy/compose.yaml logs --since 10m ilune-server
```

## Upgrade scanners alongside the control plane

Upgrade `ilune-server` before or together with your `ilune` scanners:

- Older control planes reject streams containing newer coverage failure fields (such as
  `unreachable` connection causes).
- Older control planes reject the sign-in results that a newer `ilune` reports. `ilune ping` and
  `ilune run` then say to upgrade `ilune-server`, and report everything else.
- Starting with Azure integration version `0.4.0`, Key Vault coverage units are scoped per vault
  (`secrets/<vault_name>`) rather than per subscription, and `ilune-server` migrates existing vault
  records automatically. Upgrade all Azure scanners together so an older scanner does not re-emit
  subscription-scoped vault units.

## Roll back an upgrade

Because database schema migrations are forward-only, older `ilune-server` binaries refuse to start
against a database with a newer `schema_version`. Stop any older `ilune-server` instance before
starting a newer version, and roll back by restoring your pre-upgrade backup:

1. Check out your recorded `<commit>` SHA, export the matching version variables, and rebuild the
   container images:

    ```sh
    git checkout <commit>
    export ILUNE_VERSION="$(git describe --tags --always --dirty)" \
      ILUNE_COMMIT="$(git rev-parse HEAD)" ILUNE_COMMIT_DATE="$(TZ=UTC git log -1 --format=%cd \
      --date=format-local:%Y-%m-%dT%H:%M:%SZ)"
    docker compose -f deploy/compose.yaml -f deploy/compose.build.yaml \
      --profile scanner build
    ```

    If that commit has no `deploy/compose.build.yaml`, leave the second `-f` out.

2. Restore both the `ilune` and `dex` database dumps taken before the upgrade, following
   [Back up and restore](backup.md#restore-the-databases).

Runs, manual owner assignments, user role changes, and API tokens created after the backup are not
preserved across a rollback. Before your next upgrade, return from detached `HEAD` to `main` with
`git switch main` and run `git pull`.

## Limitations

- Container images report `dev` unless `ILUNE_VERSION`, `ILUNE_COMMIT`, and `ILUNE_COMMIT_DATE` are
  exported before you build them.
- Ilune does not connect to external update servers or poll for software updates. Watch the GitHub
  repository for new commits and releases.

# Operate Ilune

This section covers day-to-day administration of a self-hosted Ilune deployment after completing
[Install](../get-started/install.md).

Commands in these guides assume the Docker Compose stack in `deploy/compose.yaml` run from the
repository root. API examples authenticate with a bearer token in `$token`, created under
**Your settings** (see
[Manage users and access](accounts.md#give-others-access)). Placeholders such as `<source_id>`,
`<run_id>`, and `<scanner_id>` refer to UUIDs returned by `GET /api/v1/sources`,
`GET /api/v1/runs`, and `GET /api/v1/scanners`.

| Operational task | Guide |
| --- | --- |
| Customize ports, external URLs, reverse proxies, and PostgreSQL sizing | [Configure the deployment](configure.md) |
| Grant user roles, manage local accounts, require TOTP, or recover admin access | [Manage users and access](accounts.md) |
| Monitor readiness probes, scheduler state, and container logs | [Check health](health.md) |
| Alert on findings, expiring secrets, and failed scans from your own tools | [Watch Ilune with your own monitoring](monitoring.md) |
| Diagnose partial, skipped, failed, or threshold-held scans | [Investigate a scan](scans.md) |
| Rotate database passwords, API tokens, scanner tokens, and source credentials | [Rotate secrets](secrets.md) |
| Back up and restore the `ilune` and `dex` PostgreSQL databases | [Back up and restore](backup.md) |
| Upgrade Ilune, verify migrations, or roll back to a backup | [Upgrade](upgrade.md) |
| Configure external OpenID Connect single sign-on | [Sign-in providers](../sign-in/index.md) |

## Daily health routine

1. Open **Scanner & Sources** > **Scanners** in the web interface to confirm that the scheduler is
   running, PostgreSQL is reachable, and no registered scanner is marked **Late**.
2. Review any source reporting incomplete or held coverage and inspect its latest run (see
   [Investigate a scan](scans.md)).
3. Confirm that your scheduled database backups for both `ilune` and `dex` completed without error
   (see [Back up and restore](backup.md)).

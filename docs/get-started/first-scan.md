# Your first scan

This guide walks through scanning a Microsoft Entra ID tenant, uploading the resulting record
stream to the control plane, and inspecting discovered non-human identities and findings in Ilune.
Every integration follows the same workflow; see [Connect a source](../connect/index.md) for other
target systems.

## What you need

- A running Ilune control plane and an Administrator or Operator account, as set up in
  [Install](install.md)
- The `ilune` CLI binary on your `PATH`
- Access to configure a read-only app registration in a Microsoft Entra ID tenant

## 1. Configure read-only source credentials

Ilune authenticates with its own dedicated read-only identity rather than a human user account.
Follow **Prepare Microsoft Entra ID** and **Add the source to `ilune.yaml`** in
[Microsoft Entra ID](../connect/entra.md#prepare-microsoft-entra-id) to create a read-only app
registration and add a `my-tenant` source entry to `~/.config/ilune/ilune.yaml`.

## 2. Verify source permissions

Check which areas of the tenant your configured credential can read before running a full scan:

```sh
ilune check --source my-tenant
```

`ilune check` probes each area (such as `applications`, `service_principals`, and `directory_roles`)
without writing an inventory file. Areas missing an optional permission report `insufficient`;
during a scan, Ilune marks those areas `skipped` and continues reading the rest.

## 3. Run the scan

Scan the tenant and write the NDJSON record stream to disk:

```sh
ilune scan --source my-tenant
```

`ilune scan` writes `my-tenant.ndjson` in the current directory. The stream contains one JSON line
per discovered identity, credential, relationship, and usage record, followed by coverage
assertions and a summary trailer. Ilune never records secret values, private keys, or tokens, and
later reconciles records as `absent` only for areas whose coverage is `complete`.

Because the record stream names privileged accounts and permissions, `ilune` creates the file with
owner-only permissions (`0600`) on Linux and macOS. On Windows, save scan files inside a directory
under your own user profile rather than a shared path.

## 4. Register the source and upload the scan

Register the source in the control plane and upload `my-tenant.ndjson`:

=== "Web interface"

    1. Sign in to Ilune at `http://localhost:8080`.
    2. Open **Scanner & Sources** > **Source configurations** and select **Set up a new source**.
    3. Select **Microsoft Entra ID**, enter `my-tenant` as the **Source name**, paste the
       application's ID into **Application (client) ID** and your Entra directory UUID into
       **Directory (tenant) ID**, and select **Next: connect a scanner**. Ilune saves the source.
       You need no scanner to upload a scan file.
    4. Open the account menu and select **Your settings**. Under **Create an API token**, enter a
       **Name** (such as `workstation`), keep the **Operator** or **Administrator** role, and select
       **Create token**.
    5. Copy the token shown once on screen, read it into `ILUNE_TOKEN` in your terminal, and upload
       the record stream:

        ```sh
        printf 'API token: '; stty -echo; read -r token; stty echo; echo
        export ILUNE_TOKEN="$token"
        ilune upload --server http://127.0.0.1:8080 my-tenant.ndjson
        ```

=== "API (`curl`)"

    Using an Operator or Administrator API token in `$token` (or an OIDC bearer token from
    [Install](install.md#2-become-the-administrator)), create the source for `<tenant_id>` (your
    Entra directory UUID) and upload the file:

    ```sh
    export ILUNE_TOKEN="$token"
    curl -s -X POST http://127.0.0.1:8080/api/v1/sources \
      -H "Authorization: Bearer $ILUNE_TOKEN" -H 'Content-Type: application/json' \
      -d '{"name": "my-tenant", "integration": "entra", "config": {"tenant_id": "<tenant_id>"}}'

    ilune upload --server http://127.0.0.1:8080 my-tenant.ndjson
    ```

`ilune upload` matches the file header against the configured source in Ilune. The control plane
verifies the entire stream from header to trailer before committing any record to PostgreSQL, then
prints the run outcome, per-area coverage, and scan-to-scan change counts.

## 5. Explore the inventory and findings

Open `http://localhost:8080` in your browser to inspect what Ilune discovered:

- **Overview** summarizes total non-human identities, open findings by OCSF severity (`high`,
  `medium`, `low`), authentication posture (stored static secrets versus workload federation and
  platform-managed identities), credential age, and incomplete scan areas.
- **Identities** lists all discovered identities and secret-store entries, ranked with the highest
  severity open findings first. Use the left legend to filter by source, record type, severity,
  check, owner state, use, or presence, or switch to the **People** subtab to review human owners
  whose accounts are disabled or deleted.
- Select any identity to open its detail page, inspect its interactive **Graph** (linking owners,
  credentials, federation trusts, and permissions), review plain-language remediation guidance on
  the **Findings** tab, or trace scan-to-scan changes on **History**.
- **Reports** provides pre-built tables and CSV exports for credential expiration, stale and
  orphaned identities, privileged grants, and recent inventory changes.

You can also query summary counts directly from the HTTP API:

```sh
curl -s -H "Authorization: Bearer $ILUNE_TOKEN" \
  http://127.0.0.1:8080/api/v1/identities/summary | jq
curl -s -H "Authorization: Bearer $ILUNE_TOKEN" \
  http://127.0.0.1:8080/api/v1/findings/summary | jq
```

## Next steps

- Connect [Azure](../connect/azure.md) for the same tenant so Ilune correlates Entra service
  principals and managed identities with subscription RBAC roles, compute workloads, storage keys,
  and effective Key Vault access.
- Automate recurring scans by running a persistent scanner
  ([Install](install.md#4-run-a-scanner-beside-the-control-plane)) or scheduling CI jobs
  ([Scan from a pipeline](pipeline.md)).

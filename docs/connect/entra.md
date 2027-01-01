# Microsoft Entra ID

The Microsoft Entra ID integration inventories non-human identities, credentials, ownership,
directory permissions, and authentication activity across one Entra tenant through read-only
Microsoft Graph application permissions.

When you also connect [Azure](azure.md) for the same `tenant_id`, Ilune correlates Entra app
registrations, service principals, managed identities, and AI agent identities with Azure
subscription role assignments, compute workloads, and Key Vault effective access.

!!! warning "Azure Government and Azure China are not supported"

    Ilune works only with tenants in the global Microsoft cloud. It calls
    `login.microsoftonline.com` and `graph.microsoft.com`, and has no setting for another cloud.

## Discovered resources and security boundary

Ilune authenticates as its own dedicated app registration or Azure managed identity with read-only
Microsoft Graph **application permissions** consented by your tenant administrator. Ilune never
creates, modifies, or deletes directory objects, never requests write permissions, and drops even
the partial secret hint characters returned by Microsoft Graph.

Each scan records metadata for:

- App registrations, service principals, and managed identities, including client secret and
  certificate creation and expiration dates (never secret or private-key values)
- AI agent blueprints, agent identities, and agent users
- Human, group, and service-principal owners (and human sponsors for AI agents), including whether
  each human owner's account is `enabled` or `disabled` (a deleted owner leaves the list of owners)
- Workload identity federation trusts (`federated_with`) configured on applications
- Microsoft Graph and third-party application permissions, directory role assignments, and OAuth
  delegated permission grants, marking broad administrative grants `privileged`
- Last sign-in activity per service principal and per credential on tenants licensed for Microsoft
  Entra ID P1 or P2

## Permission model

Each area requires the Microsoft Graph application permissions listed in the table. Omitting an
optional permission causes Ilune to report that area `skipped` without marking existing records
`absent`. Granting `Application.Read.All` alone satisfies all three required areas.

| Area | Need | Permissions | What it reads |
| --- | --- | --- | --- |
| `applications` | required | `Application.Read.All` | App registrations, client secret and certificate metadata, federated credentials, and owners |
| `service_principals` | required | `Application.Read.All` | Service principals and managed identities |
| `app_permissions` | required | `Application.Read.All` | Application permissions (app roles) granted to service principals |
| `directory_roles` | optional | `RoleManagement.Read.Directory`, and the required `Application.Read.All` | Active Entra directory role assignments, such as Global Administrator |
| `delegated_grants` | optional | `DelegatedPermissionGrant.Read.All` (`Directory.Read.All` also covers it), and the required `Application.Read.All` | OAuth2 delegated permission grants (`oauth2PermissionGrants`) |
| `agent_blueprints` | optional | `AgentIdentityBlueprint.Read.All` and `AgentIdentityBlueprintPrincipal.Read.All`, and the required `Application.Read.All` | AI agent identity blueprints and blueprint principals |
| `agent_identities` | optional | `AgentIdentity.Read.All` | AI agent identities and their human sponsors |
| `agent_users` | optional | `User.Read.All` | AI agent users, parent agent identity links, and sponsors |
| `sign_in_activity` | optional | `AuditLog.Read.All` (requires Entra ID P1 or P2 license), and the required `Application.Read.All` | Last sign-in timestamp per service principal |
| `credential_activity` | optional | `AuditLog.Read.All` (requires Entra ID P1 or P2 license) | Last authentication timestamp per application credential |

Two extra permissions add detail to the owners that the areas above read. They are not areas of
their own:

- `User.ReadBasic.All` adds display names and email addresses for human owners, who are otherwise
  recorded by object ID only.
- `User.Read.All` (`Directory.Read.All` also covers it) adds whether each human owner's account is
  `enabled` or `disabled`.

To keep permissions narrow:

- Prefer `DelegatedPermissionGrant.Read.All` over `Directory.Read.All` so Ilune does not receive
  read access to general directory groups and devices.
- Omit the `AgentIdentity*` permissions if your tenant does not use Microsoft Entra AI agent
  identities. Without them, Ilune cannot read agent identities or blueprints: `Application.Read.All`
  does not cover them.

??? info "Microsoft Graph permissions for AI agent sponsors"

    To read the sponsors of an agent identity, Microsoft's reference asks for
    `AgentIdentity.ReadWrite.All`. In a test in a real tenant in January 2027, Microsoft Graph
    returned the sponsors with only the read permissions in the table. Ilune never asks for a write
    permission. If Graph refuses the read in your tenant, `ilune check` says so, and a scan marks
    the area incomplete instead of showing no sponsors.

## Supported authentication methods

Prefer passwordless methods (`managed_identity` or `workload_identity`) first so no long-lived
private key or client secret is stored on disk:

| Method | Credential `type` | Recommended environment | Local secret material |
| --- | --- | --- | --- |
| Managed identity | `managed_identity` | Azure VM, Container Apps, or AKS pod | None (platform-managed) |
| Workload identity federation | `workload_identity` | Kubernetes cluster or CI/CD pipeline | Short-lived projected OIDC token in a file or environment variable |
| Client certificate | `client_certificate` | Non-Azure server or operator workstation | Local PEM private key (`0600`) |
| Client secret | `client_secret` | Fallback when certificates and federation are unavailable | Client secret in an environment variable |
| Azure CLI | `azure_cli` | Local evaluation only (runs with your signed-in user permissions) | Local Azure CLI token cache |

## Prepare Microsoft Entra ID

You need **Application Administrator**, or another role that may register applications, such as
**Application Developer**. Only to grant the Microsoft Graph permissions, you need **Privileged Role
Administrator** or **Global Administrator**. You also need the
[Azure CLI](https://learn.microsoft.com/cli/azure/install-azure-cli) (`az`).

Sign in to the target `<tenant_id>` (passing `--allow-no-subscriptions` for Microsoft 365 tenants
without Azure subscriptions):

```sh
az login --tenant <tenant_id> --allow-no-subscriptions
```

!!! tip "Sharing one identity across Entra ID and Azure"

    One app registration or managed identity can authenticate both the Entra ID and
    [Azure](azure.md) integrations. Your Entra administrator can complete this page first and pass
    the resulting `<app_id>` or `<client_id>` to an Azure subscription Owner to assign Azure RBAC
    roles separately.

### 1. Create Ilune's identity

Create a dedicated identity used exclusively by Ilune:

??? tip "Managed identity"

    Enable a system-assigned or user-assigned managed identity on the Azure resource running `ilune`
    and record its client ID (`<client_id>`). Because a managed identity can only authenticate to
    its home directory, `settings.tenant_id` in `ilune.yaml` must match that tenant's UUID.

??? tip "Workload identity federation"

    Create the app registration, service principal, and federated credential trusting your cluster
    or CI OIDC issuer (replacing `<app_id>` with the printed `appId`):

    ```sh
    az ad app create --display-name ilune-scanner --query appId -o tsv
    az ad sp create --id <app_id>
    az ad app federated-credential create --id <app_id> --parameters federated.json
    ```

    Example `federated.json` for a Kubernetes service account (replace `<oidc_issuer_url>` with
    your cluster's OIDC issuer URL):

    ```json
    {
      "name": "ilune-scanner",
      "issuer": "<oidc_issuer_url>",
      "subject": "system:serviceaccount:ilune:ilune-scanner",
      "audiences": ["api://AzureADTokenExchange"]
    }
    ```

??? note "Client certificate"

    Create the app registration and service principal, generate a 3072-bit RSA X.509 certificate,
    upload the public certificate with `--append`, and combine the private key and certificate into
    one restricted `ilune.pem` file:

    ```sh
    az ad app create --display-name ilune-scanner --query appId -o tsv
    az ad sp create --id <app_id>
    openssl req -x509 -newkey rsa:3072 -nodes -days 365 -subj "/CN=ilune-scanner" \
      -keyout ilune-key.pem -out ilune-cert.pem
    az ad app credential reset --id <app_id> --cert @ilune-cert.pem --append
    cat ilune-key.pem ilune-cert.pem > ilune.pem && chmod 600 ilune.pem && rm ilune-key.pem
    ```

??? note "Client secret"

    Create the app registration, service principal, and client secret:

    ```sh
    az ad app create --display-name ilune-scanner --query appId -o tsv
    az ad sp create --id <app_id>
    az ad app credential reset --id <app_id> --append --display-name ilune --query password -o tsv
    ```

    Entra prints the secret value once. Store it only in the secret store or environment supplying
    `secret_env` to `ilune`.

### 2. Grant Microsoft Graph permissions

Grant the permissions chosen from [Permission model](#permission-model). The commands below grant
`Application.Read.All`, `RoleManagement.Read.Directory`, `AuditLog.Read.All`, and `User.Read.All`:

??? tip "Grant to an app registration"

    ```sh
    graph=00000003-0000-0000-c000-000000000000
    for permission in Application.Read.All RoleManagement.Read.Directory AuditLog.Read.All \
        User.Read.All; do
      id=$(az ad sp show --id $graph --query "appRoles[?value=='$permission'].id" -o tsv)
      az ad app permission add --id <app_id> --api $graph --api-permissions "$id=Role"
    done
    az ad app permission admin-consent --id <app_id>
    ```

    Alternatively, a tenant administrator can grant consent in a browser at:

    ```text
    https://login.microsoftonline.com/<tenant_id>/adminconsent?client_id=<app_id>
    ```

??? tip "Grant to a managed identity"

    Managed identities have no app registration object, so assign app roles directly to the managed
    identity's service principal (`<client_id>`) via Microsoft Graph:

    ```sh
    graph=$(az ad sp show --id 00000003-0000-0000-c000-000000000000 --query id -o tsv)
    principal=$(az ad sp show --id <client_id> --query id -o tsv)
    for permission in Application.Read.All RoleManagement.Read.Directory AuditLog.Read.All \
        User.Read.All; do
      id=$(az ad sp show --id $graph --query "appRoles[?value=='$permission'].id" -o tsv)
      az rest --method POST \
        --uri "https://graph.microsoft.com/v1.0/servicePrincipals/$principal/appRoleAssignments" \
        --body "{\"principalId\":\"$principal\",\"resourceId\":\"$graph\",\"appRoleId\":\"$id\"}"
    done
    ```

### 3. Verify consented permissions

Confirm that the active `appRoleAssignments` count matches the permissions you granted (permissions
added without admin consent do not appear here):

```sh
az rest --url "https://graph.microsoft.com/v1.0/servicePrincipals(appId='<app_id>')/appRoleAssignments" \
  --query "value[].appRoleId" -o tsv | wc -l
```

## Configure and scan the source

### 1. Add the source to `ilune.yaml`

Add an entry to `~/.config/ilune/ilune.yaml` (or the file passed to `--config`), replacing
`<app_id>` with the application client ID and `<tenant_id>` with your Entra tenant UUID:

```yaml
sources:
  my-tenant:
    integration: "entra"
    credential:
      type: "client_certificate"
      client_id: "<app_id>"
      certificate_file: "/path/to/ilune.pem"
    hosts: ["graph.microsoft.com"]
    settings:
      tenant_id: "<tenant_id>"
    env: "production"
```

Run `ilune validate` to check the configuration offline.

### 2. Check permissions and run the scan

Verify area access with `ilune check`:

```sh
ilune check --source my-tenant
```

The output starts with a `Connectivity` section, which says whether
`login.microsoftonline.com`, `graph.microsoft.com` and the server answered, or why not.
`connected` means only that the address answered, not that the scanner has permission.

On an Entra ID P1 or P2 tenant with the four permissions from step 2, `ilune check` reports:

```text
my-tenant (entra)
  applications/tenant              sufficient
  service_principals/tenant        sufficient
  app_permissions/tenant           sufficient
  directory_roles/tenant           sufficient
  delegated_grants/tenant          insufficient: grant the application permission DelegatedPermissionGrant.Read.All
  agent_blueprints/tenant          insufficient: grant the application permission AgentIdentityBlueprint.Read.All and AgentIdentityBlueprintPrincipal.Read.All
  agent_identities/tenant          insufficient: grant the application permission AgentIdentity.Read.All
  agent_users/tenant               sufficient
  sign_in_activity/tenant          sufficient
  credential_activity/tenant       sufficient
```

For AI agents, a scan also reads the sponsors of each blueprint, blueprint principal and agent
identity, and the federated credentials of each blueprint. `ilune check` tries these reads on one
object from each list, because a permission applies to the whole tenant. If Microsoft Graph refuses
one, the area is `insufficient`. If a list has no object, the line says that the read was not tried,
so `sufficient` does not cover it.

`insufficient` is expected on optional areas whose permissions you chose to omit. Run the scan and
upload the resulting `.ndjson` stream as shown in
[Your first scan](../get-started/first-scan.md), or add the entry to a persistent `ilune run`
scanner ([Install](../get-started/install.md#4-run-a-scanner-beside-the-control-plane)):

```sh
ilune scan --source my-tenant
```

## Run in a pipeline

To scan from CI/CD without storing any Entra secret in the pipeline (see
[Scan from a pipeline](../get-started/pipeline.md)), configure a federated credential on Ilune's app
registration trusting your CI platform's OIDC token:

| CI platform | `issuer` | Example `subject` for `main` branch runs |
| --- | --- | --- |
| GitHub Actions | `https://token.actions.githubusercontent.com` | `repo:<owner>/<repository>:ref:refs/heads/main` |
| GitLab CI/CD | `https://gitlab.com` | `project_path:<group>/<project>:ref_type:branch:ref:main` |

```sh
az ad app federated-credential create --id <app_id> --parameters '{
  "name": "ilune-ci", "issuer": "<issuer>", "subject": "<subject>",
  "audiences": ["api://AzureADTokenExchange"]}'
```

Commit the source entry with `token_env` set so the OIDC JWT remains in memory rather than on disk
in the runner workspace:

```yaml
sources:
  ci:
    integration: "entra"
    credential:
      type: "workload_identity"
      client_id: "<app_id>"
      token_env: "ILUNE_ENTRA_TOKEN"
    hosts: ["graph.microsoft.com"]
    settings:
      tenant_id: "<tenant_id>"
    env: "production"
```

=== "GitHub Actions"

    Grant `id-token: write` to the job and fetch the token directly into `ILUNE_ENTRA_TOKEN`:

    ```yaml
          - name: Scan and upload
            env:
              ILUNE_TOKEN: ${{ secrets.ILUNE_TOKEN }}
            run: |
              ILUNE_ENTRA_TOKEN="$(curl -sSf -H "Authorization: bearer $ACTIONS_ID_TOKEN_REQUEST_TOKEN" \
                "$ACTIONS_ID_TOKEN_REQUEST_URL&audience=api://AzureADTokenExchange" | jq -er .value)"
              export ILUNE_ENTRA_TOKEN
              ilune scan --source ci --config ilune/ilune.yaml \
                --output-dir "$RUNNER_TEMP" --upload || [ $? -eq 2 ]
    ```

=== "GitLab CI"

    Declare `id_tokens` so GitLab injects `ILUNE_ENTRA_TOKEN` into the job environment before the
    script starts (replacing `<version>` with the release version, such as `0.1.0`):

    ```yaml
    ilune-scan:
      image: golang:1
      rules:
        - if: $CI_PIPELINE_SOURCE == "schedule"
      timeout: 75 minutes
      id_tokens:
        ILUNE_ENTRA_TOKEN:
          aud: api://AzureADTokenExchange
      script:
        - go install github.com/ilunesec/ilune/cmd/ilune@v<version>
        - ilune scan --source ci --config ilune/ilune.yaml --upload || [ $? -eq 2 ]
    ```

## Review scan coverage

Inspect per-area coverage in the trailer line of the `.ndjson` file or in the upload summary:

```sh
tail -n 1 my-tenant.ndjson | jq '.coverage[] | {unit, status, reason}'
```

| Status | Meaning |
| --- | --- |
| `complete` | Every page of the area was read without error; records omitted from this area are marked `absent` |
| `partial` | Only part of the area was read; existing records remain `present` and `unverified` |
| `skipped` | Area was not read (`permission_missing`, `licence_required` on Free tenants without P1 or P2 usage reports, or `not_available` on HTTP 404) |
| `failed` | Area read failed (`throttled`, `provider_error`, `unreachable`, or `sign_in_failed`) |

`ilune scan` exits with `0` when all required areas complete, `2` when a required area is
incomplete, and `3` on invalid configuration before scanning.

!!! note "Microsoft Entra ID Free versus P1 and P2 licenses"

    Ilune reads service-principal and credential timestamps from Microsoft Graph's *Usage and
    insights* reports (`servicePrincipalSignInActivities` and `appCredentialSignInActivities`),
    which require **Microsoft Entra ID P1 or P2** (P2 adds nothing beyond P1 for Ilune).

    On Free tenants, Microsoft Graph returns empty usage reports; Ilune marks `sign_in_activity` and
    `credential_activity` as `skipped` (`licence_required`), labels identities **Last use
    unknown**, and never flags them `stale`. Ilune does not ingest raw sign-in audit logs.

## Replace the credential

Because Ilune inventories its own app registration, an expiring scanner certificate or secret is
flagged as a `credential_expiring` finding 30 days ahead. Managed identities and workload identity
federation require no credential rotation.

Rotate certificates or client secrets without downtime by adding the new credential with `--append`
first, verifying `ilune check`, and deleting the old credential last. For the Compose
`ilune-scanner` container, run `ilune check` inside a one-off container reading
`/etc/ilune/ilune.yaml`:

```sh
docker compose -f deploy/compose.yaml -f deploy/compose.build.yaml \
  --profile scanner run --rm --no-deps ilune-scanner check \
  --config /etc/ilune/ilune.yaml --source my-tenant
```

=== "Client certificate"

    1. Generate a new key pair, append the certificate to `<app_id>`, and assemble `ilune-new.pem`:

        ```sh
        openssl req -x509 -newkey rsa:3072 -nodes -days 365 -subj "/CN=ilune-scanner" \
          -keyout ilune-key-new.pem -out ilune-cert-new.pem
        az ad app credential reset --id <app_id> --cert @ilune-cert-new.pem --append
        cat ilune-key-new.pem ilune-cert-new.pem > ilune-new.pem && chmod 600 ilune-new.pem \
          && rm ilune-key-new.pem
        ```

    2. Point `certificate_file` in `ilune.yaml` to the absolute path of `ilune-new.pem`, re-create
       any running `ilune-scanner` container (`docker compose -f deploy/compose.yaml --profile
       scanner up -d --force-recreate ilune-scanner`), and verify authentication with
       `ilune check --source my-tenant`.
    3. List certificate key IDs and delete `<old_key_id>`:

        ```sh
        az ad app credential list --id <app_id> --cert \
          --query "[].{keyId:keyId, end:endDateTime}"
        az ad app credential delete --id <app_id> --key-id <old_key_id> --cert
        ```

=== "Client secret"

    1. Append a new client secret to `<app_id>`:

        ```sh
        az ad app credential reset --id <app_id> --append --display-name "ilune-$(date +%F)" \
          --query password -o tsv
        ```

    2. Update the environment variable referenced by `secret_env`, re-create any running
       `ilune-scanner` container with `--force-recreate`, and verify `ilune check --source
       my-tenant`.
    3. List secret key IDs and delete `<old_key_id>`:

        ```sh
        az ad app credential list --id <app_id> \
          --query "[].{keyId:keyId, name:displayName, end:endDateTime}"
        az ad app credential delete --id <app_id> --key-id <old_key_id>
        ```

## Remove Ilune's access

1. Disable the source's schedule in Ilune (`PUT /api/v1/sources/<source_id>/schedule` with
   `{"enabled": false, "interval_hours": 24}` or on the source's page in **Scanner & Sources**),
   remove the source entry from `ilune.yaml`, and re-create any persistent `ilune-scanner`
   container.
2. Revoke credentials and Microsoft Graph permissions in Entra ID:
    - **Dedicated app registration (not shared with an [Azure](azure.md) source):** run
      `az ad app delete --id <app_id>`, which deletes both the app registration and its home-tenant
      service principal and revokes all Microsoft Graph permissions.

    - **App registration shared with an Azure source, or a managed identity:** do not delete the
      app registration, because deleting an application also deletes its home-tenant service
      principal and breaks Azure authentication. Keep the registration and remove only its
      Microsoft Graph `appRoleAssignment` entries (filtering `resourceId` to Microsoft Graph so
      grants to any other API remain intact, and passing `<app_id>` or `<client_id>`):

        ```sh
        graph=$(az ad sp show --id 00000003-0000-0000-c000-000000000000 --query id -o tsv)
        principal=$(az ad sp show --id <app_or_client_id> --query id -o tsv)
        for assignment in $(az rest \
            --url "https://graph.microsoft.com/v1.0/servicePrincipals/$principal/appRoleAssignments" \
            --query "value[?resourceId=='$graph'].id" -o tsv); do
          az rest --method DELETE --url \
            "https://graph.microsoft.com/v1.0/servicePrincipals/$principal/appRoleAssignments/$assignment"
        done
        ```

3. If no remaining source entry uses that identity, delete the local `ilune.pem` file or secret
   environment variable. Previously ingested records remain in Ilune as historical inventory unless
   an Administrator deletes and purges the source.

## Configuration reference

| Field | Requirement | Description |
| --- | --- | --- |
| `integration` | Required | `"entra"` |
| `credential.type` | Required | One of `managed_identity`, `workload_identity`, `client_certificate`, `client_secret`, or `azure_cli` |
| `credential.client_id` | Conditional | Application (client) ID or user-assigned managed identity client ID (omit only for `azure_cli` or system-assigned `managed_identity`) |
| `credential.certificate_file` | For `client_certificate` | Absolute path to a PEM file containing both the private key and X.509 certificate |
| `credential.token_file` | For `workload_identity` (if `token_env` unset) | Path to the projected federated OIDC token file |
| `credential.token_env` | For `workload_identity` (if `token_file` unset) | Environment variable holding the CI-issued federated OIDC token |
| `credential.secret_env` | For `client_secret` | Environment variable holding the client secret value |
| `hosts` | Required | `["graph.microsoft.com"]` |
| `settings.tenant_id` | Required | Entra directory tenant UUID (such as `00000000-0000-0000-0000-000000000000`); domain names such as `contoso.onmicrosoft.com` are rejected |
| `env` | Recommended | One of `production`, `pre-production`, `staging`, `testing`, or `development` |

## Limitations

- Connect one Microsoft Entra tenant per source entry.
- Directory roles inherited indirectly through security groups or eligible (inactive) in Privileged
  Identity Management (PIM) are not expanded onto member identities.
- Microsoft Graph's sign-in activity endpoints remain in upstream preview and can include
  interrupted sign-in attempts in `last_used_at`.
- Reading parent agent links for `agent_users` requires `User.Read.All`; without it, `agent_users`
  cannot complete.

## Troubleshooting

| Message or symptom | Cause | Resolution |
| --- | --- | --- |
| `insufficient: grant the application permission ...` | Permission is missing or added without admin consent | Grant and run `admin-consent` as shown in [Grant Microsoft Graph permissions](#2-grant-microsoft-graph-permissions) (allow a few minutes for propagation) |
| `the sponsors of an agent identity cannot be read` | Microsoft Graph refused the read. Microsoft's reference names only a write permission for it, which Ilune does not ask for | A scan marks `agent_identities` incomplete. Do not grant write access for Ilune |
| `... of an agent identity blueprint cannot be read` or `... of a blueprint principal cannot be read` | Microsoft Graph refused the read, for which Microsoft's reference names `Application.Read.All` | Grant it with admin consent. If the line says that the application list could be read, it is already granted, and a scan marks `agent_blueprints` incomplete |
| `there is no ..., so reading its sponsors ... was not tried` | The tenant has no such agent object yet | Run `ilune check` again after the first one is created |
| `insufficient: Microsoft Graph did not accept the access token ...` | Graph returned HTTP 401 for the presented token | Verify that `settings.tenant_id` matches the credential's target tenant |
| `undetermined: the permission is granted but the sign-in activity report holds no data` | Tenant has no Entra ID P1 or P2 license (`sign_in_activity` and `credential_activity` skip with `licence_required`) | No fix required; Ilune shows **Last use unknown** and skips staleness checks |
| `the managed identity signs in to tenant ..., but the source's tenant_id is ...` | Managed identities authenticate only to their home tenant | Set `settings.tenant_id` to the managed identity's tenant UUID or switch to `workload_identity` or `client_certificate` |
| `cannot tell which tenant the managed identity's token is for` | Token returned by the IMDS endpoint is not a JWT carrying a `tid` claim | Switch to `workload_identity` or `client_certificate` |
| `settings must set tenant_id` / `tenant_id must be the tenant ID, a GUID ...` | `tenant_id` is missing or set to a domain name rather than a UUID (UUIDs are required so Entra and Azure sources correlate reliably) | Copy the UUID **Tenant ID** from **Overview** in the Microsoft Entra admin center |
| `read the certificate file` or `parse the certificate file` | `certificate_file` path is unreachable or missing either the key or certificate PEM block | Concatenate both blocks (`cat ilune-key.pem ilune-cert.pem > ilune.pem`) and specify an absolute file path |
| `environment variable ... is not set` | Variable named in `secret_env` or `token_env` is empty in the scanner process environment | Export the variable in the shell, systemd unit, `scanner.env`, or CI step running `ilune` |
| `refused request to "...": source "..." only allows [...]` | `hosts` omits `graph.microsoft.com` | Set `hosts: ["graph.microsoft.com"]` |
| `agent_users` incomplete: `graph returned agent user ... without its parent agent identity` | Graph omits parent agent links unless `User.Read.All` is granted | Grant `User.Read.All` with admin consent |
| Owners appear as raw UUIDs without names or disabled-account status | `User.ReadBasic.All` (names) or `User.Read.All` (account status) is not granted | Grant the corresponding optional permission |
| Warning `object_deleted_during_scan` (area remains `complete`) | An object was deleted after Ilune listed it and before Ilune read its owners, sponsors, trusts or permissions, so it is left out | No fix required |
| Warning `unknown_object_type` (area remains `complete`) | Microsoft Graph returned a type of application or service principal that Ilune does not know. The object is recorded like the others in the area | Nothing to change in the tenant. Upgrade Ilune, or open an issue that names the type from the warning |
| Warning `grant_resource_not_found` (area remains `complete`) | Graph did not find the service principal that a permission is granted on, usually because it was deleted during the scan. The grant is recorded, and the permission's name and whether it is privileged can be missing (**Not computed**) | Run the scan again; if it persists, review the grant in Entra ID |
| An application permission reads **Not computed** without a warning | The service principal it is granted on no longer defines that app role, so the permission's name is unknown | Review the grant in Entra ID and remove it if it is not needed |
| Warning `role_definition_unknown` (area remains `complete`) | A directory role is assigned whose definition is not in the list that Graph returned. The role may have been deleted, or Graph may not list it. The grant is recorded under the role's ID, without its name, and whether it is privileged reads **Not computed** | Find the role ID from the warning in the tenant, and remove the assignment if it is not needed |
| Warning `service_principals_unreadable` | `service_principals` failed to read, leaving app-to-principal links and agent origins unresolved | Confirm `Application.Read.All` is consented and re-run the scan |

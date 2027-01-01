# Azure

The Azure integration discovers Key Vault secrets, keys, and certificates (metadata and public
cryptographic attributes only), Azure RBAC role assignments across subscriptions and management
groups, workload managed-identity attachments, and storage account key posture across an Azure
tenant.

When paired with the [Microsoft Entra ID](entra.md) integration for the same `tenant_id`, Ilune
links Azure role assignments, compute workloads, and effective Key Vault access directly to each
Entra service principal, app registration, managed identity, and AI agent.

!!! warning "Azure Government and Azure China are not supported"

    Ilune works only with subscriptions in the global Microsoft cloud. It calls
    `login.microsoftonline.com`, `management.azure.com` and `*.vault.azure.net`, and has no setting
    for another cloud.

## Discovered resources and security boundary

Ilune authenticates with a dedicated identity holding two read-only built-in Azure roles (**Reader**
and **Key Vault Reader**). Azure administrators control which subscriptions Ilune can inventory by
choosing the management group or subscription scope where those roles are assigned.

Ilune never creates, modifies, or deletes Azure resources, and never fetches secret values, private
keys, or storage account key values (`Microsoft.Storage/storageAccounts/listKeys` and Key Vault
secret `get` are never called; Key Vault `keys/get` and `certificates/get` return only public key
and X.509 metadata).

Each scan covers all visible subscriptions in one source and records:

- **Key Vaults and stored entries:** vault permission models (Azure RBAC or vault access policies),
  secret, key, and certificate names, creation and expiration timestamps, key algorithms, bit sizes
  or curves, HSM backing, private-key exportability, certificate subjects, SANs, issuers, signature
  algorithms, auto-renewal settings, and resolved `access_scopes` for effective access.
- **Role assignments:** subscription, resource-group, resource, and inherited management-group or
  root RBAC grants held by non-human principals, flagging broad administrative grants `privileged`.
- **Workload managed identities:** links (`assigned_to`) between managed identities and the virtual
  machines, App Service apps, Function Apps, Logic Apps, and AKS clusters running as them.
- **Storage accounts:** shared-key enablement (`allowSharedKeyAccess`), SAS token expiration
  policies, and creation timestamps of the two shared account keys (for 90-day rotation checks).

## Permission model

Ilune uses **Reader** on Azure Resource Manager and **Key Vault Reader** on RBAC-enabled Key Vaults
(or `list`/`get` metadata access policies on legacy access-policy vaults):

| Area | Need | Permissions | What it reads |
| --- | --- | --- | --- |
| `subscriptions` | required | `Reader` | Visible subscriptions (and vault discovery when vault areas are requested) |
| `vaults` | required | `Reader` | Key Vault resources and vault access policies per subscription (`vaults/<subscription_id>`) |
| `secrets` | optional | `Key Vault Reader` (RBAC vaults) or `secrets/list` (access-policy vaults) | Secret names, dates, and expiration per vault (`secrets/<vault_name>`) |
| `keys` | optional | `Key Vault Reader` (RBAC vaults) or `keys/list` and `keys/get` (access-policy vaults) | Key names, dates, expiration, algorithm, size or curve, HSM backing, and exportability (`keys/<vault_name>`) |
| `certificates` | optional | `Key Vault Reader` (RBAC vaults) or `certificates/list` and `certificates/get` (access-policy vaults) | Certificate names, dates, expiration, subject, SANs, issuer, signature algorithm, key properties, and auto-renewal (`certificates/<vault_name>`) |
| `role_assignments` | optional | `Reader` | Subscription, resource-group, and resource RBAC role assignments (`role_assignments/<subscription_id>`) |
| `resource_identities` | optional | `Reader` | Managed identities attached to VMs, App Service, Functions, Logic Apps, and AKS (`resource_identities/<subscription_id>`) |
| `storage_accounts` | optional | `Reader` | Storage accounts, SAS expiration policies, and shared-key creation dates (`storage_accounts/<subscription_id>`) |
| `inherited_role_assignments` | optional | `Reader` | Management-group and root-scope role assignments inherited by visible subscriptions (`inherited_role_assignments/tenant`) |

Because subscriptions and vaults use fan-out areas (`<kind>/<subscription_id>` and
`<kind>/<vault_name>`), an inaccessible vault or subscription leaves only its own areas incomplete
while sibling vaults and subscriptions reconcile normally.

To scope what Ilune reads:

- Assign **Reader** at a management group to cover new subscriptions automatically, or assign it on
  individual subscriptions.
- Set `settings.subscriptions` in `ilune.yaml` to restrict scanning to specific subscription UUIDs.
- Omit **Key Vault Reader** if you only want subscription RBAC roles, workload identities, and
  storage accounts (`secrets`, `keys`, and `certificates` then report `skipped`).

### How Ilune judges roles

Ilune fetches Azure role definitions (both subscription-listed definitions and custom role
definitions referenced by ID) and evaluates their effective actions after subtracting `notActions`
and `notDataActions` within the same permission block.

A role assignment is marked `privileged` when its definition permits any of the following
control-plane operations, or when it is a built-in role named `Owner`, `Contributor`, or ending in
` Administrator` (custom role display names are ignored so a read-only custom role named `Report
Administrator` is never falsely flagged):

- `Microsoft.Authorization/roleAssignments/write` (grants access to any principal in scope)
- `Microsoft.Authorization/elevateAccess/action` (grants User Access Administrator at root)
- `Microsoft.Authorization/roleDefinitions/write` (modifies role permissions)
- `Microsoft.KeyVault/vaults/accessPolicies/write` or `Microsoft.KeyVault/vaults/write` (grants
  vault data access on access-policy vaults)
- `Microsoft.Storage/storageAccounts/listKeys/action` or
  `Microsoft.Storage/storageAccounts/regenerateKey/action` (returns storage account keys, which give
  full access to the account's data). Built-in roles such as `Storage Account Contributor`,
  `Storage Account Key Operator Service Role` and `Virtual Machine Contributor` allow this.
- `Microsoft.Storage/storageAccounts/listAccountSas/action` or
  `Microsoft.Storage/storageAccounts/listServiceSas/action` (creates a shared access signature, which
  gives access to the account's data)
- Wildcard administrative actions across all providers (`*`, `*/write`, `*/delete`, or `*/action`)

For Azure RBAC Key Vaults, Ilune determines **effective access** to stored entries from a role's
`dataActions` (matching wildcards case-insensitively and recognizing built-in Key Vault roles by
definition ID):

- `Microsoft.KeyVault/vaults/secrets/getSecret/action` grants secret value access, and also grants
  private-key download on exportable Key Vault certificates, because Key Vault exposes a
  certificate's PFX through a backing secret of the same name.
- `Microsoft.KeyVault/vaults/keys/decrypt/action`, `.../keys/unwrap/action`,
  `.../keys/sign/action`, and `.../keys/release/action` grant cryptographic key usage. (Roles that
  only sign or decrypt with a certificate's backing key without `getSecret/action`, such as Key
  Vault Crypto User, are not currently counted on the certificate entry itself.)

When role definitions or inherited scopes cannot be read completely during a scan, Ilune avoids
guessing privilege or effective access:

| Incomplete read condition | Area and warning impact | Effect on privilege and Key Vault effective access |
| --- | --- | --- |
| Role definition missing (for example, a deleted custom role with orphaned assignments, or a refused lookup) | Emits `role_definition_unknown` (`role_assignments` also becomes `partial` if the definition list failed or throttled) | Assignment is stored without a `privileged` boolean (shown neither as privileged nor standard). Any RBAC vault entry covered by an unknown non-built-in role omits `access_scopes`, emits `entry_access_unknown`, and shows **Not computed** on its **Access** tab |
| Subscription role list unreadable for inherited management-group grants | `inherited_role_assignments` ends `partial`; RBAC vault scans emit `inherited_scopes_unread` | Vault entries set `inherited_access_unread=true` and retain management-group scopes from their last complete scan (`earlier_access_scopes`), marking those grants as from an earlier read |

## Supported authentication methods

If you already created an identity for [Microsoft Entra ID](entra.md), reuse the same identity:

| Method | Credential `type` | Recommended environment | Local secret material |
| --- | --- | --- | --- |
| Managed identity | `managed_identity` | Azure VM, Container Apps, or AKS pod | None (platform-managed) |
| Workload identity federation | `workload_identity` | Kubernetes cluster or CI/CD pipeline | Short-lived projected OIDC token in a file or environment variable |
| Client certificate | `client_certificate` | Non-Azure server or operator workstation | Local PEM private key (`0600`) |
| Client secret | `client_secret` | Fallback when certificates and federation are unavailable | Client secret in an environment variable |
| Azure CLI | `azure_cli` | Local evaluation only (runs with your signed-in user permissions) | Local Azure CLI token cache |

## Prepare Azure

You need **Owner** or **User Access Administrator** on the target management group or subscriptions
to assign Azure RBAC roles, plus the
[Azure CLI](https://learn.microsoft.com/cli/azure/install-azure-cli) signed in with
`az login --tenant <tenant_id>`.

### 1. Create Ilune's identity

Skip this step if you already created an app registration or managed identity on the
[Microsoft Entra ID](entra.md#1-create-ilunes-identity) page. Otherwise, expand your chosen method:

??? tip "Managed identity"

    Enable a system-assigned or user-assigned managed identity on the Azure resource running `ilune`
    and note `<client_id>`. Set `settings.tenant_id` to that resource's home tenant UUID.

??? tip "Workload identity federation"

    ```sh
    az ad app create --display-name ilune-scanner --query appId -o tsv
    az ad sp create --id <app_id>
    az ad app federated-credential create --id <app_id> --parameters federated.json
    ```

    Example `federated.json` (replace `<oidc_issuer_url>` with your cluster's OIDC issuer):

    ```json
    {
      "name": "ilune-scanner",
      "issuer": "<oidc_issuer_url>",
      "subject": "system:serviceaccount:ilune:ilune-scanner",
      "audiences": ["api://AzureADTokenExchange"]
    }
    ```

??? note "Client certificate"

    ```sh
    az ad app create --display-name ilune-scanner --query appId -o tsv
    az ad sp create --id <app_id>
    openssl req -x509 -newkey rsa:3072 -nodes -days 365 -subj "/CN=ilune-scanner" \
      -keyout ilune-key.pem -out ilune-cert.pem
    az ad app credential reset --id <app_id> --cert @ilune-cert.pem --append
    cat ilune-key.pem ilune-cert.pem > ilune.pem && chmod 600 ilune.pem && rm ilune-key.pem
    ```

??? note "Client secret"

    ```sh
    az ad app create --display-name ilune-scanner --query appId -o tsv
    az ad sp create --id <app_id>
    az ad app credential reset --id <app_id> --append --display-name ilune --query password -o tsv
    ```

### 2. Assign read-only Azure roles

Assign `Reader` and `Key Vault Reader` to Ilune's `<app_or_client_id>` at a management group or a
subscription. If the Azure portal shows an **Assignment type** tab, choose **Active** and
**Permanent**. With a time limit, Ilune loses its access when the assignment ends.

For the Azure CLI, set `scope` to
`/providers/Microsoft.Management/managementGroups/<group_id>` for a management group, or to
`/subscriptions/<subscription_id>` for a subscription. Note the scope you use, because removing
Ilune's access later needs the same one.

```sh
scope=<management group or subscription scope>
for role in "Reader" "Key Vault Reader"; do
  az role assignment create --assignee <app_or_client_id> --role "$role" --scope "$scope"
done
```

??? tip "Grant metadata access on vaults with legacy access policies"

    Vaults configured for legacy vault access policies ignore Azure RBAC roles such as `Key Vault
    Reader`. On each access-policy vault (`<vault_name>`), grant `list` on secrets and `list` plus
    `get` on keys and certificates (never grant `get` on secrets, which reads secret values):

    ```sh
    az keyvault set-policy --name <vault_name> --spn <app_or_client_id> \
      --secret-permissions list --key-permissions list get \
      --certificate-permissions list get
    ```

### 3. Verify role assignments

Confirm that both roles appear at your chosen scope:

```sh
az role assignment list --assignee <app_or_client_id> --all \
  --query "[].{role:roleDefinitionName, scope:scope}" -o table
```

## Configure and scan the source

### 1. Add the source to `ilune.yaml`

Add an entry to `~/.config/ilune/ilune.yaml` (replacing `<app_id>` and `<tenant_id>`):

```yaml
sources:
  my-azure:
    integration: "azure"
    credential:
      type: "client_certificate"
      client_id: "<app_id>"
      certificate_file: "/path/to/ilune.pem"
    hosts: ["management.azure.com", "*.vault.azure.net"]
    settings:
      tenant_id: "<tenant_id>"
      # subscriptions: "<subscription_id_1>, <subscription_id_2>"
    env: "production"
```

The single-level wildcard `*.vault.azure.net` allows the guarded HTTP client to query individual
Key Vault data-plane hostnames discovered from Azure Resource Manager.

### 2. Check permissions and run the scan

Verify permissions before scanning:

```sh
ilune check --source my-azure
```

```text
my-azure (azure)
  subscriptions/tenant                   sufficient
  vaults/<subscription_id>               sufficient
  secrets/<vault_name>                   sufficient
  keys/<vault_name>                      sufficient
  certificates/<vault_name>              sufficient
  role_assignments/<subscription_id>     sufficient
  resource_identities/<subscription_id>  sufficient
  storage_accounts/<subscription_id>     sufficient
  inherited_role_assignments/tenant      sufficient
```

`ilune check` asks every subscription that a scan would read, and every key vault in it, for its
secrets, keys and certificates. It also reads the details of one key and one certificate, as a scan
does, and never asks for a secret's value. It makes 16 requests at a time and waits up to 30
seconds for each question to a vault, so it takes longer in a tenant with many vaults.

The output starts with a `Connectivity` section, which lists the addresses that the configuration
gives: the server if the file names one, the sign-in service and the APIs. It appears as soon as
they are tried. The key vaults follow after the check, which can take several minutes if an address
does not answer:

```text
Connectivity
  ilune.example.com          connected
  login.microsoftonline.com  connected
  management.azure.com       connected
  my-azure: more addresses, under *.vault.azure.net, follow after the check.

Connectivity of the key vaults
  kv-payments.vault.azure.net  not connected: timed out; check the firewall or proxy
```

With `--json`, the results are written once, after the check.

`connected` means only that the address answered. A key vault's firewall or a missing permission
can still stop the scanner, and the lines for each area show that.

- The names of the key vaults are known only after the sign-in. If the sign-in fails, or the vaults
  cannot be listed, the section says that they were not tested.
- A managed identity and the Azure CLI sign in without calling `login.microsoftonline.com` from
  Ilune, so the section says that the sign-in was not tested. The results below show whether it
  works. A federated token (`workload_identity`) is tested at `login.microsoftonline.com`, but
  getting the token from your platform is not.
- Behind a proxy, the addresses are marked `through the proxy`, and the proxy looks up the names.
- The test sends a `HEAD` request with no credential or token.

For each area, the line says what could not be read, why and what to do. Here long lines are
wrapped:

```text
  secrets/<open_vault>    sufficient
  keys/<open_vault>       sufficient: the names can be read, but not the details: this vault uses
                          access policies. Add keys/get to the scanner's policy; see
                          docs/connect/azure.md
  secrets/<closed_vault>  insufficient: the vault's firewall refused the scanner. Allow its
                          address, or run it in a network that the vault accepts. The permissions
                          could not be tried; see docs/connect/azure.md
```

- `insufficient` means that Azure refused the request. The line names a missing permission or the
  vault's firewall. If Ilune cannot tell which one it is, the line names both.
- `undetermined` means that `ilune check` got no answer that settles it: for example, the host name
  was not found, the connection was refused, the certificate was not trusted, there was no answer in
  time, or Azure throttled the request.
- A `sufficient` line can have a note. Either the details cannot be read, or the vault has no key or
  certificate, so reading the details was not tried.
- If the vaults of a subscription cannot be listed, there are no lines for single vaults. The
  `vaults/<subscription_id>` line says why.

At its start, `ilune run` tests only that the sign-in works, by listing the subscriptions.
`ilune ping` and `ilune run` do not show the `Connectivity` section.

Run the scan (or target a single area with `--area secrets/<vault_name>`) and upload the stream as
shown in [Your first scan](../get-started/first-scan.md):

```sh
ilune scan --source my-azure
```

## Run in a pipeline

Configure OIDC workload identity federation on Ilune's app registration as shown in
[Microsoft Entra ID](entra.md#run-in-a-pipeline), then commit an `azure` source entry reading the
same `ILUNE_ENTRA_TOKEN` variable and pass `--source ci-azure` to `ilune scan --upload`:

```yaml
sources:
  ci-azure:
    integration: "azure"
    credential:
      type: "workload_identity"
      client_id: "<app_id>"
      token_env: "ILUNE_ENTRA_TOKEN"
    hosts: ["management.azure.com", "*.vault.azure.net"]
    settings:
      tenant_id: "<tenant_id>"
    env: "production"
```

!!! warning "Key Vault network firewalls"

    Key Vaults restricted to private endpoints or IP allowlists reject connections from cloud-hosted
    GitHub or GitLab runners (reporting `vault_unreadable`). Scan firewalled vaults from a
    self-hosted CI runner or persistent `ilune run` worker inside an allowed virtual network.

## Review scan coverage

Inspect per-area assertions in the trailer line of `my-azure.ndjson`:

```sh
tail -n 1 my-azure.ndjson | jq '.coverage[] | {unit, status, reason}'
```

`ilune scan` exits with `0` when all required areas (`subscriptions` and `vaults/*`) complete, `2`
when a required area is `partial`, `skipped`, or `failed`, and `3` on configuration errors.

## Replace the credential

Rotate client certificates or client secrets on Ilune's app registration with `--append`, re-create
any running `ilune-scanner` container, confirm `ilune check --source my-azure`, and delete the old
credential following [Microsoft Entra ID](entra.md#replace-the-credential). Azure RBAC role
assignments remain bound to the service principal and require no changes during credential rotation.

## Remove Ilune's access

1. Disable the source schedule in Ilune, remove `my-azure` from every scanner's `ilune.yaml`, and
   re-create any running `ilune-scanner` container.

2. Delete the Azure RBAC role assignments and any vault access policies. Set `scope` to the scope
   you assigned the roles at in [Assign read-only Azure roles](#2-assign-read-only-azure-roles).
   A role assignment is deleted only at the exact scope where it was created, so repeat the loop
   for each subscription or management group you used:

    ```sh
    scope=<the scope you assigned the roles at>
    for role in "Reader" "Key Vault Reader"; do
      az role assignment delete --assignee <app_or_client_id> --role "$role" --scope "$scope"
    done
    az keyvault delete-policy --name <vault_name> --spn <app_or_client_id>
    ```

3. If the identity is not shared with the Entra ID integration, delete the app registration as
   shown in [Microsoft Entra ID](entra.md#remove-ilunes-access) and remove local credential files.

## Configuration reference

| Field | Requirement | Description |
| --- | --- | --- |
| `integration` | Required | `"azure"` |
| `credential.type` | Required | One of `managed_identity`, `workload_identity`, `client_certificate`, `client_secret`, or `azure_cli` |
| `credential.client_id` | Conditional | Application (client) ID or user-assigned managed identity client ID (omit only for `azure_cli` or system-assigned `managed_identity`) |
| `credential.certificate_file` | For `client_certificate` | Absolute path to a PEM file containing both the private key and X.509 certificate |
| `credential.token_file` | For `workload_identity` (if `token_env` unset) | Path to the projected federated OIDC token file |
| `credential.token_env` | For `workload_identity` (if `token_file` unset) | Environment variable holding the CI-issued federated OIDC token |
| `credential.secret_env` | For `client_secret` | Environment variable holding the client secret value |
| `hosts` | Required | `["management.azure.com", "*.vault.azure.net"]` |
| `settings.tenant_id` | Required | Entra directory tenant UUID; domain names are rejected |
| `settings.subscriptions` | Optional | Comma-separated subscription UUIDs to scan (defaults to every subscription visible to Ilune's identity) |
| `env` | Recommended | One of `production`, `pre-production`, `staging`, `testing`, or `development` |

## Limitations

- Connect one Azure tenant per source entry.
- Upgrade all Azure scanners alongside `ilune-server` (`0.4.0+` scopes vault areas per vault rather
  than per subscription, as described in
  [Upgrade](../operate/upgrade.md#upgrade-scanners-alongside-the-control-plane)).
- Management groups are inferred from inherited role assignments on visible subscriptions. Empty
  management groups without assignments are not listed.
- Role assignments granted to human users or devices, Azure ABAC assignment conditions, and Azure
  Blueprints or deny assignments are not ingested (a role narrowed by a deny assignment can appear
  broader than its effective Azure access).
- Role assignments or vault access policies granted to an Entra group are recorded against the
  group's Entra object ID without expanding group membership, so non-human identities that inherit
  access through a group are not listed individually under effective access.
- Privilege detection evaluates only the control-plane operations listed in
  [How Ilune judges roles](#how-ilune-judges-roles). Single-service data roles such as `Storage
  Blob Data Owner` are not marked `privileged`.
- Key Vault free-text `tags` and `contentType` strings are omitted so arbitrary user text cannot
  leak secret material into the inventory.
- Certificate private-key exportability reflects the vault's renewal policy (`exportable`), which
  can differ from the currently active version immediately after a policy edit, and is omitted if
  the public key metadata cannot be read.
- For AKS clusters, Ilune records the cluster control-plane managed identity, not the node-pool
  `kubelet` identity.
- Storage accounts with `allowSharedKeyAccess=false` record zero shared keys because shared-key
  authentication is disabled on the account.
- Deleted Key Vault entries reconcile to `absent` automatically when `Reader` is assigned at
  subscription scope or higher and the parent subscription remains visible:
    - When a vault disappears from a subscription that Ilune still lists, Ilune retires the vault's
      areas, marks its entries `absent`, and resolves their open findings (subject to the deletion
      threshold). If `Reader` was assigned only on individual resource groups, revoking `Reader` on
      a resource group or moving a vault to a subscription that Ilune does not list also causes the
      vault to leave the listing and mark its entries `absent`.
    - When a whole subscription disappears from discovery (where deletion and revoked `Reader` access
      are indistinguishable), or on partial `--area` scans, or when vault listing fails on any
      subscription (`vaults_unlisted`), Ilune holds back vault retirement and keeps existing vault
      entries `present` with their findings open.
    - When vault listing fails on a subscription, the scan cannot name that subscription's vaults.
      Their areas show as not read in that scan (`skipped`, reason `not_listed`) instead of keeping
      an earlier scan's status. Vaults the scan lists in the other subscriptions are read as usual.

## Troubleshooting

| Message or warning | Cause | Resolution |
| --- | --- | --- |
| `insufficient: assign the Reader role on each subscription, ...` | Missing `Reader` on the subscription or `Key Vault Reader` on a vault | Assign the roles as shown in [Assign read-only Azure roles](#2-assign-read-only-azure-roles) |
| `insufficient: this vault uses access policies ...` or `... this vault uses Azure RBAC ...` | A vault with access policies ignores `Key Vault Reader`, and an RBAC vault ignores access policies | Add a metadata `set-policy` on access-policy vaults (or migrate them to Azure RBAC after migrating workload permissions), and assign `Key Vault Reader` for RBAC vaults |
| `... the names can be read, but not the details ...` | The scanner may list keys or certificates but not get them, so a scan records them without details | Add `get` as the line says, or assign `Key Vault Reader` |
| `... the vault's firewall refused the scanner ...` | The vault only accepts some networks or private endpoints | Allow the scanner's address on the vault, or run `ilune` in a network that the vault accepts |
| `... Ilune could not tell whether it is the permission or the firewall ...` | Azure refused the request with a reason that Ilune does not know, or with none | Check both the vault's permissions and its firewall |
| `... the host name was not found ...`, `... the connection was refused ...` or `... there was no answer in time ...` | DNS, firewall or proxy between the scanner and the vault | Fix the network route, then run `ilune check` again |
| `... Azure did not accept the access token ...` | ARM or Key Vault returned HTTP 401 because the subscription or vault belongs to a different tenant than `settings.tenant_id` | Verify the subscription's home tenant UUID matches `settings.tenant_id` |
| Missing subscription or warning `subscription_not_listed` | Azure hides subscriptions where Ilune holds zero roles, or a UUID in `settings.subscriptions` is disabled or in another tenant | Assign `Reader` at the subscription or parent management group |
| Warning `vault_unreadable` (vault area incomplete) | Missing `Key Vault Reader` or access policy, or Key Vault firewall blocked the scanner IP | Grant vault read access or run `ilune` inside a network allowed by the vault firewall |
| Warning `vaults_unlisted` (`subscriptions` partial) | ARM refused listing Key Vaults in the named subscription, so that scan does not read its vaults (their areas are `skipped` with reason `not_listed`) and holds back tenant-wide vault retirement | Confirm `Reader` on the named subscription and re-scan |
| Warning `entry_details_unreadable` (area remains `complete`) | Access policy grants `list` without `get` on `keys` or `certificates`, omitting key sizes and certificate subjects | Add `get` to `--key-permissions` and `--certificate-permissions` on the vault access policy |
| Warning `vault_access_model_unknown` | Role assignment targets a vault missing from the vault list (created mid-scan or deleted with leftover RBAC grants) | Ensure `vaults` areas are `complete`, delete orphaned role assignments, or re-scan |
| Warning `role_assignment_unscoped` (`role_assignments` partial) | ARM returned a role assignment with an empty scope, also marking RBAC vault entries `inherited_access_unread` | Re-scan; if persistent, report the assignment ID named in the warning |
| Warnings `role_definition_unknown` and `entry_access_unknown` | Assigned custom role definition was deleted or unreadable, leaving `privileged` unset and RBAC vault effective access **Not computed** | Remove assignments referencing deleted custom roles, or verify `Reader` covers the role's assignable scope |
| Warning `identity_unkeyed` (`resource_identities` incomplete) | ARM returned a user-assigned managed identity attachment without its `principalId` | Re-scan; report the resource type if persistent |
| `the managed identity signs in to tenant ..., but the source's tenant_id is ...` / `cannot tell which tenant...` | Managed identity tenant mismatch or non-JWT token | Match `settings.tenant_id` to the host's tenant UUID or switch credential types |
| `settings must set tenant_id` / `tenant_id must be the tenant ID, a GUID ...` | `settings.tenant_id` is omitted or uses a domain name instead of a UUID | Set `settings.tenant_id` to the tenant UUID from Microsoft Entra ID **Overview** |
| `refused request to "...": source "..." only allows [...]` | `hosts` omits `management.azure.com` or `*.vault.azure.net` | Set `hosts: ["management.azure.com", "*.vault.azure.net"]` |

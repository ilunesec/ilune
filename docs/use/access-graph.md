# Investigate identities and effective access

Selecting any row in **Identities**, **Overview**, or **Reports** opens its record detail page
(`/identities/<id>`), bringing together ownership, authentication credentials, cross-source role
assignments, reachable secrets, open findings, and change history in one view.

## Record layouts and tabs

Ilune adapts the detail page to three record categories:

| Category | Example kinds | Tabs shown |
| --- | --- | --- |
| Identity (acts on systems) | Entra app registration, service principal, managed identity, AI agent identity | **Overview**, **Graph**, **Findings**, **Credentials**, **Access**, **History** |
| Secret-store entry (acted on) | Azure Key Vault secret, key, certificate | **Overview**, **Graph**, **Findings**, **Access**, **History** |
| Resource (acted on) | Azure storage account | **Overview**, **Graph**, **Findings**, **Access**, **History** |

- **Overview** lists identity metadata, origin (`internal`, `third_party`, or `platform`), creation
  and last-used timestamps, and human owners or sponsors (with inline owner assignment for
  Operators). The cryptographic attributes of stored keys and certificates (algorithm, key size or
  curve, HSM backing, exportability, issuer, and automatic renewal) are in the record and the API
  (`GET /api/v1/objects/{id}`), not on this tab.
- **Findings** lists every open check on the record with plain-language explanations of why the
  check matched, which underlying records triggered it, and how to remediate it in the source
  system.
- **Credentials** (for identities) lists client secrets, certificates, keys, tokens, and workload
  identity federation trusts (`federated_with`), showing creation dates, expiration dates, and
  per-credential last-activity timestamps where available.
- **Access** lists outgoing role and permission grants (`has_permission`) for an identity, or lists
  incoming **effective access** principals for a Key Vault entry or storage resource.
- **History** displays a chronological timeline of every scan event recorded for the object
  (`appeared`, `changed` with modified fields, `absent`, and `reappeared`).

## Trace the interactive access graph

The **Graph** tab renders an interactive lineage map centered on the selected record:

- **Hover or keyboard focus** on any node highlights the full connected path across columns while
  dimming unrelated nodes.
- **Select any node** to open a side drawer with full metadata, role scope details, or a link to
  jump directly to that related object's own page in Ilune.
- Toggle **Findings only** to hide clean credentials and standard grants when isolating risky paths
  on large service principals, or select **Full screen** to inspect wide graphs in a modal view.
- Nodes with `high` or `medium` findings display severity badges on the node, and missing or
  unrecorded relationships (such as an unowned identity) render with dashed borders.

## Cross-source correlation and effective secret access

A non-human identity is frequently defined in one source and granted permissions in another. When
you connect both [Microsoft Entra ID](../connect/entra.md) and [Azure](../connect/azure.md) for the
same `tenant_id`, Ilune correlates their records automatically across sources:

```mermaid
flowchart LR
    Sponsor["Human owner or sponsor<br/>(Entra ID user)"]
    App["App registration / AI agent<br/>(Entra ID)"]
    SP["Service principal / Managed identity<br/>(Entra ID)"]
    Cred["Client secret, certificate,<br/>or GitHub Actions OIDC trust"]
    VM["Compute workload<br/>(Azure VM, AKS, Function App)"]
    Role["Azure RBAC grant<br/>(Key Vault Secrets User / Owner)"]
    Secret["Key Vault secret, key,<br/>or certificate (Azure)"]

    App -- "owned_by" --> Sponsor
    SP -- "instance_of" --> App
    SP -- "authenticates with" --> Cred
    SP -- "assigned_to" --> VM
    SP -- "has_permission" --> Role
    Role -- "effective_access" --> Secret
```

This cross-source graph enables three analyses that single-console views miss:

1. **Cross-source risk findings:** Ilune evaluates an Entra identity's usage and origin together
   with its Azure RBAC grants. If an Entra service principal has not signed in for 90 days and
   holds `Owner` on an Azure subscription, Ilune flags `privileged_stale` (`high`). If a third-party
   vendor application holds a privileged Azure role, Ilune flags `external_privileged` (`high`).
2. **Workload attribution:** for Azure managed identities, Ilune records the virtual machines, App
   Service apps, Function Apps, Logic Apps, and AKS clusters that run as that identity
   (`assigned_to`), so operators know which workloads are affected before revoking permissions.
   These links are available only through the API, among the identity's outgoing relationships
   (`GET /api/v1/objects/{id}`), and not in the web app.
3. **Effective access on vault entries:** for each Key Vault secret, key, or certificate, the Azure
   connector records the hierarchy of scopes (`access_scopes`, from the entry up through its vault,
   resource group, subscription, and management groups) and evaluates vault access policies or
   Azure RBAC data actions. The **Access** and **Graph** tabs of a Key Vault entry then list the
   recorded grants and directly assigned non-human identities that can read the secret value, use
   the key, or download the certificate's private key. When a vault access policy or Azure RBAC role
   is assigned to an Entra group, Ilune displays that group grant by its Entra object ID without
   expanding group membership, so non-human identities that inherit access through the group are not
   listed individually.

### Coverage awareness on access views

Ilune qualifies access views whenever upstream scan coverage is incomplete:

- On an identity's **Access** tab, if any area capable of holding grants in the same tenant (such
  as `directory_roles` in Entra or `role_assignments` on an Azure subscription) has not been read
  completely, Ilune displays a notice naming the unread areas so partial grant lists are never
  mistaken for complete least-privilege proof.
- On an Azure RBAC Key Vault entry, if inherited management-group role assignments could not be
  read during the latest scan, Ilune retains scopes known from the last complete scan, marks those
  grants as coming from an earlier read, and displays an **Inherited access not read** warning. If
  an assigned custom role's definition could not be read at all, Ilune marks effective access as not
  computed rather than guessing who can reach the entry.

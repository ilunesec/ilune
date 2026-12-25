# HashiCorp Vault (experimental)

This connector is experimental, and releases don't include it. Before you follow this page,
[build Ilune with the experimental tag](../../docs/contribute/development.md#experimental-connectors).

Ilune reads the machine sign-ins Vault offers: AppRole roles with the metadata of their secret
IDs, JWT roles and Kubernetes roles, with the policies and trusts of each; and the names,
versions and dates of the secrets in KV version 2 engines. It never reads a secret value, a
secret ID or a token. The token Ilune signs in with needs the read-only policy in
[Permissions](#permissions). Only the root namespace is read.

```yaml
sources:
  my-vault:
    integration: "vault"
    credential:
      type: "vault_kubernetes"        # or vault_jwt, vault_approle, vault_token
      role: "ilune-scanner"
      # mount: kubernetes           # the auth method's path, if not the default
      # token_file: ...             # defaults to the pod's service account token
    hosts: ["vault.example.com"]
    settings:
      address: "https://vault.example.com:8200"
    env: "production"
```

| Credential type | Settings | Use |
| --- | --- | --- |
| `vault_kubernetes` | `role`, optional `mount`, `token_file` | Ilune runs in a Kubernetes pod. |
| `vault_jwt` | `role`, `token_file`, optional `mount` | Ilune has a workload identity token, such as in CI. |
| `vault_approle` | `role_id`, `secret_env`, optional `mount` | The secret ID is read from the environment variable `secret_env` names. |
| `vault_token` | `secret_env` | A Vault token from an environment variable. For evaluation only. |

Ilune logs in at scan start, keeps the token in memory only, and logs in again before it
expires. Vault must be reached over https.

## Permissions

The read-only policy. Save it as `ilune-reader.hcl` and write it with
`vault policy write ilune-reader ilune-reader.hcl`:

```hcl
path "sys/auth"                                { capabilities = ["read"] }
path "auth/+/role"                             { capabilities = ["list"] }
path "auth/+/role/*"                           { capabilities = ["read", "list"] }
path "auth/+/config"                           { capabilities = ["read"] }
path "auth/+/role/+/secret-id-accessor/lookup" { capabilities = ["update"] }
path "sys/mounts"                              { capabilities = ["read"] }
# One line for each KV version 2 engine. This one is mounted at secret/.
path "secret/metadata/*"                       { capabilities = ["read", "list"] }
```

Vault offers the AppRole secret ID lookup only as a POST, so it needs `update`, but the lookup
returns metadata and does not change anything. `auth/+/` matches auth methods mounted one level
deep. Add paths for deeper mounts. Only the root namespace is read.

`kv_secrets` reads `sys/mounts` and the metadata of KV version 2 engines: names, versions, and
dates. In a KV version 2 engine, values are under `data/`, which the policy does not grant. KV
version 1 engines do not keep metadata apart from names, and Ilune does not read them.

The policy grants `metadata/` for each KV version 2 engine by name, not with `+/metadata/*`. A
KV version 1 engine has no `metadata/` prefix. A KV version 1 engine mounted at `kv/` serves the
value of a secret named `metadata/db` at `kv/metadata/db`, so `+/metadata/*` would let Ilune's
token read that value. To list your KV version 2 engines, run `vault secrets list -detailed`
and look for `version:2` in the **Options** column. Add a `metadata/*` line for every one of them.
Ilune reads the engines in path order and stops at the first one that the policy leaves out.
`kv_secrets` then ends `partial` or `skipped` with the reason `permission_missing`, and Ilune does
not read the engines after that one.

Ilune records a Kubernetes role without its bindings when the role binds more than 10,000 namespace
and service account pairs. A `role_too_large` warning names the role, and `kubernetes_roles` ends
`partial` with the reason `limit_exceeded`, or the reason of another failure in the same area. When
the area is partial, Ilune does not mark its records absent.

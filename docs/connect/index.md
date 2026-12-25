# Connect a source

Ilune connects to each target system through a read-only **integration**. Scanners authenticate with
dedicated non-human credentials (except with `azure_cli`, which uses your own Azure CLI sign-in),
request only metadata, and never log, store, or hash secret, private-key, or token values. The
only thing Ilune reads inside a token is the tenant ID in a managed identity's own access token, to
check that it belongs to the configured tenant.

## Connection workflow

Every source follows the same four steps:

1. Create a dedicated identity for Ilune in the source, such as an app registration, service
   account, or machine user. Ilune does not need a human account, except with the `azure_cli`
   credential type, which uses your own Azure CLI sign-in.
2. Grant read-only permissions for the areas you want to inventory. If you omit an optional
   permission, Ilune marks that area `skipped` (or `partial` when only sub-resources are
   inaccessible) and scans the remaining areas.
3. Add a source entry to `ilune.yaml` specifying the authentication method and the exact hosts that
   can receive the credential.
4. Run `ilune check` to verify permissions before scanning, then run `ilune scan` (or
   `ilune scan --upload`) to collect and upload the record stream.

## Available integrations

The pages below list every discovered resource, required permission per area, and copyable setup
command:

| Integration | Discovered resources |
| --- | --- |
| [Microsoft Entra ID](entra.md) | App registrations, service principals, managed identities, and AI agent identities, with credentials, federated credentials, owners and sponsors, directory permissions, and last sign-in activity |
| [Azure](azure.md) | Key Vault metadata (secrets, keys, certificates, cryptographic properties, and access policies), storage accounts and shared keys, role assignments across subscriptions, and managed identities assigned to virtual machines, App Service, Functions, Logic Apps, and AKS |

## Experimental integrations

The integrations below are experimental. Their code is in `connectors/` and is tested, but
releases don't include them. To use one,
[build Ilune with the experimental tag](../contribute/development.md#experimental-connectors).

| Integration | Planned scope |
| --- | --- |
| [HashiCorp Vault](vault.md) | AppRole, JWT, and Kubernetes auth roles, and KV version 2 secret metadata |
| [Kubernetes](kubernetes.md) | Service accounts, token secrets, role bindings, and secret metadata |
| [GitHub](github.md) | GitHub Apps, personal access tokens, deploy keys, and Actions secret names |
| [GitLab](gitlab.md) | Machine users, access tokens, deploy keys and tokens, and CI/CD variable names |
| [AWS](aws.md) | AWS Secrets Manager metadata, rotation configuration, and last-accessed dates |
| [Google Cloud](gcp.md) | Secret Manager metadata and service account IAM bindings per secret |
| [CyberArk Conjur](conjur.md) | Host identities, variable metadata, and read or fetch permissions |
| [Akeyless](akeyless.md) | Authentication methods, item metadata, and role access rules |
| [Delinea Secret Server](delinea-secret-server.md) | Secret metadata and application accounts |

## Scanner configuration (`ilune.yaml`)

The scanner configuration defines one entry per source. By default, `ilune` reads the path passed to
`--config`, the path in `ILUNE_CONFIG`, or `~/.config/ilune/ilune.yaml`:

```yaml
sources:
  <source_name>:
    integration: <integration ID>   # such as entra or azure
    credential:
      type: <credential_type>       # listed on each integration page
      # ...credential type fields
    hosts: [<host>, ...]            # hosts permitted to receive this credential
    settings:
      # ...integration-specific settings, such as tenant_id
```

Replace `<source_name>` with a local key for the source, `<integration ID>` with the integration
identifier, `<credential_type>` with a supported authentication method, and `<host>` with each
allowed API hostname.

Secret values never appear in `ilune.yaml`. Instead, credential fields reference the environment
variable or file path that holds the secret on the scanner host. Run `ilune validate` to check
syntax and schema rules offline without contacting any source or server.

### Host restrictions and sign-in endpoints

The scanner's HTTP client refuses plain HTTP requests and blocks any request (including redirects)
to a hostname not listed in the source entry's `hosts` field.

Sign-in requests carrying credentials are also restricted to `hosts`, except for three provider
credential chains that authenticate against dedicated identity endpoints:

- `azure` credential types authenticate against Microsoft Entra ID at
  `login.microsoftonline.com`, through the local managed identity endpoint, or via the Azure CLI.
  Ilune refuses to authenticate when `AZURE_AUTHORITY_HOST` points to another host or when
  `AZURE_REGIONAL_AUTHORITY_NAME` or `MSAL_FORCE_REGION` requests a regional endpoint.
- `google_default` authenticates at the token endpoints specified in your Google credentials file
  or through the workload metadata server.
- `aws_default` authenticates through the standard AWS credential chain (AWS STS, IAM Identity
  Center, EC2 instance metadata, or container credentials endpoints).

### Environment variable expansion

Fields outside `credential` support `${VARIABLE}` expansion when `ilune` loads the configuration.
Because `ilune` validates every entry in the file on startup, even when `--source` selects a single
source, every referenced environment variable must be set wherever `ilune` runs. If a variable is
unset, `ilune` exits with an error naming the missing variable.

The `server.token` field is an exception: it records the variable reference (such as
`"${ILUNE_TOKEN}"`), and `ilune` reads that variable from the environment only when communicating
with the control plane.

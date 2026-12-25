# CyberArk Conjur (experimental)

This connector is experimental, and releases don't include it. Before you follow this page,
[build Ilune with the experimental tag](../../docs/contribute/development.md#experimental-connectors).

Ilune reads Conjur's hosts, the metadata of its variables, and which hosts can read or fetch each
variable. It only lists resources and never fetches a value. Conjur shows a caller only what it
can read, so Ilune's host needs `read`, never `execute`, on every host and variable to scan. See
[Permissions](#permissions).

```yaml
sources:
  my-conjur:
    integration: "conjur"
    credential:
      type: "conjur_api_key"            # or conjur_jwt with service_id and token_file
      login: "host/ilune/scanner"
      secret_env: "ILUNE_CONJUR_API_KEY"
    hosts: ["conjur.example.com"]
    settings:
      # Conjur Cloud: https://<subdomain>.secretsmgr.cyberark.cloud/api
      url: "https://conjur.example.com"
      account: "myorg"
    env: "production"
```

## Permissions

Ilune's host needs `read` on each host and variable. Because Conjur has no grant for the whole
account, the policy lists each resource by ID. Replace the two examples with yours, and load it as
an administrator with `conjur policy load -b root -f ilune-policy.yml`, which appends and never
removes anything. Load it again after adding hosts or variables.

```yaml
- !policy
  id: ilune
  body:
    - !host scanner

- !permit
  role: !host ilune/scanner
  privilege: [ read ]
  resource:
    - !host apps/billing
    - !variable apps/billing/db-password
```

| Area | Need | Permissions |
| --- | --- | --- |
| `hosts` | required | `read on the hosts and variables to list` |
| `variables` | optional | `read on the hosts and variables to list` |
| `variable_permissions` | optional | `read on the hosts and variables to list` |

`read` shows a resource's metadata and permissions. Fetching a value needs `execute`, which Ilune is
never given. Because Conjur lists only the resources that a caller can read, a complete scan covers
only what Ilune's host can see: a host or variable added after the policy was loaded is missing from
the inventory, and the scan still reports the area `complete`.

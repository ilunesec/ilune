# Delinea Secret Server (experimental)

This connector is experimental, and releases don't include it. Before you follow this page,
[build Ilune with the experimental tag](../../docs/contribute/development.md#experimental-connectors).

Ilune reads the metadata of the secrets its application account can list (name, folder,
template, expiry and whether it is active), the application accounts themselves, and when each
last signed in. The secret search returns summaries, never a field's value. It signs in through
Secret Server's OAuth 2.0 token endpoint. Its application account needs two permissions, which
[Permissions](#permissions) lists.

```yaml
sources:
  my-secret-server:
    integration: "delinea_secret_server"
    credential:
      type: "oauth2_password"
      token_url: "https://example.secretservercloud.com/oauth2/token"
      username: "ilune-scanner"
      secret_env: "ILUNE_DELINEA_PASSWORD"
    hosts: ["example.secretservercloud.com"]
    settings:
      url: "https://example.secretservercloud.com"
    env: "production"
```

`hosts` must list the host of `token_url`, as the token request carries the password. When the
token endpoint is on Secret Server's own host, as above, one host covers both.

## Permissions

For Ilune's application account:

| Area | Need | Permissions |
| --- | --- | --- |
| `secrets` | required | `List on the folders to scan` |
| `application_accounts` | optional | `View Users role permission` |
| `account_usage` | optional | `View Users role permission` |

`List` shows a secret's metadata. `View`, `Edit`, and `Owner` would show its value and are not
needed. Because Secret Server lists only the secrets that the account can list, a complete scan
covers those folders. Who else can use each secret is not read: that needs `Owner` on the secret.

# Akeyless (experimental)

This connector is experimental, and releases don't include it. Before you follow this page,
[build Ilune with the experimental tag](../../docs/contribute/development.md#experimental-connectors).

Ilune reads an Akeyless account's auth methods (the machine identities that sign in), the
metadata of its items, and the paths each auth method's roles allow. It calls only list
operations; Akeyless offers them as POSTs, which the runtime allows by path. It signs in with an
API key auth method whose role allows only list. For the role, see
[Permissions](#permissions).

```yaml
sources:
  my-akeyless:
    integration: "akeyless"
    credential:
      type: "akeyless_api_key"          # or akeyless_jwt with access_id and token_file
      access_id: "p-xxxxxxxxxxxx"
      secret_env: "ILUNE_AKEYLESS_ACCESS_KEY"
    hosts: ["api.akeyless.io"]
    settings:
      api_url: "https://api.akeyless.io"
    env: "production"
```

## Permissions

A role with only `list` rules:

| Area | Need | Permissions |
| --- | --- | --- |
| `auth_methods` | required | `list on auth methods (auth-method-rule /*)` |
| `items` | optional | `list on items (item-rule /*)` |
| `role_rules` | optional | `list on roles (role-rule /*)` |

In Akeyless, `read` on an item reads its value. Ilune's role never has it. Akeyless expects the
token in each request's JSON body. Because Ilune's runtime adds it there, the integration never sees
it.

A role with more than 10,000 pairs of auth methods and path rules does not get any grants: a
`role_too_large` warning names it, and `role_rules` ends `partial` with the reason
`limit_exceeded`, or the reason of another failure in the same area. When the area is partial,
Ilune does not mark its grants absent.

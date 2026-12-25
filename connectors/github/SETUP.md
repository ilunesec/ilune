# GitHub (experimental)

This connector is experimental, and releases don't include it. Before you follow this page,
[build Ilune with the experimental tag](../../docs/contribute/development.md#experimental-connectors).

The `github` integration reads the non-human identities and credentials of one GitHub
organization:

- Installed GitHub Apps
- Members' fine-grained personal access tokens, with their expiry and last use
- The names of Actions secrets at the organization, repository, and environment level
- Deploy keys on the organization's repositories

Ilune signs in as a GitHub App that you create with read-only permissions. Only a GitHub App can
list the organization's tokens.

## What you need

- Owner access to the GitHub organization, to create and install an App.
- A scanner. See [Install](../../docs/get-started/install.md).

## Create a GitHub App

1. Create a GitHub App in the organization with the read-only permissions listed in
   [Permissions](#permissions).
2. Install the App on the organization.
3. Generate a private key for the App and save it to a file that only the scanner can read.
4. Note the App ID and the installation ID.

## Add the source

Add an entry to `ilune.yaml`:

```yaml
sources:
  my-org:
    integration: "github"
    credential:
      type: "github_app"
      app_id: "123456"
      installation_id: "7890123"
      private_key_file: "/path/to/app.pem"
    hosts: ["api.github.com"]
    settings:
      organization: "contoso"
    env: "production"
```

- `app_id` and `installation_id` are the values that you noted when you created the App.
- `private_key_file` is the path to the private key.
- `organization` is the login name of the organization to scan.

## Verify access

1. Predict what Ilune can read:

    ```sh
    ilune check --source my-org
    ```

2. Scan the organization:

    ```sh
    ilune scan --source my-org
    ```

## Permissions

Grant the GitHub App these read-only permissions:

| Area | Need | Permissions |
| --- | --- | --- |
| `app_installations` | required | `Administration (organization): read` |
| `fine_grained_tokens` | optional | `Personal access tokens (organization): read, GitHub App only` |
| `token_usage` | optional | `Personal access tokens (organization): read, GitHub App only` |
| `actions_secrets` | optional | `Secrets (organization): read`, `Secrets (repository): read`, `Environments (repository): read`, `Metadata (repository): read` |
| `deploy_keys` | optional | `Administration (repository): read`, `Metadata (repository): read` |

## Limitations

- GitHub returns only the names and dates of Actions secrets, never their values.
- Repository permissions apply only to the repositories on which you install the App.
- Ilune records a fine-grained token's permissions on the token itself because GitHub grants them
  to the token, not to an identity.

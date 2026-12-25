# GitLab (experimental)

This connector is experimental, and releases don't include it. Before you follow this page,
[build Ilune with the experimental tag](../../docs/contribute/development.md#experimental-connectors).

The `gitlab` integration reads the non-human identities and credentials of one GitLab instance:

- Machine users, which include service accounts and project and group bots
- Every access token, with its expiry and last use
- Deploy keys and deploy tokens
- The names of CI/CD variables

Listing the whole instance requires an administrator's token with only the `read_api` scope.

## What you need

- A GitLab administrator account to create the dedicated user and token.
- A scanner. See [Install](../../docs/get-started/install.md).

## Create the token

1. Create a dedicated administrator user for Ilune. Do not use a person's account.
2. As that user, create a personal access token with the `read_api` scope. On instances that use
   Admin Mode, also select the `admin_mode` scope.
3. Store the token in an environment variable on the scanner, such as `ILUNE_GITLAB_TOKEN`.

## Add the source

Add an entry to `ilune.yaml`:

```yaml
sources:
  my-gitlab:
    integration: "gitlab"
    credential: {type: "bearer_token", secret_env: "ILUNE_GITLAB_TOKEN"}
    hosts: ["gitlab.example.com"]
    settings:
      url: "https://gitlab.example.com"
    env: "production"
```

- `secret_env` names the environment variable that holds the token.
- `hosts` lists the GitLab host. Ilune refuses requests to any other host.
- `url` is the base URL of the GitLab instance.

## Verify access

1. Predict what Ilune can read:

    ```sh
    ilune check --source my-gitlab
    ```

2. Scan the instance:

    ```sh
    ilune scan --source my-gitlab
    ```

## Permissions

Every area lists the whole instance, which GitLab allows only administrators.

| Area | Need | Permissions |
| --- | --- | --- |
| `machine_users` | required | `administrator token with the read_api scope` |
| `access_tokens` | optional | `administrator token with the read_api scope` |
| `token_usage` | optional | `administrator token with the read_api scope` |
| `deploy_keys` | optional | `administrator token with the read_api scope` |
| `deploy_tokens` | optional | `administrator token with the read_api scope` |
| `ci_variables` | optional | `administrator token with the read_api scope` |

## Limitations

- GitLab returns each CI/CD variable value together with its name. Ilune's response type has no
  field for the value, so Ilune discards it unread and records only names, scopes, and flags.
- An administrator token with `read_api` can read the whole instance. Protect the token as you
  would any administrator credential.

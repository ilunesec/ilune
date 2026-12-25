# Google Cloud (experimental)

This connector is experimental, and releases don't include it. Before you follow this page,
[build Ilune with the experimental tag](../../docs/contribute/development.md#experimental-connectors).

The `gcp` integration reads secret metadata from Google Cloud Secret Manager in one project. For
each secret, Ilune records the name, creation date, expiry, and next rotation. From the secret's
IAM policy, it also records the service accounts that can use the secret. Ilune never reads a secret
value.

## What you need

- The ID of the Google Cloud project.
- An identity for Ilune to run as. Ilune signs in with Application Default Credentials, or with a
  credentials file that you name. The file can hold a service account key, a federated workload
  identity configuration, or an impersonation configuration.
- Permission to create a custom role in the project.
- A scanner. See [Install](../../docs/get-started/install.md).

## Grant read access

1. Save the following custom role definition as `ilune-secrets-reader.yaml`:

    ```yaml
    title: Ilune Secret Manager reader
    description: Lists secret metadata and reads secrets' IAM policies. Cannot read values.
    stage: GA
    includedPermissions:
      - secretmanager.secrets.list
      - secretmanager.secrets.getIamPolicy
    ```

2. Create the role in the project. Replace `<project_id>` with the ID of your project:

    ```sh
    gcloud iam roles create iluneSecretManagerReader --project <project_id> --file ilune-secrets-reader.yaml
    ```

3. Grant the role to the identity that Ilune runs as.

Ilune needs a custom role because the built-in Secret Manager Viewer role does not include
`secretmanager.secrets.getIamPolicy`.

## Add the source

Add an entry to `ilune.yaml`:

```yaml
sources:
  my-project:
    integration: "gcp"
    credential: {type: "google_default"}
    hosts: ["secretmanager.googleapis.com"]
    settings:
      project_id: "contoso-prod"
    env: "production"
```

- `credential` uses Application Default Credentials. To use a credentials file instead, add
  `credentials_file: /path/to/wif.json`.
- `project_id` is the ID of the project to scan.

## Verify access

1. Predict what Ilune can read:

    ```sh
    ilune check --source my-project
    ```

2. Scan the project:

    ```sh
    ilune scan --source my-project
    ```

## Permissions

| Area | Need | Permissions |
| --- | --- | --- |
| `secrets` | required | `secretmanager.secrets.list` |
| `secret_access_policies` | optional | `secretmanager.secrets.list`, `secretmanager.secrets.getIamPolicy` |

## Limitations

- These permissions do not read a secret value, which requires `secretmanager.versions.access`.
- Ilune records only service accounts from the IAM policy on a secret, not people or groups.
- Ilune does not read secrets in regional locations.

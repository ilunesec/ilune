# AWS (experimental)

This connector is experimental, and releases don't include it. Before you follow this page,
[build Ilune with the experimental tag](../../docs/contribute/development.md#experimental-connectors).

The `aws` integration reads secret metadata from AWS Secrets Manager in one AWS account. For each
secret in the regions you name, Ilune records the name, dates, rotation settings, and the date the
secret was last read. Ilune calls only the `ListSecrets` operation, which never returns a secret
value, and the runtime refuses any other AWS operation.

## What you need

- The ID of the AWS account and the regions to scan.
- An IAM role or user for Ilune to run as. Ilune signs in with the standard AWS credential chain:
  environment variables, shared configuration (including SSO and assumed roles), web identity
  tokens, and container or instance roles.
- A scanner. See [Install](../../docs/get-started/install.md).

## Grant read access

1. Create an IAM policy that allows only `secretsmanager:ListSecrets`:

    ```json
    {
      "Version": "2012-10-17",
      "Statement": [
        {
          "Sid": "IluneListSecretMetadata",
          "Effect": "Allow",
          "Action": ["secretsmanager:ListSecrets"],
          "Resource": "*"
        }
      ]
    }
    ```

2. Attach the policy to the role or user that Ilune runs as.

## Add the source

Add an entry to `ilune.yaml`:

```yaml
sources:
  my-account:
    integration: "aws"
    credential: {type: "aws_default", profile: "security"}
    hosts: ["secretsmanager.eu-west-1.amazonaws.com", "secretsmanager.us-east-1.amazonaws.com"]
    settings:
      account_id: "000000000000"
      regions: "eu-west-1,us-east-1"
    env: "production"
```

- `profile` selects a named profile from your AWS shared configuration. Omit it to use the default
  credential chain.
- `hosts` lists one Secrets Manager endpoint for each region. Ilune refuses requests to any host
  that this list does not name.
- `regions` is a comma-separated list of the regions to scan.

## Verify access

1. Predict what Ilune can read:

    ```sh
    ilune check --source my-account
    ```

2. Scan the account:

    ```sh
    ilune scan --source my-account
    ```

## Permissions

| Area | Need | Permissions |
| --- | --- | --- |
| `secrets` | required | `secretsmanager:ListSecrets` |
| `secret_access` | optional | `secretsmanager:ListSecrets` |

## Limitations

`ListSecrets` returns metadata only. Ilune lists secrets that use a customer managed AWS Key
Management Service (KMS) key, and it never needs `kms:Decrypt` or `secretsmanager:GetSecretValue`.

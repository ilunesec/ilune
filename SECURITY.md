# Security policy

## Supported versions

Ilune publishes `v0.x` pre-release versions, and security fixes apply to the latest release (or the
`main` branch before the first tagged release). Before reporting an issue found on an older commit,
verify whether it reproduces on the latest commit on `main`.

## Reporting a vulnerability

**Do not report security vulnerabilities in public GitHub issues, pull requests, or discussions.**

Submit reports privately through GitHub Security Advisories:

<https://github.com/ilunesec/ilune/security/advisories/new>

If you cannot use GitHub, send the report by email to <security@ilune.dev>.

Include enough detail to reproduce and evaluate the impact:

- Affected Ilune version or commit SHA
- Description of the vulnerability and potential attacker impact
- Reproduction steps or proof of concept
- Affected connector, target platform, and sanitized `ilune.yaml` structure
- Whether the issue has already been disclosed elsewhere

Never include live credentials, tokens, tenant or subscription UUIDs, or real customer inventory
data in a report.

## Coordinated disclosure

- The maintainer acknowledges reports within 14 days and sends status updates at least every 30
  days until resolved.
- Fixes ship in a tagged release, followed by a published GitHub Security Advisory crediting the
  reporter (unless anonymity is requested).

Allow a reasonable window to release a fix before public disclosure.

## Trust model

An upload can change only the records of its own source. But Ilune combines what its sources
report about the same identity, person or secret. An upload can therefore change what Ilune shows
for another source, including its findings, owners and who has access. This is intended. Protect a
scanner token as carefully as an Operator's API token.

## Scope

Ilune connects to identity and secret platforms in read-only mode and must never mutate upstream
systems or expose secret values. Vulnerabilities in scope include:

- Any write or state modification performed by Ilune against a scanned target source
- Reading, logging, storing, hashing, or emitting a secret, private-key, or token value from a
  scanned source
- Exposure of credentials or inventory records across authorization or workspace boundaries
- Sending a source credential (or credential-bearing sign-in request) to any host outside the
  source entry's `hosts` allowlist in `ilune.yaml` (including via HTTP redirects), other than the
  three documented provider identity chains:
  - `azure` credential types authenticating to `login.microsoftonline.com`, the local Azure managed
    identity endpoint, or the Azure CLI
  - `google_default` authenticating to the endpoints its Google credentials file names
    (`token_uri`, or for an `external_account` file `token_url`,
    `service_account_impersonation_url`, and the `credential_source` URL), `gcloud` application
    default login, or the workload metadata server
  - `aws_default` authenticating via the standard AWS SDK credential chain (AWS STS, IAM Identity
    Center, EC2 instance metadata, or container credentials endpoints)
- Sending an Ilune API token or scanner token from `ilune` to any host other than the configured
  control plane (`server.url`, `--server`, or `ILUNE_SERVER`)
- Any IAM policy or role documented in `docs/connect/` granting broader permissions than its
  accompanying permission table declares
- Exploitable vulnerabilities in dependencies reachable through supported Ilune workflows
- Build or release pipeline flaws capable of tampering with signed release artifacts

Out of scope:

- Issues affecting only superseded versions
- Behavior requiring code modifications or `ilune.yaml` entries with broader hosts or permissions
  than documented
- Upstream vulnerabilities in target identity providers not caused by Ilune
- The local `admin@example.test` account in `deploy/compose.dev.yaml`, whose password is documented
  as public for local development only
- Purely local resource exhaustion that crosses no privilege or security boundary

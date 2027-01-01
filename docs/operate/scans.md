# Investigate a scan

When a scan does not finish `complete`, Ilune reports what went wrong through three signals: the
`ilune` CLI exit code, per-area coverage statuses, and structured run warnings.

## Check the CLI exit code

`ilune scan` and `ilune upload` return the highest-severity exit code across all processed sources:

| Exit code | Meaning | Next step |
| --- | --- | --- |
| `0` | Complete (with or without warnings) | Review any run warnings |
| `1` | Scan failed, or the control plane rejected the uploaded stream | Inspect standard error for the failure reason |
| `2` | Partial run: at least one required area was not `complete` | [Inspect per-area coverage](#inspect-per-area-coverage) |
| `3` | Invalid configuration, token, or source match (nothing scanned or stored for the rejected source) | Run `ilune validate` on `ilune.yaml` and fix the reported field |
| `130` | Canceled by signal (`SIGINT` or `SIGTERM`) | Re-run the scan |

`ilune-server import` follows the same exit codes, except that stream validation failures exit with
`3` rather than `1`. For CI/CD retry timings, see
[Scan from a pipeline](../get-started/pipeline.md#what-an-upload-reports).

## Inspect per-area coverage

Every run records one coverage status for each requested area (`unit` in the API):

| Status | Meaning |
| --- | --- |
| `complete` | Every page of the area was read without error |
| `partial` | Only part of the area was read, so Ilune marks zero records in this area `absent` |
| `skipped` | Area was not read (for example, `permission_missing`, `licence_required`, or `not_listed`) |
| `failed` | Area read failed (`throttled`, `provider_error`, `unreachable`, or `sign_in_failed`) |

Records belonging to a non-`complete` area remain `present` and carry the `unverified` flag until a
later scan reads that area in full. Inspect incomplete areas on the run's page under
**Scanner & Sources** > **History**, in `GET /api/v1/health` (`units_not_complete`), or via
`GET /api/v1/runs/<run_id>`:

```sh
curl -s http://127.0.0.1:8080/api/v1/runs/<run_id> -H "Authorization: Bearer $token" \
  | jq '.coverage[] | select(.status != "complete") | {unit, status, reason, cause}'
```

To test credential permissions interactively before running another full scan, run `ilune check` on
the scanner host. Its output starts with a `Connectivity` section that lists each address that a
scan calls as `connected`, `not connected` with the reason, or `not tested` with the reason.
The addresses that the configuration gives are shown first, and the key vaults after the check.
`connected` means only that the address answered, not that the scanner has permission.

## Inspect run warnings

Warnings report supporting detail gaps (such as unread public-key details on an access-policy vault)
that can occur even when the parent area's record listing is `complete`. View warnings on the run's
detail page in the web interface or query up to the first 1,000 warnings from the API:

```sh
curl -s http://127.0.0.1:8080/api/v1/runs/<run_id> -H "Authorization: Bearer $token" \
  | jq '.warnings[] | {code, unit, count, message}'
```

## Diagnose connection and integration failures

For integration-specific permission errors and warning codes, see the troubleshooting tables on each
connector guide:

- [Microsoft Entra ID troubleshooting](../connect/entra.md#troubleshooting)
- [Azure troubleshooting](../connect/azure.md#troubleshooting)

When an area fails with `reason: "unreachable"`, the scanner received no HTTP response from the
target host (before source permissions were evaluated). Where the network stack identifies the
failure mode, Ilune records one of four `cause` values without storing raw error strings that could
expose internal proxy banners or IP addresses:

| `cause` | Meaning | What to verify |
| --- | --- | --- |
| `connection_refused` | Target host or port rejected the TCP connection | Target service status and endpoint address in `ilune.yaml` |
| `dns` | Hostname lookup failed | Hostname spelling in `ilune.yaml` and DNS resolution on the scanner host |
| `tls_untrusted` | TLS certificate validation failed | Server certificate validity and `ca_file` or system truststore on the scanner host |
| `timeout` | Connection or TLS handshake timed out | Firewall rules, outbound proxy variables (`HTTPS_PROXY`), and target load |

If `cause` is omitted on an `unreachable` area (such as a missing network route or unreachable
proxy), run `ilune check` directly on the scanner host. Its `Connectivity` section says which
address did not answer.

When an area fails with `reason: "sign_in_failed"`, the scanner could not sign in to the source.
The identity provider refused the credential, such as an expired client secret or a deleted
certificate, or the scanner could not reach the provider. An area that was partly read before a
token renewal failed is `partial` with the same reason. The Overview and the **Sources** tab show
**Sign-in failing** for the source. Ilune does not store the provider's error message, so run
`ilune check` on the scanner host to see it. If the provider refused the credential, fix it in the
scanner's `ilune.yaml` or its environment. If the scanner could not reach the provider, check its
network access and proxy settings. Then scan again.

Ilune reports `sign_in_failed` when getting a token or credentials from a separate identity provider
fails: Microsoft Entra ID, Google, the AWS credential chain, or an OAuth 2.0 token endpoint on a
different host than the source. When the scanner signs in at the source's own address, such as a
HashiCorp Vault login, a failed sign-in is reported as `provider_error` or `unreachable`. A
credential that the source itself refuses on a request, such as a revoked access token or AWS access
key, is reported as `permission_missing`.

When an area is `skipped` with `reason: "not_listed"`, an earlier scan named it, but the latest
scan could not finish the listing that names it, such as the Key Vaults of one Azure subscription.
Ilune does not know whether the area still exists, so it keeps the area's records `present` and
their findings open, and does not retire the area. The scan's warnings say what could not be listed.

If a source has zero runs recorded, verify that its assigned scanner is checking in on
**Scanner & Sources** > **Scanners** and inspect the scanner container or CI logs.

## Apply a held reconciliation

When a `complete` scan would mark 100% of present records in an area `absent` (or at least 20
records and more than 25% of the area), Ilune holds back reconciliation for that area, marks it
`held_by_deletion_threshold` on the run, and lists it under `held_units` in `GET /api/v1/health`.

After confirming that the bulk removal in the upstream source is intentional, an Operator or
Administrator can apply the deletion:

- In the web interface, open the source's page under **Scanner & Sources** and select
  **Scan and apply anyway**.

- Through the API, trigger a new scan with override authorization:

    ```sh
    curl -X POST http://127.0.0.1:8080/api/v1/sources/<source_id>/scans \
      -H "Authorization: Bearer $token" -H 'Content-Type: application/json' \
      -d '{"override_deletion_threshold": true}'
    ```

- When uploading a local `.ndjson` file directly, pass `ilune upload --override-deletion-threshold`
  with an Operator or Administrator API token (a scanner token can override the threshold only when
  fulfilling an Operator's override scan request).

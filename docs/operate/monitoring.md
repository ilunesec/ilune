# Watch Ilune with your own monitoring

Use a monitoring tool or a cron job to ask Ilune's API whether something needs your attention. The
control plane does not send messages itself, so your tool raises the alert.

## What you need

- A running control plane, with `curl` and `jq` on the machine that runs the checks.
- An Operator or Administrator to create the token. A Viewer cannot create one.

## Create a token for the checks

Sign in to the web interface as an Operator or Administrator, open **Your settings**, and create an
API token with the **Viewer** role. It can read what these checks need and change nothing. Keep it
in a file that only the monitoring user can read, and load it into `$token`.

A token lasts 90 days at most. Ilune also revokes it if its creator loses access. Then every request
here fails with HTTP `401`, so treat a failed request as an alert, not as "no problems". In a bash
script, this stops at the first request that fails and exits with an error:

```sh
set -euo pipefail
```

[Check the sources](#did-a-source-fail-or-stay-incomplete) also warns you 30 days before the token
expires.

Each command below prints one line for each problem, and nothing if it finds none.

## Are there new serious findings?

This asks for open findings of high severity that Ilune first saw in the past 24 hours:

```sh
since=$(jq -nr 'now - 86400 | todate')
curl -sSfG http://127.0.0.1:8080/api/v1/findings \
  -d severity=high -d state=open -d limit=500 -d "first_seen_after=$since" \
  -H "Authorization: Bearer $token" \
  | jq -r '(.findings[] | "\(.check) \(.object_key), first seen \(.first_seen)"),
      (select(.next_after) | "more than 500 findings: read the next page")'
```

Make the period at least as long as the time between two checks. One response holds at most 500
findings. If there are more, it has `next_after`, which you pass as `after` to read the next page.

`first_seen` is when Ilune first recorded the finding. A finding that was resolved and matches again
keeps that time, so this request leaves it out. To catch those too, leave out `first_seen_after` and
compare the `id` of each finding with the list from your previous check.

## Does a secret expire soon?

This asks for credentials that expire within 30 days:

```sh
curl -sSfG http://127.0.0.1:8080/api/v1/findings \
  -d check=credential_expiring -d state=open -d limit=500 \
  -H "Authorization: Bearer $token" \
  | jq -r '(.findings[] | "\(.object_key) expires \(.detail.expiry)"),
      (select(.next_after) | "more than 500 findings: read the next page")'
```

Ilune updates findings when it scans a source, so a source that is no longer scanned gets no new
ones. When a scan finds that a credential has expired, this finding is resolved and a
`credential_expired` finding of high severity opens, which the first check reports.

## Did a source fail or stay incomplete?

This reads the [health report](health.md#inspect-the-authenticated-health-report):

```sh
curl -sSf http://127.0.0.1:8080/api/v1/health -H "Authorization: Bearer $token" \
  | jq -r '(.sources[] | .name as $name
      | (select(.latest_run == null) | "\($name): never scanned"),
        (select(.latest_run.state | IN("failed", "partial", "cancelled"))
          | ([.latest_run.state, .problem] | map(values) | join(", ")) as $run
          | "\($name): latest run \($run)"),
        (.areas[] | select(.read | not)
          | "\($name): \(.area) not read \(.reasons | join(", "))"),
        (select(.held_units != [])
          | "\($name): removals held in \(.held_units | join(", "))")),
      (.database | select(.reachable | not) | "database: not reachable"),
      (.scheduler | select(.state != "running") | "scheduler: \(.state)"),
      (.api_tokens | select(.expiring > 0) | "tokens expiring within 30 days: \(.expiring)"),
      (.api_tokens | select(.expired_in_use > 0)
        | "expired tokens still in use: \(.expired_in_use)")'
```

`areas` keeps the result of the last scan of each area, so an area stays in the list until a scan
reads it completely, even if later runs did not include it. [Investigate a scan](scans.md) explains
the reasons and the held removals. The report also lists disabled sources.

A source that is no longer scanned, but whose last scan succeeded, is not a problem to this command.
The `read_at` of each entry in `areas` says when that area was last read.

The token counts cover all API and scanner tokens, including the one that runs these checks. To see
which tokens they are, open **User management** > **Tokens** as an Administrator.

## Did a scanner stop reporting?

This asks for scanners that are late, and for scan requests that failed:

```sh
curl -sSf http://127.0.0.1:8080/api/v1/scanners -H "Authorization: Bearer $token" \
  | jq -r '.[] | select(.retired_at == null) | .name as $name
      | (select(.late) | "\($name): late, last contact \(.last_contact_at // "never")"),
        (select(.expected_interval_hours == null)
          | "\($name): no expected interval, so it is never late"),
        (.scan_requests | map(select(.state == "failed" or .state == "uploaded"))
          | group_by(.source_id)[] | max_by(.requested_at) | select(.state == "failed")
          | "\($name): scan request for \(.source_name) failed")'
```

A scanner is `late` when its last contact is older than its expected interval. A contact is a ping
or an upload, and a scanner that never made one is measured from when it was added. To set the
interval, open the scanner under **Scanner & Sources** > **Scanners**, edit it, and choose a value
for **Expected to report**.

A request fails when the scanner picked it up three times without uploading a result. The health
report can still show an earlier, successful run then. A scan that runs and fails shows in the
health report instead. A scanner's `scan_requests` keeps ended requests for seven days.

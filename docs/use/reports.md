# Reports and change history

Ilune provides four pre-built tabular reports on the **Reports** page (`/reports`) for security
reviews, credential rotation campaigns, and compliance audits. Every report can be inspected in the
web interface or exported as a CSV file over the web UI and HTTP API.

## Pre-built reports

Each report reflects the inventory state from the latest reconciled scans across all connected
sources:

| Report | API name | Parameters | Contents |
| --- | --- | --- | --- |
| **Credential expiry** | `credential_expiry` | `window_days`: `30` (default in UI), `60`, or `90` (`90` default in API) | Credentials and secret-store entries that have already expired, expire within the selected window, or have `no expiry`, plus resource keys (such as Azure storage account keys) `not rotated` in the past 90 days |
| **Stale and orphaned NHIs** | `stale_and_orphaned` | None | Present identities unused for 90 or more days, missing an owner, whose owners were removed, or whose human owners are all disabled or deleted, plus a separate section, **Last use unknown**, listing identities whose last use Ilune cannot tell |
| **Privileged NHIs** | `privileged` | None | Every present identity holding a privileged permission or role assignment across connected sources (one row per grant, including `origin`, target scope, an `earlier_read` flag when the grant's area was not complete in the latest scan, and `grant_source`, the source that recorded the grant, which can differ from the identity's `source`) |
| **Changes and coverage** | `changes_and_coverage` | `since`, `until` (defaults to the last 7 days; UI offers `7`, `30`, or `90` days) | Two sections in one table: `change` rows listing every `appeared`, `changed`, `absent`, and `reappeared` record event (with modified field names), followed by `coverage` rows listing every area that was not `complete` in each source's latest run |

## View and export reports

=== "Web interface"

    1. Open **Reports** in the top navigation bar.
    2. Review the row counts and contributing sources for each report, and check any coverage
       notice at the top of the page naming unread or held scan areas.
    3. Select **View** on a report row to inspect its table below the list. For **Credential
       expiry** or **Changes and coverage**, use the window or period selector to adjust the time
       range. Selecting any row linked to an object opens its detail page. Each table shows its
       first 25 rows and, if it has more, how many it has in total.
    4. Select **Download CSV** to export the full report table.

=== "API (`curl`)"

    Any user or API token with at least the `viewer` role can fetch a report as JSON or download it
    as CSV (replace `<report_name>` with `credential_expiry`, `stale_and_orphaned`, `privileged`,
    or `changes_and_coverage`):

    ```sh
    curl -s -H "Authorization: Bearer $token" \
      "http://127.0.0.1:8080/api/v1/reports/credential_expiry?window_days=60" | jq

    curl -s -H "Authorization: Bearer $token" \
      "http://127.0.0.1:8080/api/v1/reports/<report_name>/download" \
      -o "<report_name>.csv"
    ```

    The JSON answer holds every row. With `limit`, it holds at most that many rows of each table
    of the report, and adds `sections`, with the total number of rows of each table, and
    `row_sources`, with the sources of all rows. The tables are `main`, and also
    `usage_not_measured` in the stale and orphaned report, `earlier_read` in the privileged report
    and `coverage` in the changes and coverage report. The CSV download takes no limit.

## Audit guarantees on CSV exports

Ilune applies three safeguards so exported CSV reports stand up as audit evidence:

- **Coverage disclosure:** the **Changes and coverage** report appends every non-`complete` area
  from each source's latest scan directly into the exported CSV, and the **Privileged NHIs** report
  marks grants retained from an incomplete or threshold-held scan with `earlier_read=true`. The
  other CSV reports carry no coverage rows. Every CSV download returns an `Ilune-Report-Coverage`
  header, which is `incomplete` when any source's latest scan was not complete or there are no
  sources.
- **Spreadsheet formula neutralization:** when writing CSV output, Ilune prefixes any cell beginning
  with `=`, `+`, `-`, `@`, a tab, or a carriage return with a single quotation mark (`'`) so
  untrusted display names from scanned directories cannot run formulas when opened in spreadsheet
  software.
- **Download audit trail:** Ilune records an audit log event (readable by Administrators under
  **User management** > **Audit** or `GET /api/v1/audit`) when a user or API token downloads a CSV
  report. If the audit log cannot be written, the download still succeeds and `ilune-server` logs
  the error instead, so check the server log for gaps.

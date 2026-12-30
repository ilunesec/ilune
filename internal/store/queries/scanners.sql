-- name: CreateScanner :one
INSERT INTO scanners (workspace_id, name, environment, expected_interval_hours, created_by)
VALUES (sqlc.arg(workspace_id), sqlc.arg(name), sqlc.arg(environment),
        sqlc.narg(expected_interval_hours), sqlc.arg(created_by))
RETURNING id;

-- name: ListScanners :many
-- Scanners, newest first, or only the one with this id.
SELECT * FROM scanners
WHERE sqlc.narg(id)::uuid IS NULL OR id = sqlc.narg(id)
ORDER BY created_at DESC;

-- name: ScannerTokenExpiries :many
-- When the latest usable token of each scanner expires. Scanners without one are
-- left out.
SELECT scanner_id::uuid AS scanner_id, max(expires_at)::timestamptz AS expires_at
FROM api_tokens
WHERE scanner_id = ANY(sqlc.arg(scanner_ids)::uuid[])
  AND revoked_at IS NULL AND expires_at > now()
GROUP BY scanner_id;

-- name: LockScanner :one
-- Locks an active scanner until the transaction ends.
SELECT id, name FROM scanners
WHERE id = sqlc.arg(id) AND retired_at IS NULL
FOR UPDATE;

-- name: UpdateScanner :exec
UPDATE scanners
SET name = sqlc.arg(name), environment = sqlc.arg(environment),
    expected_interval_hours = sqlc.narg(expected_interval_hours)
WHERE id = sqlc.arg(id);

-- name: ScannerTokenMayUpload :one
-- Reports whether a scanner token may still upload to the source. All of these
-- must be true:
--   - the token is not revoked or expired
--   - its creator still has at least the token's role
--   - the scanner is not retired
--   - the source is on the scanner's list
-- An upload can run for many minutes, so this is checked before each write.
-- Expiry uses clock_timestamp, because the transaction may have waited for a
-- lock.
SELECT EXISTS (
    SELECT 1 FROM api_tokens t
    JOIN users u ON u.workspace_id = t.workspace_id AND u.issuer = t.creator_issuer
                AND u.subject = t.creator_subject
    JOIN scanners s ON s.workspace_id = t.workspace_id AND s.id = t.scanner_id
    JOIN scanner_sources ss ON ss.workspace_id = s.workspace_id AND ss.scanner_id = s.id
    WHERE t.id = sqlc.arg(token_id) AND t.revoked_at IS NULL
      AND t.expires_at > clock_timestamp()
      AND array_position(ARRAY['viewer', 'operator', 'administrator'], u.role)
          >= array_position(ARRAY['viewer', 'operator', 'administrator'], t.role)
      AND s.retired_at IS NULL AND ss.source_id = sqlc.arg(source_id)
)::boolean AS allowed;

-- name: RetireScanner :execrows
UPDATE scanners SET retired_at = now()
WHERE id = sqlc.arg(id) AND retired_at IS NULL;

-- name: RetireScannersWithoutTokens :many
-- Retires the scanners of the revoked tokens if they have no usable token left. A
-- scanner normally has one token, but after a replacement the old one works for
-- up to a day.
UPDATE scanners s SET retired_at = now()
WHERE s.retired_at IS NULL
  AND s.id IN (SELECT t.scanner_id FROM api_tokens t
               WHERE t.id = ANY(sqlc.arg(token_ids)::uuid[]) AND t.scanner_id IS NOT NULL)
  AND NOT EXISTS (SELECT 1 FROM api_tokens t
                  WHERE t.workspace_id = s.workspace_id AND t.scanner_id = s.id
                    AND t.revoked_at IS NULL AND t.expires_at > now())
RETURNING s.id;

-- name: LockScannersOfTokens :exec
-- Locks the scanners of these tokens, so that revoking a token and replacing it
-- cannot happen at the same time.
SELECT s.id FROM scanners s
WHERE s.retired_at IS NULL
  AND s.id IN (SELECT t.scanner_id FROM api_tokens t
               WHERE t.id = ANY(sqlc.arg(token_ids)::uuid[]) AND t.scanner_id IS NOT NULL)
ORDER BY s.id
FOR UPDATE OF s;

-- name: LockScannersOfCreator :exec
-- Locks the scanners of a person's tokens before the tokens are revoked.
SELECT s.id FROM scanners s
WHERE s.retired_at IS NULL
  AND s.id IN (SELECT t.scanner_id FROM api_tokens t
               WHERE t.creator_issuer = sqlc.arg(creator_issuer)
                 AND t.creator_subject = sqlc.arg(creator_subject) AND t.scanner_id IS NOT NULL)
ORDER BY s.id
FOR UPDATE OF s;

-- name: RevokeScannerTokens :many
-- usable is false for a token that had already expired. It uses clock_timestamp,
-- because the transaction may have waited for the scanner's lock.
UPDATE api_tokens SET revoked_at = now()
WHERE scanner_id = sqlc.arg(scanner_id) AND revoked_at IS NULL
RETURNING id, (expires_at > clock_timestamp())::boolean AS usable;

-- name: ShortenScannerTokens :exec
-- Makes the scanner's tokens expire at until, so that a replaced token keeps
-- working while the pipeline secret is updated.
UPDATE api_tokens SET expires_at = LEAST(expires_at, sqlc.arg(until)::timestamptz)
WHERE scanner_id = sqlc.arg(scanner_id) AND revoked_at IS NULL AND expires_at > now();

-- name: ScannerSources :many
-- The sources on the scanners' lists, with when each was last reported.
SELECT ss.scanner_id, ss.source_id, src.name, src.integration, ss.reported_at,
       ss.sign_in_result, ss.sign_in_checked_at
FROM scanner_sources ss
JOIN sources src ON src.workspace_id = ss.workspace_id AND src.id = ss.source_id
WHERE ss.scanner_id = ANY(sqlc.arg(scanner_ids)::uuid[])
ORDER BY src.name;

-- name: AddScannerSources :exec
INSERT INTO scanner_sources (workspace_id, scanner_id, source_id)
SELECT sqlc.arg(workspace_id), sqlc.arg(scanner_id), unnest(sqlc.arg(source_ids)::uuid[])
ON CONFLICT DO NOTHING;

-- name: RemoveScannerSourcesExcept :exec
DELETE FROM scanner_sources
WHERE scanner_id = sqlc.arg(scanner_id) AND NOT source_id = ANY(sqlc.arg(keep)::uuid[]);

-- name: RecordScannerContact :exec
-- Stores what a scanner reported, which is not verified. Missing values stay as
-- they were. An upload reports no sources, so not_allowed stays as the last ping
-- set it.
UPDATE scanners
SET last_contact_at = now(),
    reported_version = COALESCE(sqlc.narg(version), reported_version),
    reported_host = COALESCE(sqlc.narg(host), reported_host),
    not_allowed = COALESCE(sqlc.narg(not_allowed)::jsonb, not_allowed)
WHERE id = sqlc.arg(id);

-- name: MarkReportedSources :exec
-- A ping lists every source in the scanner's file. Those are configured, and the
-- others are not detected.
UPDATE scanner_sources
SET reported_at = CASE WHEN source_id = ANY(sqlc.arg(reported)::uuid[]) THEN now() END
WHERE scanner_id = sqlc.arg(scanner_id);

-- name: MarkUploadedSource :exec
-- An upload shows that the scanner scans this source. It says nothing about the
-- others, so they stay as they were.
UPDATE scanner_sources
SET reported_at = now()
WHERE scanner_id = sqlc.arg(scanner_id) AND source_id = sqlc.arg(source_id);

-- name: RecordCheckedSignIn :exec
-- A sign-in that ilune tested age_seconds ago. A newer result stays.
UPDATE scanner_sources
SET sign_in_result = sqlc.arg(result)::text,
    sign_in_checked_at = now() - make_interval(secs => sqlc.arg(age_seconds)::integer)
WHERE scanner_id = sqlc.arg(scanner_id) AND source_id = sqlc.arg(source_id)
  AND (sign_in_checked_at IS NULL
       OR sign_in_checked_at < now() - make_interval(secs => sqlc.arg(age_seconds)::integer));

-- name: RecordScannedSignIn :exec
-- A sign-in that an uploaded run shows, as of when its scan finished. A newer
-- result stays. At the same time the run wins, because it read the source.
-- Ingest never stores a finish time later than now, so a scanner's fast clock
-- cannot date a result in the future.
UPDATE scanner_sources ss
SET sign_in_result = sqlc.arg(result)::text, sign_in_checked_at = r.finished_at
FROM scan_runs r
WHERE r.id = sqlc.arg(run_id) AND ss.workspace_id = r.workspace_id
  AND ss.source_id = r.source_id AND ss.scanner_id = sqlc.arg(scanner_id)
  AND (ss.sign_in_checked_at IS NULL OR ss.sign_in_checked_at <= r.finished_at);

-- name: OpenScanRequest :exec
-- Opens a request from a person. If one is already open, it takes the new
-- override.
INSERT INTO scan_requests (workspace_id, scanner_id, source_id, requested_by,
                           override_deletion_threshold, trigger)
VALUES (sqlc.arg(workspace_id), sqlc.arg(scanner_id), sqlc.arg(source_id),
        sqlc.arg(requested_by), sqlc.arg(override_deletion_threshold), 'on_demand')
ON CONFLICT (workspace_id, scanner_id, source_id) WHERE closed_at IS NULL
DO UPDATE SET override_deletion_threshold = EXCLUDED.override_deletion_threshold;

-- name: OpenSourceScanRequests :many
-- Opens a request for each active scanner that has the source. The first upload
-- of the source closes all of them.
INSERT INTO scan_requests (workspace_id, scanner_id, source_id, requested_by, trigger,
                           override_deletion_threshold)
SELECT ss.workspace_id, ss.scanner_id, ss.source_id, sqlc.arg(requested_by), sqlc.arg(trigger),
       sqlc.arg(override_deletion_threshold)
FROM scanner_sources ss
JOIN scanners sc ON sc.workspace_id = ss.workspace_id AND sc.id = ss.scanner_id
WHERE ss.source_id = sqlc.arg(source_id) AND sc.retired_at IS NULL
ON CONFLICT (workspace_id, scanner_id, source_id) WHERE closed_at IS NULL DO NOTHING
RETURNING id, scanner_id;

-- name: OpenRequestOfSource :one
-- One open request of the source, if any.
SELECT id FROM scan_requests
WHERE source_id = sqlc.arg(source_id) AND closed_at IS NULL
ORDER BY requested_at
LIMIT 1;

-- name: OverrideRequestOf :one
-- The scanner's open request that asks to override the deletion threshold. A
-- scanner can override only with such a request from an Operator, never by
-- itself.
SELECT id FROM scan_requests
WHERE scanner_id = sqlc.arg(scanner_id) AND source_id = sqlc.arg(source_id)
  AND closed_at IS NULL AND override_deletion_threshold;

-- name: ScanRequestAsksOverride :one
-- Reports whether the request is still open and still asks for the override. An
-- Operator may cancel it or remove the override before the upload reconciles.
SELECT EXISTS (
    SELECT 1 FROM scan_requests
    WHERE id = sqlc.arg(id) AND closed_at IS NULL AND override_deletion_threshold
)::boolean AS asks;

-- name: GetScanRequests :many
-- Requests by ID, with the source name.
SELECT r.id, r.scanner_id, r.source_id, src.name AS source_name, r.requested_by,
       r.requested_at, r.override_deletion_threshold, r.tries, r.closed_at, r.outcome, r.trigger
FROM scan_requests r
JOIN sources src ON src.workspace_id = r.workspace_id AND src.id = r.source_id
WHERE r.id = ANY(sqlc.arg(ids)::uuid[])
ORDER BY r.requested_at DESC, r.id;

-- name: LinkRunToScanRequest :exec
-- Links a run to the request its upload fulfils, and takes the request's trigger.
-- Other uploads keep the trigger upload.
UPDATE scan_runs r
SET scan_request_id = q.id, trigger = q.trigger
FROM scan_requests q
WHERE r.id = sqlc.arg(run_id) AND q.workspace_id = r.workspace_id
  AND q.scanner_id = sqlc.arg(scanner_id) AND q.source_id = r.source_id
  AND q.closed_at IS NULL;

-- name: CloseSourceScanRequests :exec
-- Closes all open requests of the source. The outcome is uploaded, when an upload
-- fulfils them, or cancelled, when the source is disabled or deleted.
UPDATE scan_requests SET closed_at = now(), outcome = sqlc.arg(outcome)::text
WHERE source_id = sqlc.arg(source_id) AND closed_at IS NULL;

-- name: CancelScanRequest :many
-- Cancels a request and the other open requests of the same source, because a
-- scan is requested for a source, not for one scanner. Closed requests are not
-- changed.
UPDATE scan_requests r SET closed_at = now(), outcome = 'cancelled'
FROM scan_requests asked
WHERE asked.id = sqlc.arg(id) AND asked.closed_at IS NULL
  AND r.workspace_id = asked.workspace_id AND r.source_id = asked.source_id
  AND r.closed_at IS NULL
RETURNING r.id, r.source_id;

-- name: ListScanRequests :many
-- Open requests of the scanners, and those closed since since.
SELECT r.id, r.scanner_id, r.source_id, src.name AS source_name, r.requested_by,
       r.requested_at, r.override_deletion_threshold, r.tries, r.closed_at, r.outcome, r.trigger
FROM scan_requests r
JOIN sources src ON src.workspace_id = r.workspace_id AND src.id = r.source_id
WHERE r.scanner_id = ANY(sqlc.arg(scanner_ids)::uuid[])
  AND (r.closed_at IS NULL OR r.closed_at >= sqlc.arg(since)::timestamptz)
ORDER BY r.requested_at DESC;

-- name: FailExhaustedScanRequests :exec
-- Fails the open requests that were sent max_tries times without an upload.
UPDATE scan_requests SET closed_at = now(), outcome = 'failed'
WHERE scanner_id = sqlc.arg(scanner_id) AND closed_at IS NULL
  AND tries >= sqlc.arg(max_tries)::integer;

-- name: CancelUnscannedScanRequests :exec
-- Cancels open requests for sources that are disabled or past their end date
-- (UTC). Nothing else closes them. The scheduler runs this every tick, so a
-- source that is enabled again before then keeps its request.
UPDATE scan_requests r SET closed_at = now(), outcome = 'cancelled'
FROM sources src
WHERE r.closed_at IS NULL
  AND src.workspace_id = r.workspace_id AND src.id = r.source_id
  AND (NOT src.enabled OR src.ends_on < (now() AT TIME ZONE 'UTC')::date);

-- name: UnscannableSources :many
-- The given sources that are disabled or past their end date.
SELECT id, name, (NOT enabled)::boolean AS disabled FROM sources
WHERE id = ANY(sqlc.arg(ids)::uuid[])
  AND (NOT enabled OR ends_on < (now() AT TIME ZONE 'UTC')::date);

-- name: DeliverScanRequests :many
-- Returns the scanner's open requests for its reply, and counts a try if
-- count_try is set. Disabled and ended sources are never sent.
-- CancelUnscannedScanRequests cancels their requests.
UPDATE scan_requests r
SET tries = r.tries + CASE WHEN sqlc.arg(count_try)::boolean THEN 1 ELSE 0 END
FROM sources src
WHERE r.scanner_id = sqlc.arg(scanner_id) AND r.closed_at IS NULL
  AND src.workspace_id = r.workspace_id AND src.id = r.source_id AND src.enabled
  AND (src.ends_on IS NULL OR src.ends_on >= (now() AT TIME ZONE 'UTC')::date)
RETURNING src.name AS source_name, r.override_deletion_threshold;

-- name: CloseScanRequests :exec
-- Closes the scanner's open requests for these sources, or for all sources if
-- none are given.
UPDATE scan_requests SET closed_at = now(), outcome = sqlc.arg(outcome)
WHERE scanner_id = sqlc.arg(scanner_id) AND closed_at IS NULL
  AND (cardinality(sqlc.arg(source_ids)::uuid[]) = 0
       OR source_id = ANY(sqlc.arg(source_ids)::uuid[]));

-- name: CloseScanRequestsOfRemovedSources :exec
-- Cancels requests for sources that are no longer on the scanner's list.
UPDATE scan_requests r SET closed_at = now(), outcome = 'cancelled'
WHERE r.scanner_id = sqlc.arg(scanner_id) AND r.closed_at IS NULL
  AND NOT EXISTS (SELECT 1 FROM scanner_sources ss
                  WHERE ss.workspace_id = r.workspace_id AND ss.scanner_id = r.scanner_id
                    AND ss.source_id = r.source_id);

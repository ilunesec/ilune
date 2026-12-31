-- The control plane never runs a scan. Its scheduler holds a lock, writes a
-- heartbeat and opens scan requests for due sources. Scanners get them in ping
-- replies.

-- name: ActiveRun :one
-- The unfinished run of the source, if any.
SELECT id FROM scan_runs
WHERE source_id = sqlc.arg(source_id)
  AND state = 'running';

-- name: ScheduledSources :many
-- When each scheduled source is next due: one interval after its last scheduled
-- request or the start of its last scan that read something, whichever is later,
-- or from its creation if it has neither. The scheduler and the next scan shown
-- to people both read this.
--
-- A scan that answers a request does not count, or each request would be later
-- than the last. It does count if it started an interval or more after the
-- request, because an offline scanner would otherwise be asked again at once.
--
-- Older runs cannot put off a request, so only the last interval is read. A
-- scanner's clock may be fast, so a start is never later than its upload.
SELECT id, name, schedule_interval_hours, next_scan_at, (next_scan_at <= now())::boolean AS due
FROM (
    SELECT s.id, s.name, s.schedule_interval_hours,
           coalesce(
               greatest(asked.at, CASE
                   WHEN scan.trigger <> 'scheduled'
                        OR scan.at >= asked.at + every.length THEN scan.at
               END) + every.length,
               s.created_at)::timestamptz AS next_scan_at
    FROM sources s
    CROSS JOIN LATERAL (
        SELECT make_interval(hours => s.schedule_interval_hours) AS length) every
    CROSS JOIN LATERAL (
        SELECT max(q.requested_at) AS at FROM scan_requests q
        WHERE q.workspace_id = s.workspace_id AND q.source_id = s.id
          AND q.trigger = 'scheduled') asked
    LEFT JOIN LATERAL (
        SELECT r.trigger, least(r.started_at, r.created_at) AS at FROM scan_runs r
        WHERE r.workspace_id = s.workspace_id AND r.source_id = s.id
          AND r.state IN ('complete', 'complete_with_warnings', 'partial')
          AND r.created_at > now() - every.length
        ORDER BY r.created_at DESC, r.id DESC
        LIMIT 1) scan ON true
    WHERE s.deleted_at IS NULL AND s.enabled AND s.schedule_enabled
      AND (s.ends_on IS NULL OR s.ends_on >= (now() AT TIME ZONE 'UTC')::date)
      AND EXISTS (SELECT 1 FROM scanner_sources ss
                  JOIN scanners sc ON sc.workspace_id = ss.workspace_id AND sc.id = ss.scanner_id
                  WHERE ss.workspace_id = s.workspace_id AND ss.source_id = s.id
                    AND sc.retired_at IS NULL)
) scheduled
ORDER BY name;

-- name: Heartbeat :exec
INSERT INTO worker_status (workspace_id, instance, started_at, heartbeat_at)
VALUES (sqlc.arg(workspace_id), sqlc.arg(instance), sqlc.arg(started_at), now())
ON CONFLICT (workspace_id) DO UPDATE
SET instance = EXCLUDED.instance, started_at = EXCLUDED.started_at, heartbeat_at = now();

-- name: GetWorkerStatus :one
SELECT instance, started_at, heartbeat_at FROM worker_status;

-- name: LockSource :one
-- Locks the source, as NextRunSequence does for uploads. This stops two callers
-- from both finding no active run and both requesting a scan. ended is true if
-- the source is past its end date (UTC).
SELECT id,
       (ends_on IS NOT NULL AND ends_on < (now() AT TIME ZONE 'UTC')::date)::boolean AS ended,
       enabled
FROM sources WHERE id = sqlc.arg(id) AND deleted_at IS NULL FOR UPDATE;

-- name: SetSchedule :one
UPDATE sources
SET schedule_enabled = sqlc.arg(enabled), schedule_interval_hours = sqlc.arg(interval_hours),
    updated_at = now()
WHERE id = sqlc.arg(id) AND deleted_at IS NULL
RETURNING id;

-- name: LatestRuns :many
-- The latest run of each source, with the error of its latest attempt.
SELECT DISTINCT ON (r.source_id) r.source_id, r.id, r.state, r.coverage, r.finished_at,
       (SELECT a.error FROM job_attempts a WHERE a.run_id = r.id
        ORDER BY a.number DESC LIMIT 1) AS attempt_error
FROM scan_runs r
ORDER BY r.source_id, r.sequence DESC;

-- name: OwnerStatesUnread :many
-- The sources whose latest scan with human owners read none of their account states. A scan
-- without human owners, such as one of other areas, does not change the answer.
SELECT source_id FROM (
    SELECT DISTINCT ON (source_id) source_id,
           (statistics->>'owner_states_unread')::boolean AS unread
    FROM scan_runs
    WHERE statistics ? 'owner_states_unread'
    ORDER BY source_id, sequence DESC
) latest
WHERE unread;

-- name: AreaInstances :many
-- Every area instance of every source, with its latest status, latest complete
-- read and the reason it was not complete. Retired instances are left out. The
-- server groups the rows into areas. Each run's coverage is expanded once, and
-- only if an instance was not complete in it. If the run of a complete read is
-- still finishing, the read counts from the run's start.
WITH reasons AS (
    SELECT r.workspace_id, r.id AS run_id, c->>'unit' AS unit,
           COALESCE(NULLIF(c->>'reason', ''),
                    CASE WHEN c->>'reconciliation' = 'run_not_reconcilable'
                         THEN 'run_not_reconcilable' END) AS reason
    FROM scan_runs r
    CROSS JOIN LATERAL jsonb_array_elements(COALESCE(r.coverage, '[]'::jsonb)) c
    WHERE r.id IN (SELECT last_run FROM unit_status
                   WHERE last_status <> 'complete' AND retired_run IS NULL)
)
SELECT us.source_id, us.unit, us.last_status,
       cr.id AS complete_run, cr.finished_at AS complete_finished_at,
       cr.started_at AS complete_started_at,
       (CASE WHEN us.last_status = 'complete' THEN '' ELSE COALESCE(rs.reason, '') END)::text
           AS reason
FROM unit_status us
LEFT JOIN scan_runs cr ON cr.workspace_id = us.workspace_id AND cr.id = us.last_complete_run
LEFT JOIN reasons rs ON rs.workspace_id = us.workspace_id AND rs.run_id = us.last_run
                    AND rs.unit = us.unit
WHERE us.retired_run IS NULL
ORDER BY us.source_id, us.unit;

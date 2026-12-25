-- name: CreateRun :one
INSERT INTO scan_runs (workspace_id, source_id, sequence, trigger, actor, state,
                       requested_scope, started_at, client_address, client_agent,
                       reported_host, reported_ci_job_url)
VALUES (sqlc.arg(workspace_id), sqlc.arg(source_id), sqlc.arg(sequence),
        sqlc.arg(trigger), sqlc.arg(actor), 'running', sqlc.arg(requested_scope),
        sqlc.arg(started_at), sqlc.narg(client_address), sqlc.narg(client_agent),
        sqlc.narg(reported_host), sqlc.narg(reported_ci_job_url))
RETURNING id;

-- name: LatestFinishedRun :one
-- The finish time of the latest finished run that scanned.
SELECT finished_at FROM scan_runs
WHERE source_id = sqlc.arg(source_id) AND finished_at IS NOT NULL
  AND started_at IS NOT NULL
ORDER BY sequence DESC
LIMIT 1;

-- name: FinishRun :exec
UPDATE scan_runs
SET state = sqlc.arg(state),
    coverage = sqlc.arg(coverage), statistics = sqlc.arg(statistics),
    finished_at = sqlc.arg(finished_at)
WHERE id = sqlc.arg(id);

-- name: InsertRunWarnings :exec
-- Stores the warnings of a run in order. Running it again adds nothing.
INSERT INTO run_warnings (workspace_id, run_id, position, code, unit, message, count)
SELECT sqlc.arg(workspace_id), sqlc.arg(run_id), (w.position - 1)::integer, w.value->>'code',
       NULLIF(w.value->>'unit', ''), w.value->>'message', (w.value->>'count')::integer
FROM jsonb_array_elements(sqlc.arg(warnings)::jsonb) WITH ORDINALITY AS w(value, position)
ON CONFLICT DO NOTHING;

-- name: ListRunWarnings :many
SELECT code, unit, message, count FROM run_warnings
WHERE run_id = sqlc.arg(run_id)
ORDER BY position;

-- name: CreateAttempt :one
INSERT INTO job_attempts (workspace_id, run_id, number, state)
VALUES (sqlc.arg(workspace_id), sqlc.arg(run_id), sqlc.arg(number), 'running')
RETURNING id;

-- name: FinishAttempt :exec
UPDATE job_attempts
SET state = sqlc.arg(state), error = sqlc.narg(error), finished_at = now()
WHERE id = sqlc.arg(id);

-- name: AcceptBatch :execrows
-- No row changes if the batch was already accepted.
INSERT INTO ingestion_batches (workspace_id, attempt_id, sequence, record_count)
VALUES (sqlc.arg(workspace_id), sqlc.arg(attempt_id), sqlc.arg(sequence), sqlc.arg(record_count))
ON CONFLICT DO NOTHING;

-- name: GetRun :one
SELECT state, sequence, trigger, coverage, finished_at
FROM scan_runs
WHERE id = sqlc.arg(id);

-- name: FailAbandonedRuns :many
-- Fails runs that stored nothing for idle_seconds, for example because the
-- process died. They would block every later upload of the source. The finish
-- time is set to the scan's start, so that the same file can be sent again.
UPDATE scan_runs r
SET state = 'failed', finished_at = coalesce(r.started_at, r.created_at)
WHERE r.source_id = sqlc.arg(source_id)
  AND r.state = 'running'
  AND greatest(r.created_at, (
        SELECT max(b.accepted_at)
        FROM ingestion_batches b
        JOIN job_attempts a ON a.workspace_id = b.workspace_id AND a.id = b.attempt_id
        WHERE a.run_id = r.id))
      < now() - make_interval(secs => sqlc.arg(idle_seconds)::double precision)
RETURNING r.id;

-- name: FailAbandonedAttempts :exec
UPDATE job_attempts
SET state = 'failed', error = sqlc.arg(error), finished_at = now()
WHERE run_id = ANY(sqlc.arg(run_ids)::uuid[]) AND state = 'running';

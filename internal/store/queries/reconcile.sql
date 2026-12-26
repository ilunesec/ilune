-- name: GetUnitStatus :one
SELECT first_complete_run FROM unit_status
WHERE source_id = sqlc.arg(source_id) AND unit = sqlc.arg(unit);

-- name: SetUnitStatus :exec
INSERT INTO unit_status (workspace_id, source_id, unit, last_run, asserted_run, last_status,
                         first_complete_run, last_complete_run)
VALUES (sqlc.arg(workspace_id), sqlc.arg(source_id), sqlc.arg(unit), sqlc.arg(run_id),
        sqlc.arg(run_id), sqlc.arg(status), sqlc.narg(complete_run), sqlc.narg(complete_run))
ON CONFLICT (workspace_id, source_id, unit) DO UPDATE
SET last_run = EXCLUDED.last_run, asserted_run = EXCLUDED.asserted_run,
    last_status = EXCLUDED.last_status,
    first_complete_run = COALESCE(unit_status.first_complete_run, EXCLUDED.first_complete_run),
    last_complete_run = COALESCE(EXCLUDED.last_complete_run, unit_status.last_complete_run),
    retired_run = NULL, held_run = NULL;

-- name: SetUnreconciledUnitStatus :exec
-- Records a unit of a run that may not be reconciled. A unit without a row gets
-- one. An existing row changes only if lower is set, and then only its last run
-- and status.
INSERT INTO unit_status (workspace_id, source_id, unit, last_run, asserted_run, last_status)
VALUES (sqlc.arg(workspace_id), sqlc.arg(source_id), sqlc.arg(unit), sqlc.arg(run_id),
        sqlc.arg(run_id), sqlc.arg(status))
ON CONFLICT (workspace_id, source_id, unit) DO UPDATE
SET last_run = EXCLUDED.last_run, last_status = EXCLUDED.last_status
WHERE sqlc.arg(lower)::boolean;

-- name: CountUnitPresence :one
-- Counts the present records of a unit, and those that neither this run nor a
-- later one has seen.
SELECT count(*) AS present,
       count(*) FILTER (WHERE last_seen_sequence < sqlc.arg(sequence)) AS unseen
FROM records
WHERE source_id = sqlc.arg(source_id) AND unit = sqlc.arg(unit) AND presence = 'present';

-- name: MarkUnitUnseenAbsent :one
-- Marks absent the records of a unit that neither this run nor a later one has
-- seen. It records an event for each, except usage. subjects are the identities
-- whose grants or usage were marked. Their findings in other sources must be
-- evaluated again.
WITH marked AS (
    UPDATE records r SET presence = 'absent'
    WHERE r.source_id = sqlc.arg(source_id) AND r.unit = sqlc.arg(unit)
      AND r.presence = 'present' AND r.last_seen_sequence < sqlc.arg(sequence)
    RETURNING r.workspace_id, r.source_id, r.record_type, r.key, r.kind, r.from_key
), events AS (
    INSERT INTO change_events (workspace_id, source_id, run_id, record_type, key, event)
    SELECT m.workspace_id, m.source_id, sqlc.arg(run_id)::uuid, m.record_type, m.key, 'absent'
    FROM marked m
    WHERE m.record_type <> 'usage'
    RETURNING 1
)
SELECT (SELECT count(*) FROM marked) AS absent, (SELECT count(*) FROM events) AS events,
       ARRAY(SELECT DISTINCT CASE WHEN m.record_type = 'usage' THEN m.key ELSE m.from_key END
             FROM marked m
             WHERE m.record_type = 'usage'
                OR (m.record_type = 'relationship' AND m.kind = 'has_permission'))::text[]
           AS subjects;

-- name: ListSourceUnits :many
-- Every coverage unit instance that the source has had. It returns whether the
-- instance is retired, and the numbers of the runs that last asserted it and
-- retired it (0 if not retired). Marking it as not listed does not count as
-- asserting it.
SELECT us.unit, (us.retired_run IS NOT NULL)::boolean AS retired,
       coalesce(lr.sequence, 0)::bigint AS last_sequence,
       coalesce(rr.sequence, 0)::bigint AS retired_sequence
FROM unit_status us
LEFT JOIN scan_runs lr ON lr.workspace_id = us.workspace_id AND lr.id = us.asserted_run
LEFT JOIN scan_runs rr ON rr.workspace_id = us.workspace_id AND rr.id = us.retired_run
WHERE us.source_id = sqlc.arg(source_id) ORDER BY us.unit;

-- name: RetireUnits :exec
-- Retires fan-out instances that a complete discovery no longer lists, so they
-- are left out of area coverage until asserted again. An instance that was
-- already retired keeps its first run. A hold is removed.
UPDATE unit_status SET retired_run = sqlc.arg(run_id)::uuid, held_run = NULL
WHERE source_id = sqlc.arg(source_id) AND unit = ANY(sqlc.arg(units)::text[])
  AND retired_run IS NULL;

-- name: HoldRetirements :exec
-- Stores that the deletion threshold held the retirement of these instances, so
-- that coverage shows them as held. An instance that is already held keeps its
-- first run.
UPDATE unit_status SET held_run = COALESCE(held_run, sqlc.arg(run_id)::uuid)
WHERE source_id = sqlc.arg(source_id) AND unit = ANY(sqlc.arg(units)::text[])
  AND retired_run IS NULL;

-- name: MarkUnitsNotListed :exec
-- Marks instances that an incomplete discovery did not list as not read in this
-- run. Their records, last complete read and asserted_run stay as they were, and
-- a hold stays. Retired instances are not changed.
UPDATE unit_status SET last_run = sqlc.arg(run_id)::uuid, last_status = 'skipped'
WHERE source_id = sqlc.arg(source_id) AND unit = ANY(sqlc.arg(units)::text[])
  AND retired_run IS NULL;

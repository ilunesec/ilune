-- name: UpsertDailyCounts :exec
-- Stores today's counts (UTC) for the source. They are zero if it has no present
-- identity. A later evaluation on the same day replaces them.
INSERT INTO daily_counts (workspace_id, source_id, day, identities, high, medium, low,
                          privileged, agents, external)
SELECT s.workspace_id, s.id, (now() AT TIME ZONE 'UTC')::date,
       count(i.key)::integer,
       (count(i.key) FILTER (WHERE a.severity_rank = 3))::integer,
       (count(i.key) FILTER (WHERE a.severity_rank = 2))::integer,
       (count(i.key) FILTER (WHERE a.severity_rank = 1))::integer,
       (count(i.key) FILTER (WHERE a.privileged))::integer,
       (count(i.key) FILTER (WHERE i.content->>'agent' = 'true'))::integer,
       (count(i.key) FILTER (WHERE i.content->>'origin' = 'third_party'))::integer
FROM sources s
LEFT JOIN records i
    ON i.workspace_id = s.workspace_id AND i.source_id = s.id
   AND i.record_type = 'identity' AND i.presence = 'present'
LEFT JOIN identity_attention a
    ON a.workspace_id = i.workspace_id AND a.source_id = i.source_id AND a.key = i.key
WHERE s.id = sqlc.arg(source_id)
GROUP BY s.workspace_id, s.id
ON CONFLICT (workspace_id, source_id, day) DO UPDATE
SET identities = EXCLUDED.identities, high = EXCLUDED.high, medium = EXCLUDED.medium,
    low = EXCLUDED.low, privileged = EXCLUDED.privileged, agents = EXCLUDED.agents,
    external = EXCLUDED.external, backfilled = false;

-- name: HasEarlierDailyCounts :one
-- Reports whether the source has counts from before today. If so, its history was
-- already filled in.
SELECT EXISTS (
    SELECT 1 FROM daily_counts
    WHERE source_id = sqlc.arg(source_id) AND day < (now() AT TIME ZONE 'UTC')::date
) AS filled;

-- name: BackfillDailyCounts :exec
-- Fills in the daily counts for up to 89 days before today, from the first scan
-- on. Days that already have counts are not changed.
--
-- An identity counts as present from the run that first recorded it, except while
-- it was absent. Its severity on a day comes from the findings open at the end of
-- that day, on it or on the credentials it holds now. Privileged, agents and
-- external use current values, so the rows are marked as backfilled.
WITH ident AS (
    SELECT r.key, o.id AS object_id, run.created_at AS since,
           coalesce(a.privileged, false) AS privileged,
           r.content->>'agent' = 'true' AS agent,
           r.content->>'origin' = 'third_party' AS external
    FROM records r
    JOIN objects o ON o.workspace_id = r.workspace_id AND o.key = r.key
    JOIN scan_runs run ON run.workspace_id = r.workspace_id AND run.id = r.first_seen_run
    LEFT JOIN identity_attention a
        ON a.workspace_id = r.workspace_id AND a.source_id = r.source_id
       AND a.key = r.key
    WHERE r.source_id = sqlc.arg(source_id) AND r.record_type = 'identity'
),
flips AS (
    SELECT e.key, e.event, e.occurred_at,
           lead(e.occurred_at) OVER (PARTITION BY e.key ORDER BY e.occurred_at, e.id) AS next_at
    FROM change_events e
    WHERE e.source_id = sqlc.arg(source_id) AND e.record_type = 'identity'
      AND e.event IN ('absent', 'reappeared')
),
absences AS (
    SELECT key, occurred_at AS from_at, coalesce(next_at, 'infinity') AS to_at
    FROM flips WHERE event = 'absent'
),
-- Days are in UTC. day_end is when the day ends.
days AS (
    SELECT d::date AS day, (d + interval '1 day') AT TIME ZONE 'UTC' AS day_end
    FROM generate_series(
        greatest((now() AT TIME ZONE 'UTC')::date - 89,
                 (SELECT min(created_at) AT TIME ZONE 'UTC' FROM scan_runs
                  WHERE source_id = sqlc.arg(source_id))::date)::timestamp,
        ((now() AT TIME ZONE 'UTC')::date - 1)::timestamp,
        interval '1 day') AS d
),
present AS (
    SELECT days.day, days.day_end, ident.*
    FROM days
    JOIN ident ON ident.since < days.day_end
    WHERE NOT EXISTS (
        SELECT 1 FROM absences ab
        WHERE ab.key = ident.key AND ab.from_at < days.day_end AND ab.to_at >= days.day_end)
),
issue_spans AS (
    SELECT ident.key, f.severity, f.first_seen, coalesce(f.resolved_at, 'infinity') AS until
    FROM ident
    JOIN live_findings f ON f.object_id = ident.object_id
    UNION ALL
    SELECT c.holder_key, f.severity, f.first_seen, coalesce(f.resolved_at, 'infinity')
    FROM records c
    JOIN objects co ON co.workspace_id = c.workspace_id AND co.key = c.key
    JOIN live_findings f ON f.object_id = co.id
    WHERE c.source_id = sqlc.arg(source_id) AND c.record_type = 'credential'
),
worst AS (
    SELECT days.day, s.key,
           max(CASE s.severity WHEN 'high' THEN 3 WHEN 'medium' THEN 2 ELSE 1 END) AS rank
    FROM days
    JOIN issue_spans s
        ON s.first_seen < days.day_end AND s.until >= days.day_end
    GROUP BY days.day, s.key
)
INSERT INTO daily_counts (workspace_id, source_id, day, identities, high, medium, low,
                          privileged, agents, external, backfilled)
SELECT sqlc.arg(workspace_id)::uuid, sqlc.arg(source_id), days.day,
       count(p.key)::integer,
       (count(p.key) FILTER (WHERE w.rank = 3))::integer,
       (count(p.key) FILTER (WHERE w.rank = 2))::integer,
       (count(p.key) FILTER (WHERE w.rank = 1))::integer,
       (count(p.key) FILTER (WHERE p.privileged))::integer,
       (count(p.key) FILTER (WHERE p.agent))::integer,
       (count(p.key) FILTER (WHERE p.external))::integer,
       true
FROM days
LEFT JOIN present p ON p.day = days.day
LEFT JOIN worst w ON w.day = p.day AND w.key = p.key
GROUP BY days.day
ON CONFLICT (workspace_id, source_id, day) DO NOTHING;

-- name: ListDailyCounts :many
-- Daily counts per source from a day (UTC) on, oldest first.
SELECT source_id, day, identities, high, medium, low, privileged, agents, external,
       backfilled
FROM daily_counts
WHERE day >= sqlc.arg(since)::date
ORDER BY day, source_id;

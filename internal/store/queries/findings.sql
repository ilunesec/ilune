-- name: UnitReferenceTimes :many
-- The reference time of each unit, which is the start of its latest complete run.
-- complete_now is true if that run is run_id. With latest, it is also true if the
-- complete run is the last run that covered the unit.
SELECT u.unit, coalesce(r.started_at, r.created_at)::timestamptz AS reference,
       (u.last_complete_run = sqlc.arg(run_id)::uuid
        OR (sqlc.arg(latest)::boolean AND u.last_complete_run = u.last_run))::boolean
           AS complete_now
FROM unit_status u
JOIN scan_runs r ON r.id = u.last_complete_run
WHERE u.source_id = sqlc.arg(source_id) AND u.last_complete_run IS NOT NULL;

-- name: FindingRecords :many
-- The records of a source, present or absent, with only the fields the checks
-- need. With keys, only the records with those keys and the relationships from
-- them.
--
-- The object is looked up by its full key in a subquery, not a join. After a
-- first large upload, the planner joined on the workspace alone and compared
-- every record with every object.
SELECT r.source_id, r.record_type, r.key, r.unit, r.kind, r.presence, r.from_key, r.to_key,
       (SELECT o.id FROM objects o WHERE o.workspace_id = r.workspace_id AND o.key = r.key)::uuid
           AS object_id,
       coalesce(r.content->>'expiry', '')::text AS expiry,
       coalesce(r.content->>'created_at', '')::text AS created_at,
       coalesce(r.content->>'origin', '')::text AS origin,
       coalesce(r.content->'holder'->>'ref_kind', '')::text AS holder_kind,
       coalesce(r.content->>'last_used_at', '')::text AS last_used_at,
       coalesce(r.content->>'window', '')::text AS usage_window,
       coalesce(r.content->'to'->>'ref_kind', '')::text AS to_kind,
       coalesce(r.content->'to'->>'account_state', '')::text AS to_state,
       coalesce((r.content->'attributes'->>'privileged')::boolean, false)::boolean
           AS privileged,
       coalesce(r.content->'attributes'->>'allow_shared_key_access', '')::text AS allow_shared_key_access,
       coalesce(r.content->'attributes'->>'sas_expiration_period', '')::text AS sas_expiration_period,
       coalesce(r.content->>'class', '')::text AS entry_class,
       coalesce(r.content->'key_info'->>'algorithm', '')::text AS key_algorithm,
       coalesce(r.content->'key_info'->>'size', '')::text AS key_size,
       coalesce(r.content->'key_info'->>'curve', '')::text AS key_curve,
       coalesce(r.content->'key_info'->>'exportable', '')::text AS key_exportable,
       coalesce(r.content->'certificate'->>'signature_algorithm', '')::text AS signature_algorithm,
       coalesce(r.content->'certificate'->>'renewable', '')::text AS certificate_renewable,
       coalesce(r.content->'certificate'->>'auto_renew', '')::text AS certificate_auto_renew
FROM records r
WHERE r.source_id = sqlc.arg(source_id)
  AND (sqlc.narg(keys)::text[] IS NULL OR r.key = ANY (sqlc.narg(keys)::text[])
       OR (r.record_type = 'relationship' AND r.from_key = ANY (sqlc.narg(keys)::text[])));

-- name: RelatedFindingRecords :many
-- Present privileged grants and usage of these identities from other sources,
-- with the reference time of their unit. Only units that were complete at least
-- once count.
SELECT r.source_id, r.record_type, r.key, r.unit, r.kind, r.from_key,
       coalesce(r.content->>'last_used_at', '')::text AS last_used_at,
       coalesce(r.content->>'window', '')::text AS usage_window,
       coalesce(sr.started_at, sr.created_at)::timestamptz AS reference
FROM records r
JOIN unit_status u
    ON u.workspace_id = r.workspace_id AND u.source_id = r.source_id AND u.unit = r.unit
JOIN scan_runs sr ON sr.workspace_id = u.workspace_id AND sr.id = u.last_complete_run
WHERE r.source_id <> sqlc.arg(source_id) AND r.presence = 'present'
  AND ((r.record_type = 'relationship' AND r.kind = 'has_permission'
        AND r.from_key = ANY (sqlc.arg(keys)::text[])
        AND r.content->'attributes'->>'privileged' = 'true')
       OR (r.record_type = 'usage' AND r.key = ANY (sqlc.arg(keys)::text[])));

-- name: SubjectsCountedFromRun :many
-- Identities whose privileged grants count from this run, because it was the
-- first complete run of their unit. Also identities whose usage got a new
-- reference time because this run completed their unit.
SELECT DISTINCT (CASE WHEN r.record_type = 'usage' THEN r.key ELSE r.from_key END)::text AS key
FROM unit_status u
JOIN records r
    ON r.workspace_id = u.workspace_id AND r.source_id = u.source_id AND r.unit = u.unit
WHERE u.source_id = sqlc.arg(source_id) AND r.presence = 'present'
  AND ((u.first_complete_run = sqlc.arg(run_id)::uuid AND r.record_type = 'relationship'
        AND r.kind = 'has_permission' AND r.content->'attributes'->>'privileged' = 'true')
       OR (u.last_complete_run = sqlc.arg(run_id)::uuid AND r.record_type = 'usage'));

-- name: SubjectsCountedInSource :many
-- Identities whose present privileged grants or usage this source records in a
-- unit that was complete at least once. These are what RelatedFindingRecords
-- gives to other sources.
SELECT DISTINCT (CASE WHEN r.record_type = 'usage' THEN r.key ELSE r.from_key END)::text AS key
FROM unit_status u
JOIN records r
    ON r.workspace_id = u.workspace_id AND r.source_id = u.source_id AND r.unit = u.unit
WHERE u.source_id = sqlc.arg(source_id) AND u.last_complete_run IS NOT NULL
  AND r.presence = 'present'
  AND ((r.record_type = 'relationship' AND r.kind = 'has_permission'
        AND r.content->'attributes'->>'privileged' = 'true')
       OR r.record_type = 'usage');

-- name: DependentIdentities :many
-- Present identities in other sources with these keys, with the integration and
-- latest finished run of their source. Their checks use grants or usage recorded
-- by source_id.
SELECT i.source_id, s.integration, latest.id AS run_id, i.key
FROM records i
JOIN sources s ON s.id = i.source_id
CROSS JOIN LATERAL (
    SELECT r.id FROM scan_runs r
    WHERE r.workspace_id = i.workspace_id AND r.source_id = i.source_id
      AND r.state <> 'running'
    ORDER BY r.sequence DESC
    LIMIT 1
) latest
WHERE i.record_type = 'identity' AND i.presence = 'present'
  AND i.source_id <> sqlc.arg(source_id) AND i.key = ANY (sqlc.arg(keys)::text[])
ORDER BY i.source_id, i.key;

-- name: ListManualOwners :many
SELECT object_id, owner_key FROM manual_owners;

-- name: OwnerAccountStates :many
-- The latest account state of each person.
SELECT DISTINCT ON (to_key) to_key::text AS owner_key,
       coalesce(content->'to'->>'account_state', '')::text AS account_state
FROM records
WHERE record_type = 'relationship' AND kind = 'owned_by' AND presence = 'present'
  AND to_key = ANY(sqlc.arg(owner_keys)::text[])
ORDER BY to_key, last_seen_at DESC;

-- name: UpsertFindings :exec
-- Stores the findings an evaluation matched, and this source's evidence for them.
-- A resolved finding opens again. The finding shows the details of the source
-- that matched it last. Whether it is open depends on the evidence of all
-- sources.
WITH matched AS (
    INSERT INTO findings (workspace_id, check_id, severity, object_id, source_id, unit,
                          last_run, evaluation, records, detail)
    SELECT sqlc.arg(workspace_id), f.value->>'check_id', f.value->>'severity',
           (f.value->>'object_id')::uuid, sqlc.arg(source_id), f.value->>'unit',
           sqlc.arg(run_id), sqlc.arg(evaluation), f.value->'records', f.value->'detail'
    FROM jsonb_array_elements(sqlc.arg(findings)::jsonb) AS f(value)
    ON CONFLICT (workspace_id, check_id, object_id) DO UPDATE
    SET severity = EXCLUDED.severity, source_id = EXCLUDED.source_id,
        unit = EXCLUDED.unit, last_run = EXCLUDED.last_run, evaluation = EXCLUDED.evaluation,
        records = EXCLUDED.records,
        detail = EXCLUDED.detail, last_seen = now(), resolved_at = NULL, resolved_reason = NULL
    RETURNING workspace_id, id, unit
)
-- Use clock_timestamp, not now(), so that sources evaluated in one transaction do
-- not get the same time.
INSERT INTO finding_sources (workspace_id, finding_id, source_id, evaluation, unit,
                             last_seen)
SELECT m.workspace_id, m.id, sqlc.arg(source_id), sqlc.arg(evaluation), m.unit,
       clock_timestamp()
FROM matched m
ON CONFLICT (workspace_id, finding_id, source_id) DO UPDATE
SET evaluation = EXCLUDED.evaluation, unit = EXCLUDED.unit, last_seen = EXCLUDED.last_seen;

-- name: ResolveFindings :one
-- Deletes this source's evidence that this evaluation did not renew, if:
--   - the object is now absent, or
--   - the unit was complete in the latest run
-- With objects, only the evidence of those objects is checked, because the
-- evaluation did not look at others.
--
-- A finding that loses evidence is resolved if no other source has evidence for
-- it. The statement cannot see its own deletes, so it looks only at other
-- sources.
--
-- left_unresolved is true if a finding lost evidence and was not resolved here.
-- Only then can RepointFindings have something to move.
WITH dropped AS (
    DELETE FROM finding_sources s
    USING findings f
    WHERE f.workspace_id = s.workspace_id AND f.id = s.finding_id
      AND s.source_id = sqlc.arg(source_id) AND s.evaluation <> sqlc.arg(evaluation)
      AND (sqlc.narg(objects)::uuid[] IS NULL OR f.object_id = ANY (sqlc.narg(objects)::uuid[]))
      AND (f.object_id = ANY(sqlc.arg(absent)::uuid[])
           OR s.unit = ANY(sqlc.arg(complete_units)::text[]))
    RETURNING s.workspace_id, s.finding_id, f.object_id = ANY(sqlc.arg(absent)::uuid[]) AS gone
),
resolved AS (
    UPDATE findings f
    SET resolved_at = now(),
        resolved_reason = CASE WHEN d.gone THEN 'object_absent' ELSE 'no_longer_matches' END
    FROM dropped d
    WHERE f.workspace_id = d.workspace_id AND f.id = d.finding_id AND f.resolved_at IS NULL
      AND NOT EXISTS (
          SELECT 1 FROM finding_sources o
          WHERE o.workspace_id = f.workspace_id AND o.finding_id = f.id
            AND o.source_id <> sqlc.arg(source_id))
    RETURNING f.id
)
SELECT (SELECT count(*) FROM resolved) AS resolved,
       ((SELECT count(*) FROM dropped) > (SELECT count(*) FROM resolved))::boolean
           AS left_unresolved;

-- name: LockFindings :exec
-- Locks the findings of the workspace until the transaction ends. Without the
-- lock, resolving could miss evidence that another evaluation has just added.
SELECT pg_advisory_xact_lock(hashtextextended(
    'ilune.findings:' || current_setting('ilune.workspace_id'), 0));

-- name: RepointFindings :exec
-- Moves open findings that this source no longer reports, but another still does,
-- to the source that reported them last. It is slow with many findings, so it
-- runs only after ResolveFindings left one unresolved.
UPDATE findings f
SET (source_id, unit) = (
    SELECT s.source_id, s.unit FROM finding_sources s
    WHERE s.workspace_id = f.workspace_id AND s.finding_id = f.id
    ORDER BY s.last_seen DESC, s.source_id
    LIMIT 1)
WHERE f.source_id = sqlc.arg(source_id) AND f.resolved_at IS NULL
  AND NOT EXISTS (
      SELECT 1 FROM finding_sources s
      WHERE s.workspace_id = f.workspace_id AND s.finding_id = f.id
        AND s.source_id = sqlc.arg(source_id));

-- name: ListFindings :many
-- Findings, last seen first. The cursor is the last-seen time and ID of the last
-- row.
SELECT f.id, f.check_id, f.severity, f.object_id, o.key AS object_key, f.source_id,
       f.unit, f.records, f.detail, f.first_seen, f.last_seen, f.resolved_at, f.resolved_reason
FROM live_findings f
JOIN objects o ON o.workspace_id = f.workspace_id AND o.id = f.object_id
WHERE (sqlc.narg(check_id)::text IS NULL OR f.check_id = sqlc.narg(check_id))
  AND (sqlc.narg(severity)::text IS NULL OR f.severity = sqlc.narg(severity))
  AND (sqlc.narg(object_id)::uuid IS NULL OR f.object_id = sqlc.narg(object_id))
  AND (sqlc.narg(open)::boolean IS NULL OR (f.resolved_at IS NULL) = sqlc.narg(open))
  AND (sqlc.narg(first_seen_after)::timestamptz IS NULL
       OR f.first_seen >= sqlc.narg(first_seen_after))
  AND (f.last_seen, f.id) < (sqlc.arg(before)::timestamptz, sqlc.arg(before_id)::uuid)
ORDER BY f.last_seen DESC, f.id DESC
LIMIT sqlc.arg(page_size);

-- name: FindingSummary :many
-- Open findings by check and severity.
SELECT check_id, severity, count(*) AS open FROM live_findings
WHERE resolved_at IS NULL
GROUP BY check_id, severity
ORDER BY check_id;

-- name: OpenCredentialFindings :many
-- Open findings for expired and expiring credentials, per source that reports
-- them.
SELECT s.source_id,
       count(*) FILTER (WHERE f.check_id = 'credential_expired') AS expired,
       count(*) FILTER (WHERE f.check_id = 'credential_expiring') AS expiring
FROM live_findings f
JOIN finding_sources s ON s.workspace_id = f.workspace_id AND s.finding_id = f.id
WHERE f.resolved_at IS NULL AND f.check_id IN ('credential_expired', 'credential_expiring')
GROUP BY s.source_id;

-- name: ListPeople :many
-- People that sources give as owners or sponsors. Only they can be assigned as
-- owners. Those with a disabled or deleted account come first, because what they
-- own needs a new owner.
SELECT * FROM (
    SELECT DISTINCT ON (to_key) to_key::text AS key,
           coalesce(content->'to'->>'display_name', '')::text AS display_name,
           coalesce(content->'to'->>'contact', '')::text AS contact,
           coalesce(content->'to'->>'account_state', '')::text AS account_state
    FROM records
    WHERE record_type = 'relationship' AND kind = 'owned_by' AND presence = 'present'
      AND content->'to'->>'ref_kind' = 'human'
      AND (sqlc.narg(key)::text IS NULL OR to_key = sqlc.narg(key))
    ORDER BY to_key, last_seen_at DESC
) people
WHERE sqlc.narg(q)::text IS NULL
   OR position(lower(sqlc.narg(q)::text) IN lower(display_name || ' ' || contact || ' ' || key)) > 0
ORDER BY account_state IN ('disabled', 'deleted') DESC, lower(display_name), key
LIMIT sqlc.arg(page_size);

-- name: PeopleCounts :many
-- How much each person owns among present identities. It uses identity_attention,
-- like the identity list.
SELECT o.owner_key::text AS owner_key,
       count(*) AS identities,
       count(*) FILTER (WHERE cardinality(a.owner_keys) = 1) AS sole,
       count(*) FILTER (WHERE a.severity_rank = 3) AS high,
       count(*) FILTER (WHERE a.severity_rank = 2) AS medium,
       count(*) FILTER (WHERE a.privileged) AS privileged
FROM identity_attention a
JOIN records i
    ON i.workspace_id = a.workspace_id AND i.source_id = a.source_id
   AND i.record_type = 'identity' AND i.key = a.key AND i.presence = 'present'
CROSS JOIN LATERAL unnest(a.owner_keys) AS o(owner_key)
WHERE a.owner_keys && sqlc.arg(keys)::text[] AND o.owner_key = ANY (sqlc.arg(keys)::text[])
GROUP BY o.owner_key;

-- name: SourceOwners :many
-- The present owners of an object, from its sources.
SELECT DISTINCT ON (r.to_key) r.to_key::text AS key, r.source_id,
       coalesce(r.content->'to'->>'ref_kind', '')::text AS ref_kind,
       coalesce(r.content->'to'->>'display_name', '')::text AS display_name,
       coalesce(r.content->'to'->>'contact', '')::text AS contact,
       coalesce(r.content->'to'->>'account_state', '')::text AS account_state
FROM records r
WHERE r.record_type = 'relationship' AND r.kind = 'owned_by' AND r.presence = 'present'
  AND r.from_key = sqlc.arg(key)::text
ORDER BY r.to_key, r.last_seen_at DESC;

-- name: ObjectManualOwners :many
SELECT owner_key, display_name, contact, assigned_by, assigned_at FROM manual_owners
WHERE object_id = sqlc.arg(object_id)
ORDER BY assigned_at, owner_key;

-- name: AddManualOwner :execrows
INSERT INTO manual_owners (workspace_id, object_id, owner_key, display_name, contact, assigned_by)
VALUES (sqlc.arg(workspace_id), sqlc.arg(object_id), sqlc.arg(owner_key), sqlc.arg(display_name),
        sqlc.arg(contact), sqlc.arg(assigned_by))
ON CONFLICT DO NOTHING;

-- name: RemoveManualOwner :execrows
DELETE FROM manual_owners WHERE object_id = sqlc.arg(object_id) AND owner_key = sqlc.arg(owner_key);

-- name: ObjectSources :many
-- The sources that have records of an object, with their latest run.
SELECT DISTINCT ON (s.id) s.id, s.integration, r.id AS run_id
FROM records rec
JOIN sources s ON s.id = rec.source_id
JOIN scan_runs r ON r.source_id = s.id
WHERE rec.key = sqlc.arg(key)
ORDER BY s.id, r.sequence DESC;

-- name: RefreshIdentityAttention :exec
-- Updates identity_attention, which identity_facts reads, for the identities and
-- secret-store entries of the source:
--   - issues from their own open findings and from those of the credentials they
--     hold
--   - owners
--   - whether they are privileged, from present grants of any source, also from
--     units that are not complete
-- With keys, only those are updated. It runs after the findings are evaluated, in
-- the same transaction. Records are deleted only by a purge, which deletes these
-- rows too, so an upsert is enough.
INSERT INTO identity_attention (workspace_id, source_id, key, checks, issue_count,
                                severity_rank, owner_keys, owner_names, first_owner, privileged,
                                new_issue_count)
SELECT i.workspace_id, i.source_id, i.key,
       coalesce(issues.checks, '{}'), issues.issue_count, coalesce(issues.worst, 0),
       coalesce(owners.owner_keys, '{}'), coalesce(owners.owner_names, ''), owners.first_owner,
       EXISTS (
           SELECT 1 FROM records g
           WHERE g.workspace_id = i.workspace_id AND g.from_key = i.key
             AND g.record_type = 'relationship'
             AND g.kind = 'has_permission' AND g.presence = 'present'
             AND g.content->'attributes'->>'privileged' = 'true'),
       issues.new_count
FROM inventory i
CROSS JOIN LATERAL (
    SELECT array_agg(DISTINCT x.check_id)::text[] AS checks,
           count(*)::integer AS issue_count,
           max(CASE x.severity WHEN 'high' THEN 3 WHEN 'medium' THEN 2 ELSE 1 END) AS worst,
           -- New means first seen after the control plane created this run. Both
           -- use the server's clock, because a scanner's clock can be wrong.
           (count(*) FILTER (WHERE x.first_seen >= (
               SELECT r.created_at FROM scan_runs r
               WHERE r.workspace_id = i.workspace_id AND r.id = sqlc.arg(run_id)::uuid)))::integer
               AS new_count
    FROM (
        SELECT f.check_id, f.severity, f.first_seen
        FROM live_findings f
        WHERE f.workspace_id = i.workspace_id AND f.object_id = i.object_id
          AND f.resolved_at IS NULL
        UNION ALL
        SELECT f.check_id, f.severity, f.first_seen
        FROM records c
        JOIN objects co ON co.workspace_id = c.workspace_id AND co.key = c.key
        JOIN live_findings f
            ON f.workspace_id = co.workspace_id AND f.object_id = co.id
           AND f.resolved_at IS NULL
        WHERE c.workspace_id = i.workspace_id AND c.source_id = i.source_id
          AND c.record_type = 'credential' AND c.presence = 'present' AND c.holder_key = i.key
    ) x
) issues
CROSS JOIN LATERAL (
    SELECT array_agg(DISTINCT y.owner_key)::text[] AS owner_keys,
           string_agg(lower(y.name), ' ' ORDER BY lower(y.name)) AS owner_names,
           min(lower(y.name)) AS first_owner
    FROM (
        SELECT rel.to_key AS owner_key,
               coalesce(rel.content->'to'->>'display_name', rel.to_key) AS name
        FROM records rel
        WHERE rel.workspace_id = i.workspace_id AND rel.from_key = i.key
          AND rel.record_type = 'relationship' AND rel.source_id = i.source_id
          AND rel.kind = 'owned_by' AND rel.presence = 'present'
        UNION ALL
        SELECT m.owner_key, coalesce(nullif(m.display_name, ''), m.owner_key)
        FROM manual_owners m
        WHERE m.workspace_id = i.workspace_id AND m.object_id = i.object_id
    ) y
) owners
WHERE i.source_id = sqlc.arg(source_id)
  AND (sqlc.narg(keys)::text[] IS NULL OR i.key = ANY (sqlc.narg(keys)::text[]))
  AND (i.record_type = 'identity'
       -- An entry with the same key as an identity shares its row.
       OR (i.record_type = 'secret_entry' AND NOT EXISTS (
           SELECT 1 FROM records x
           WHERE x.workspace_id = i.workspace_id AND x.source_id = i.source_id
             AND x.record_type = 'identity' AND x.key = i.key)))
ON CONFLICT (workspace_id, source_id, key) DO UPDATE
SET checks = EXCLUDED.checks, issue_count = EXCLUDED.issue_count,
    severity_rank = EXCLUDED.severity_rank, owner_keys = EXCLUDED.owner_keys,
    owner_names = EXCLUDED.owner_names, first_owner = EXCLUDED.first_owner,
    privileged = EXCLUDED.privileged, new_issue_count = EXCLUDED.new_issue_count
-- Most identities do not change between scans, so leave their rows alone.
WHERE (identity_attention.checks, identity_attention.issue_count,
       identity_attention.severity_rank, identity_attention.owner_keys,
       identity_attention.owner_names, identity_attention.first_owner,
       identity_attention.privileged, identity_attention.new_issue_count)
      IS DISTINCT FROM (EXCLUDED.checks, EXCLUDED.issue_count, EXCLUDED.severity_rank,
                        EXCLUDED.owner_keys, EXCLUDED.owner_names, EXCLUDED.first_owner,
                        EXCLUDED.privileged, EXCLUDED.new_issue_count);


-- name: AnalyzeInventory :exec
-- Updates the planner's statistics on the inventory tables. Autovacuum does this
-- only after about a tenth of a table changes. A scan that adds many records, or
-- marks many absent, can make queries very slow before that.
ANALYZE records, objects, findings;

-- name: AnalyzeIdentityAttention :exec
-- Updates the statistics on identity_attention. Without them, as after a first
-- scan, the identity list can take minutes.
ANALYZE identity_attention;

-- name: RepointFindingsAwayFrom :exec
-- Moves findings shown with this source to another source that still reports
-- them, so that they stay visible after this source is deleted. Deleted sources
-- are not used. Take LockFindings first. store/purge.go does the same in batches,
-- so keep the two alike.
UPDATE findings f
SET (source_id, unit) = (
    SELECT s.source_id, s.unit FROM finding_sources s
    WHERE s.workspace_id = f.workspace_id AND s.finding_id = f.id
      AND s.source_id <> $1
      AND s.source_id NOT IN (SELECT id FROM sources WHERE deleted_at IS NOT NULL)
    ORDER BY s.last_seen DESC, s.source_id
    LIMIT 1)
WHERE f.source_id = $1
  AND EXISTS (
      SELECT 1 FROM finding_sources s
      WHERE s.workspace_id = f.workspace_id AND s.finding_id = f.id
        AND s.source_id <> $1
        AND s.source_id NOT IN (SELECT id FROM sources WHERE deleted_at IS NOT NULL));

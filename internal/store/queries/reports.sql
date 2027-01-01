-- Queries for the reports.

-- name: ReportCredentialExpiry :many
-- Present credentials and secret entries that have expired, expire before
-- window_end or never expire. It also lists resource keys created before
-- rotation_cutoff.
--
-- object_id is the entry, or the holder of the credential, whose page lists it.
-- It is empty if the source has no identity or entry record for the holder, as
-- for a resource.
SELECT s.name::text AS source, r.record_type::text AS record_type, r.key::text AS key,
       r.kind::text AS kind,
       coalesce(r.content->>'display_name', r.content->'holder'->>'display_name',
                r.content->'store'->>'display_name', '')::text AS name,
       coalesce(r.content->'holder'->>'key', r.content->'store'->>'key', '')::text AS holder,
       coalesce(r.content->>'expiry', '')::text AS expiry,
       coalesce(r.content->>'created_at', '')::text AS created_at,
       s.id AS source_id, o.id AS object_id
FROM records r
JOIN sources s ON s.id = r.source_id
LEFT JOIN objects o ON o.workspace_id = r.workspace_id
     AND o.key = CASE WHEN r.record_type = 'secret_entry' THEN r.key
                      ELSE r.holder_key END
     AND EXISTS (SELECT 1 FROM records h
                 WHERE h.workspace_id = o.workspace_id AND h.key = o.key
                   AND h.source_id = r.source_id
                   AND h.record_type IN ('identity', 'secret_entry'))
WHERE r.presence = 'present' AND r.record_type IN ('credential', 'secret_entry')
  AND (r.content->>'expiry' = 'none'
       OR CASE WHEN r.content->>'expiry' ~ '^[0-9]{4}-'
               THEN (r.content->>'expiry')::timestamptz < sqlc.arg(window_end)::timestamptz END
       OR (r.kind = 'key' AND r.content->'holder'->>'ref_kind' = 'resource'
           AND (r.content->>'created_at')::timestamptz < sqlc.arg(rotation_cutoff)::timestamptz))
ORDER BY s.name, r.key;

-- name: ReportStaleAndOrphaned :many
-- Identities with an open stale or ownership finding, and identities whose use is
-- not measured. Use is not measured if there is no usage record, or if there is
-- no last use and the window is not a lifetime one.
--
-- The identities are read once, with only the needed columns. Reading each
-- identity again for every finding took seconds with tens of thousands of
-- identities.
WITH identities AS (
    SELECT i.workspace_id, i.source_id, i.key, i.presence,
           coalesce(i.content->>'display_name', '') AS name, o.id AS object_id
    FROM records i
    JOIN objects o ON o.workspace_id = i.workspace_id AND o.key = i.key
    WHERE i.record_type = 'identity'
)
SELECT s.name::text AS source, i.key::text AS key, i.name::text AS name,
       f.check_id::text AS issue,
       coalesce(f.detail->>'last_used_at', '')::text AS last_used_at,
       s.id AS source_id, i.object_id
FROM identities i
JOIN live_findings f ON f.workspace_id = i.workspace_id AND f.object_id = i.object_id
     AND f.source_id = i.source_id
JOIN sources s ON s.id = i.source_id
WHERE f.resolved_at IS NULL
  AND f.check_id IN ('stale', 'no_owner', 'owner_gone', 'owner_disabled')
UNION ALL
SELECT s.name::text, i.key::text, i.name::text, 'usage_not_measured'::text, ''::text, s.id,
       i.object_id
FROM identities i
JOIN sources s ON s.id = i.source_id
LEFT JOIN records u ON u.source_id = i.source_id AND u.key = i.key
     AND u.record_type = 'usage' AND u.presence = 'present'
WHERE i.presence = 'present'
  AND (u.key IS NULL OR (u.content->>'last_used_at' IS NULL
                         AND u.content->>'window' NOT LIKE '%\_lifetime'))
ORDER BY 1, 4, 2;

-- name: ReportPrivileged :many
-- Present identities with their present privileged grants from any source, such
-- as an identity from a directory and grants from a cloud platform. Each grant
-- has one row.
--
-- If several copies of a grant exist, one from the latest scan of its source
-- comes first, and then the latest seen. A grant that one source still confirms
-- is then not shown as old. The identity is taken from the same source as the
-- grant, or else the latest seen. One sort picks the copies, because a lookup for
-- each grant was several times slower.
--
-- earlier_read is true if the latest run of the unit did not send the grant
-- again, for example because the run was partial or the deletion threshold held
-- it. It is also true if the unit was retired.
SELECT s.name::text AS source, p.key, p.name, p.origin, p.grant_name, p.target, p.target_name,
       p.earlier_read, gs.name::text AS grant_source, gs.id AS grant_source_id,
       s.id AS source_id, o.id AS object_id
FROM (
    SELECT DISTINCT ON (g.from_key, g.key)
           g.workspace_id, g.source_id AS grant_source_id, i.source_id AS identity_source_id,
           i.key::text AS key, g.key AS grant_key,
           coalesce(i.content->>'display_name', '')::text AS name,
           coalesce(i.content->>'origin', '')::text AS origin,
           coalesce(g.content->'attributes'->'grant'->>'display_name',
                    g.content->'attributes'->>'grant_kind', '')::text AS grant_name,
           g.to_key::text AS target,
           coalesce(g.content->'to'->>'display_name', '')::text AS target_name,
           (us.retired_run IS NOT NULL
            OR g.last_seen_run IS DISTINCT FROM us.last_run)::boolean AS earlier_read
    FROM records g
    JOIN records i ON i.workspace_id = g.workspace_id AND i.key = g.from_key
         AND i.record_type = 'identity' AND i.presence = 'present'
    LEFT JOIN unit_status us ON us.workspace_id = g.workspace_id
         AND us.source_id = g.source_id AND us.unit = g.unit
    WHERE g.record_type = 'relationship' AND g.kind = 'has_permission'
      AND g.presence = 'present' AND g.content->'attributes'->>'privileged' = 'true'
    ORDER BY g.from_key, g.key, earlier_read, g.last_seen_at DESC, g.source_id,
             i.source_id = g.source_id DESC, i.last_seen_at DESC, i.source_id
) p
JOIN sources s ON s.workspace_id = p.workspace_id AND s.id = p.identity_source_id
JOIN sources gs ON gs.workspace_id = p.workspace_id AND gs.id = p.grant_source_id
LEFT JOIN objects o ON o.workspace_id = p.workspace_id AND o.key = p.key
ORDER BY s.name, p.key, p.target, p.grant_key;

-- name: ReportChanges :many
-- Changes in a period. Only identities and entries have an object_id, because
-- only they have a page.
SELECT s.name::text AS source, e.occurred_at, e.event::text AS event,
       e.record_type::text AS record_type, e.key::text AS key,
       array_to_string(e.changed_fields, ' ')::text AS changed_fields,
       s.id AS source_id, o.id AS object_id
FROM change_events e
JOIN sources s ON s.id = e.source_id
LEFT JOIN objects o ON o.workspace_id = e.workspace_id AND o.key = e.key
     AND e.record_type IN ('identity', 'secret_entry')
WHERE e.occurred_at >= sqlc.arg(since) AND e.occurred_at < sqlc.arg(until)
ORDER BY e.occurred_at, e.id;

-- name: OutstandingHolds :many
-- Units and instances where the deletion threshold held a removal. Records that
-- are gone from the source still show as present until a later scan applies the
-- removal. For a unit, the hold is read from the run that last asserted it,
-- because marking it as not listed removes nothing.
SELECT us.source_id, us.unit::text AS unit
FROM unit_status us
WHERE us.retired_run IS NULL
  AND (us.held_run IS NOT NULL OR EXISTS (
      SELECT 1
      FROM scan_runs r
      CROSS JOIN LATERAL jsonb_array_elements(COALESCE(r.coverage, '[]'::jsonb)) c
      WHERE r.workspace_id = us.workspace_id AND r.id = us.asserted_run
        AND c->>'unit' = us.unit
        AND c->>'reconciliation' = 'held_by_deletion_threshold'))
ORDER BY us.source_id, us.unit;

-- name: HeldRetirements :many
-- Instances whose retirement the deletion threshold held. Their records still
-- show as present until a later scan retires or lists them.
SELECT source_id, unit
FROM unit_status
WHERE held_run IS NOT NULL AND retired_run IS NULL
ORDER BY source_id, unit;

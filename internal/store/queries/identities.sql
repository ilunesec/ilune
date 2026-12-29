-- name: ListIdentities :many
-- Lists identities with a summary of their records. Owners and credentials come
-- from the same source. Grants come from any source, and each is counted once.
-- Unlike in the findings, a grant counts even if its unit was never read
-- completely. A grant that was read exists. A complete read is needed only to
-- show that a grant is gone.
--
-- Pages use a keyset. Rows sort by bucket, sort key, name, key and source. bucket
-- is 1 for rows that go last in both directions. The page is chosen first, so
-- that summaries are read only for its rows.
SELECT s.object_id, s.source_id, s.key, s.kind, s.presence, s.unverified, s.first_seen_at,
       s.last_seen_at, s.content, s.sort_name, s.bucket, s.sort_key, s.checks, s.issue_count,
       s.new_issue_count,
       s.severity, s.owner_state, s.use_state,
       coalesce((SELECT jsonb_agg(o.content->'to' ORDER BY o.key) FROM records o
                 WHERE o.workspace_id = s.workspace_id AND o.record_type = 'relationship'
                   AND o.kind = 'owned_by' AND o.presence = 'present'
                   AND o.source_id = s.source_id
                   AND o.from_key = s.key), '[]')::jsonb AS owners,
       (SELECT count(*) FROM records c
        WHERE c.workspace_id = s.workspace_id AND c.record_type = 'credential'
          AND c.presence = 'present' AND c.source_id = s.source_id
          AND c.holder_key = s.key) AS credential_count,
       (SELECT min(CASE WHEN c.content->>'expiry' ~ '^[0-9]{4}-'
                        THEN (c.content->>'expiry')::timestamptz END)
        FROM records c
        WHERE c.workspace_id = s.workspace_id AND c.record_type = 'credential'
          AND c.presence = 'present' AND c.source_id = s.source_id
          AND c.holder_key = s.key) AS nearest_expiry,
       (SELECT count(DISTINCT g.key) FROM records g
        WHERE g.workspace_id = s.workspace_id AND g.record_type = 'relationship'
          AND g.kind = 'has_permission' AND g.presence = 'present'
          AND g.from_key = s.key) AS grant_count,
       (SELECT count(DISTINCT g.key) FROM records g
        WHERE g.workspace_id = s.workspace_id AND g.record_type = 'relationship'
          AND g.kind = 'has_permission' AND g.presence = 'present'
          AND g.from_key = s.key
          AND g.content->'attributes'->>'privileged' = 'true') AS privileged_count,
       s.usage, s.record_type
FROM (
    SELECT s.*
    FROM (
        SELECT f.object_id, f.workspace_id, f.source_id, f.key, f.kind, f.presence,
               f.unverified, f.first_seen_at, f.last_seen_at, f.content, f.sort_name, f.checks,
               f.issue_count, f.new_issue_count, f.severity, f.owner_state, f.use_state, f.usage,
               f.record_type,
               CASE WHEN sqlc.arg(sort)::text = 'last_used' AND f.usage IS NULL THEN 1 ELSE 0 END
                   AS bucket,
               (CASE sqlc.arg(sort)::text
                    WHEN 'attention' THEN f.severity_rank::text || lpad(f.issue_count::text, 6, '0')
                    WHEN 'name' THEN f.sort_name
                    WHEN 'source' THEN f.source_name
                    WHEN 'type' THEN f.kind
                    WHEN 'owner' THEN CASE f.owner_state WHEN 'gone' THEN '0' WHEN 'none' THEN '1'
                                          WHEN 'disabled' THEN '2' WHEN 'has' THEN '3' ELSE '4' END
                                      || coalesce(f.first_owner, '')
                    WHEN 'last_used' THEN coalesce(
                        to_char(f.last_used_at AT TIME ZONE 'UTC', 'YYYYMMDDHH24MISSUS'), '')
                END)::text AS sort_key
        FROM identity_facts f
        WHERE true
          AND f.presence = ANY (sqlc.arg(presences)::text[])
          AND f.record_type = ANY (sqlc.arg(record_types)::text[])
          AND (sqlc.narg(source_ids)::uuid[] IS NULL
               OR f.source_id = ANY (sqlc.narg(source_ids)::uuid[]))
          AND (NOT sqlc.arg(only_unverified)::boolean OR f.unverified)
          AND (sqlc.narg(severities)::text[] IS NULL
               OR f.severity = ANY (sqlc.narg(severities)::text[]))
          AND (sqlc.narg(checks)::text[] IS NULL OR f.checks && sqlc.narg(checks)::text[])
          AND (sqlc.narg(owner_states)::text[] IS NULL
               OR f.owner_state = ANY (sqlc.narg(owner_states)::text[]))
          AND (sqlc.narg(uses)::text[] IS NULL OR f.use_state = ANY (sqlc.narg(uses)::text[]))
          AND (sqlc.narg(kind)::text IS NULL OR f.kind = sqlc.narg(kind))
          AND (sqlc.narg(origin)::text IS NULL
               OR coalesce(f.content->>'origin', 'unknown') = sqlc.narg(origin))
          AND (sqlc.narg(q)::text IS NULL
               OR position(lower(sqlc.narg(q)::text) IN f.sort_name) > 0
               OR position(lower(sqlc.narg(q)::text) IN f.owner_names) > 0)
          AND (sqlc.narg(owner)::text IS NULL OR sqlc.narg(owner)::text = ANY (f.owner_keys))
          AND (NOT sqlc.arg(privileged)::boolean OR EXISTS (
               SELECT 1 FROM records g
               WHERE g.workspace_id = f.workspace_id AND g.record_type = 'relationship'
                 AND g.kind = 'has_permission' AND g.presence = 'present'
                 AND g.from_key = f.key
                 AND g.content->'attributes'->>'privileged' = 'true'))
          AND (sqlc.narg(grant_key)::text IS NULL OR EXISTS (
               SELECT 1 FROM records g
               WHERE g.workspace_id = f.workspace_id AND g.record_type = 'relationship'
                 AND g.kind = 'has_permission' AND g.presence = 'present'
                 AND g.from_key = f.key
                 AND g.content->'attributes'->'grant'->>'key' = sqlc.narg(grant_key)))
          AND (sqlc.narg(expiring_before)::timestamptz IS NULL
               OR (f.record_type = 'secret_entry' AND CASE
                     WHEN f.content->>'expiry' ~ '^[0-9]{4}-'
                     THEN (f.content->>'expiry')::timestamptz < sqlc.narg(expiring_before)
                     ELSE false END)
               OR EXISTS (
               SELECT 1 FROM records c
               WHERE c.workspace_id = f.workspace_id AND c.record_type = 'credential'
                 AND c.presence = 'present'
                 AND c.source_id = f.source_id AND c.holder_key = f.key
                 AND CASE WHEN c.content->>'expiry' ~ '^[0-9]{4}-'
                          THEN (c.content->>'expiry')::timestamptz < sqlc.narg(expiring_before)
                          ELSE false END))
    ) s
    WHERE NOT sqlc.arg(has_after)::boolean
       OR s.bucket > sqlc.arg(after_bucket)::integer
       OR (s.bucket = sqlc.arg(after_bucket)::integer AND CASE
             WHEN sqlc.arg(descending)::boolean
             THEN (s.sort_key, s.sort_name, s.key, s.source_id)
                  < (sqlc.arg(after_sort_key)::text, sqlc.arg(after_name)::text,
                     sqlc.arg(after_key)::text, sqlc.arg(after_source)::uuid)
             ELSE (s.sort_key, s.sort_name, s.key, s.source_id)
                  > (sqlc.arg(after_sort_key)::text, sqlc.arg(after_name)::text,
                     sqlc.arg(after_key)::text, sqlc.arg(after_source)::uuid)
           END)
    ORDER BY s.bucket,
             CASE WHEN sqlc.arg(descending)::boolean THEN s.sort_key END DESC,
             CASE WHEN sqlc.arg(descending)::boolean THEN s.sort_name END DESC,
             CASE WHEN sqlc.arg(descending)::boolean THEN s.key END DESC,
             CASE WHEN sqlc.arg(descending)::boolean THEN s.source_id END DESC,
             s.sort_key, s.sort_name, s.key, s.source_id
    LIMIT sqlc.arg(page_size)
) s
ORDER BY s.bucket,
         CASE WHEN sqlc.arg(descending)::boolean THEN s.sort_key END DESC,
         CASE WHEN sqlc.arg(descending)::boolean THEN s.sort_name END DESC,
         CASE WHEN sqlc.arg(descending)::boolean THEN s.key END DESC,
         CASE WHEN sqlc.arg(descending)::boolean THEN s.source_id END DESC,
         s.sort_key, s.sort_name, s.key, s.source_id;

-- name: CountIdentities :one
-- The count for ListIdentities, with the same filters.
SELECT count(*) FROM identity_facts f
WHERE true
  AND f.presence = ANY (sqlc.arg(presences)::text[])
  AND f.record_type = ANY (sqlc.arg(record_types)::text[])
  AND (sqlc.narg(source_ids)::uuid[] IS NULL
       OR f.source_id = ANY (sqlc.narg(source_ids)::uuid[]))
  AND (NOT sqlc.arg(only_unverified)::boolean OR f.unverified)
  AND (sqlc.narg(severities)::text[] IS NULL
       OR f.severity = ANY (sqlc.narg(severities)::text[]))
  AND (sqlc.narg(checks)::text[] IS NULL OR f.checks && sqlc.narg(checks)::text[])
  AND (sqlc.narg(owner_states)::text[] IS NULL
       OR f.owner_state = ANY (sqlc.narg(owner_states)::text[]))
  AND (sqlc.narg(uses)::text[] IS NULL OR f.use_state = ANY (sqlc.narg(uses)::text[]))
  AND (sqlc.narg(kind)::text IS NULL OR f.kind = sqlc.narg(kind))
  AND (sqlc.narg(origin)::text IS NULL
       OR coalesce(f.content->>'origin', 'unknown') = sqlc.narg(origin))
  AND (sqlc.narg(q)::text IS NULL
       OR position(lower(sqlc.narg(q)::text) IN f.sort_name) > 0
       OR position(lower(sqlc.narg(q)::text) IN f.owner_names) > 0)
  AND (sqlc.narg(owner)::text IS NULL OR sqlc.narg(owner)::text = ANY (f.owner_keys))
  AND (NOT sqlc.arg(privileged)::boolean OR EXISTS (
       SELECT 1 FROM records g
       WHERE g.workspace_id = f.workspace_id AND g.record_type = 'relationship'
         AND g.kind = 'has_permission' AND g.presence = 'present'
         AND g.from_key = f.key
         AND g.content->'attributes'->>'privileged' = 'true'))
  AND (sqlc.narg(grant_key)::text IS NULL OR EXISTS (
       SELECT 1 FROM records g
       WHERE g.workspace_id = f.workspace_id AND g.record_type = 'relationship'
         AND g.kind = 'has_permission' AND g.presence = 'present'
         AND g.from_key = f.key
         AND g.content->'attributes'->'grant'->>'key' = sqlc.narg(grant_key)))
  AND (sqlc.narg(expiring_before)::timestamptz IS NULL
       OR (f.record_type = 'secret_entry' AND CASE
             WHEN f.content->>'expiry' ~ '^[0-9]{4}-'
             THEN (f.content->>'expiry')::timestamptz < sqlc.narg(expiring_before)
             ELSE false END)
       OR EXISTS (
       SELECT 1 FROM records c
       WHERE c.workspace_id = f.workspace_id AND c.record_type = 'credential'
         AND c.presence = 'present'
         AND c.source_id = f.source_id AND c.holder_key = f.key
         AND CASE WHEN c.content->>'expiry' ~ '^[0-9]{4}-'
                  THEN (c.content->>'expiry')::timestamptz < sqlc.narg(expiring_before)
                  ELSE false END))
;

-- name: IdentityFacets :many
-- Counts for each filter value. Each group applies all filters except its own.
-- The total applies all of them. Values with no identities are left out.
WITH matched AS (
    SELECT f.source_id, f.presence, f.unverified, f.severity, f.checks, f.owner_state,
           f.use_state, f.record_type,
           f.presence = ANY (sqlc.arg(presences)::text[]) AS by_presence,
           f.record_type = ANY (sqlc.arg(record_types)::text[]) AS by_record_type,
           (sqlc.narg(source_ids)::uuid[] IS NULL
            OR f.source_id = ANY (sqlc.narg(source_ids)::uuid[])) AS by_source,
           (NOT sqlc.arg(only_unverified)::boolean OR f.unverified) AS by_unverified,
           (sqlc.narg(severities)::text[] IS NULL
            OR f.severity = ANY (sqlc.narg(severities)::text[])) AS by_severity,
           (sqlc.narg(checks)::text[] IS NULL OR f.checks && sqlc.narg(checks)::text[])
               AS by_check,
           (sqlc.narg(owner_states)::text[] IS NULL
            OR f.owner_state = ANY (sqlc.narg(owner_states)::text[])) AS by_owner_state,
           (sqlc.narg(uses)::text[] IS NULL OR f.use_state = ANY (sqlc.narg(uses)::text[]))
               AS by_use
    FROM identity_facts f
    WHERE true
  AND (sqlc.narg(kind)::text IS NULL OR f.kind = sqlc.narg(kind))
  AND (sqlc.narg(origin)::text IS NULL
       OR coalesce(f.content->>'origin', 'unknown') = sqlc.narg(origin))
  AND (sqlc.narg(q)::text IS NULL
       OR position(lower(sqlc.narg(q)::text) IN f.sort_name) > 0
       OR position(lower(sqlc.narg(q)::text) IN f.owner_names) > 0)
  AND (sqlc.narg(owner)::text IS NULL OR sqlc.narg(owner)::text = ANY (f.owner_keys))
  AND (NOT sqlc.arg(privileged)::boolean OR EXISTS (
       SELECT 1 FROM records g
       WHERE g.workspace_id = f.workspace_id AND g.record_type = 'relationship'
         AND g.kind = 'has_permission' AND g.presence = 'present'
         AND g.from_key = f.key
         AND g.content->'attributes'->>'privileged' = 'true'))
  AND (sqlc.narg(grant_key)::text IS NULL OR EXISTS (
       SELECT 1 FROM records g
       WHERE g.workspace_id = f.workspace_id AND g.record_type = 'relationship'
         AND g.kind = 'has_permission' AND g.presence = 'present'
         AND g.from_key = f.key
         AND g.content->'attributes'->'grant'->>'key' = sqlc.narg(grant_key)))
  AND (sqlc.narg(expiring_before)::timestamptz IS NULL
       OR (f.record_type = 'secret_entry' AND CASE
             WHEN f.content->>'expiry' ~ '^[0-9]{4}-'
             THEN (f.content->>'expiry')::timestamptz < sqlc.narg(expiring_before)
             ELSE false END)
       OR EXISTS (
       SELECT 1 FROM records c
       WHERE c.workspace_id = f.workspace_id AND c.record_type = 'credential'
         AND c.presence = 'present'
         AND c.source_id = f.source_id AND c.holder_key = f.key
         AND CASE WHEN c.content->>'expiry' ~ '^[0-9]{4}-'
                  THEN (c.content->>'expiry')::timestamptz < sqlc.narg(expiring_before)
                  ELSE false END))

)
SELECT 'total'::text AS facet, ''::text AS value, count(*) AS identities FROM matched
WHERE by_record_type AND by_source AND by_presence AND by_unverified AND by_severity
  AND by_check AND by_owner_state AND by_use
UNION ALL
SELECT 'source_id', source_id::text, count(*) FROM matched
WHERE by_record_type AND by_presence AND by_unverified AND by_severity AND by_check
  AND by_owner_state AND by_use
GROUP BY source_id
UNION ALL
SELECT 'presence', presence, count(*) FROM matched
WHERE by_record_type AND by_source AND by_unverified AND by_severity AND by_check
  AND by_owner_state AND by_use
GROUP BY presence
UNION ALL
SELECT 'unverified', '', count(*) FROM matched
WHERE by_record_type AND unverified AND by_source AND by_presence AND by_severity AND by_check
  AND by_owner_state AND by_use
UNION ALL
SELECT 'severity', severity, count(*) FROM matched
WHERE by_record_type AND by_source AND by_presence AND by_unverified AND by_check
  AND by_owner_state AND by_use
GROUP BY severity
UNION ALL
SELECT 'check', c.check_id, count(*) FROM matched m
CROSS JOIN LATERAL unnest(m.checks) AS c(check_id)
WHERE by_record_type AND by_source AND by_presence AND by_unverified AND by_severity
  AND by_owner_state AND by_use
GROUP BY c.check_id
UNION ALL
SELECT 'owner_state', owner_state, count(*) FROM matched
WHERE by_record_type AND by_source AND by_presence AND by_unverified AND by_severity
  AND by_check AND by_use
GROUP BY owner_state
UNION ALL
SELECT 'use', use_state, count(*) FROM matched
WHERE by_record_type AND by_source AND by_presence AND by_unverified AND by_severity
  AND by_check AND by_owner_state
GROUP BY use_state
UNION ALL
SELECT 'record_type', record_type, count(*) FROM matched
WHERE by_source AND by_presence AND by_unverified AND by_severity AND by_check
  AND by_owner_state AND by_use
GROUP BY record_type;

-- name: SummariseIdentities :many
-- Counts present identities by kind, origin and whether they are unverified.
SELECT kind, coalesce(content->>'origin', 'unknown')::text AS origin, unverified,
       count(*) AS identities
FROM inventory
WHERE record_type = 'identity' AND presence = 'present'
  AND (sqlc.narg(source_id)::uuid IS NULL OR source_id = sqlc.narg(source_id))
GROUP BY kind, coalesce(content->>'origin', 'unknown'), unverified;

-- name: HeldCredentials :many
-- The credentials an identity holds in these sources, present ones first.
SELECT * FROM inventory
WHERE record_type = 'credential'
  AND source_id = ANY (sqlc.arg(source_ids)::uuid[])
  AND holder_key = sqlc.arg(holder_key)
ORDER BY presence = 'present' DESC, key, source_id
LIMIT 500;

-- name: CredentialUsage :many
-- Usage records of these credentials.
SELECT source_id, key, coalesce(content->>'last_used_at', '')::text AS last_used_at
FROM records
WHERE record_type = 'usage'
  AND source_id = ANY (sqlc.arg(source_ids)::uuid[])
  AND key = ANY (sqlc.arg(keys)::text[]);

-- name: IdentityOpenFindings :many
-- Open findings of these objects, worst first and then newest.
SELECT f.id, f.check_id, f.severity, f.object_id, o.key AS object_key, f.source_id,
       f.unit, f.records, f.detail, f.first_seen, f.last_seen, f.resolved_at, f.resolved_reason
FROM objects o
JOIN live_findings f ON f.workspace_id = o.workspace_id AND f.object_id = o.id
WHERE o.key = ANY (sqlc.arg(keys)::text[]) AND f.resolved_at IS NULL
ORDER BY CASE f.severity WHEN 'high' THEN 0 WHEN 'medium' THEN 1 ELSE 2 END,
         f.first_seen DESC, f.id;

-- name: IdentitySummaries :many
-- The records of one object, with the same columns as ListIdentities. It is a
-- separate query because an optional filter there read every identity of the
-- workspace under a generic plan.
SELECT f.object_id, f.source_id, f.key, f.kind, f.presence, f.unverified, f.first_seen_at,
       f.last_seen_at, f.content, f.sort_name, 0::integer AS bucket, ''::text AS sort_key,
       f.checks, f.issue_count, f.new_issue_count, f.severity, f.owner_state, f.use_state,
       coalesce((SELECT jsonb_agg(o.content->'to' ORDER BY o.key) FROM records o
                 WHERE o.workspace_id = f.workspace_id AND o.record_type = 'relationship'
                   AND o.kind = 'owned_by' AND o.presence = 'present'
                   AND o.source_id = f.source_id
                   AND o.from_key = f.key), '[]')::jsonb AS owners,
       (SELECT count(*) FROM records c
        WHERE c.workspace_id = f.workspace_id AND c.record_type = 'credential'
          AND c.presence = 'present' AND c.source_id = f.source_id
          AND c.holder_key = f.key) AS credential_count,
       (SELECT min(CASE WHEN c.content->>'expiry' ~ '^[0-9]{4}-'
                        THEN (c.content->>'expiry')::timestamptz END)
        FROM records c
        WHERE c.workspace_id = f.workspace_id AND c.record_type = 'credential'
          AND c.presence = 'present' AND c.source_id = f.source_id
          AND c.holder_key = f.key) AS nearest_expiry,
       (SELECT count(DISTINCT g.key) FROM records g
        WHERE g.workspace_id = f.workspace_id AND g.record_type = 'relationship'
          AND g.kind = 'has_permission' AND g.presence = 'present'
          AND g.from_key = f.key) AS grant_count,
       (SELECT count(DISTINCT g.key) FROM records g
        WHERE g.workspace_id = f.workspace_id AND g.record_type = 'relationship'
          AND g.kind = 'has_permission' AND g.presence = 'present'
          AND g.from_key = f.key
          AND g.content->'attributes'->>'privileged' = 'true') AS privileged_count,
       f.usage, f.record_type
FROM identity_facts f
WHERE f.key = sqlc.arg(key)
ORDER BY f.sort_name, f.source_id
LIMIT 100;

-- name: EntryAccessGrants :many
-- Present grants that give access to a secret-store entry. They are on one of its
-- access scopes and give access to its class. If several sources record a grant,
-- only the newest copy counts, so that an old copy cannot keep access that was
-- removed. Azure allows 1,024 access policies per vault and 4,000 role
-- assignments per subscription, so the limit is high enough for all of them.
SELECT DISTINCT ON (g.key) sqlc.embed(g), ro.id AS grantee_object_id,
       coalesce(ri.kind, '')::text AS grantee_kind,
       coalesce(ri.content->>'display_name', '')::text AS grantee_name
FROM inventory g
LEFT JOIN LATERAL (
    SELECT i.kind, i.content FROM records i
    WHERE i.workspace_id = g.workspace_id AND i.record_type = 'identity'
      AND i.key = g.from_key
    ORDER BY i.presence = 'present' DESC, i.last_seen_at DESC
    LIMIT 1
) ri ON true
-- objects also keeps the IDs of keys that only deleted sources recorded. The ID
-- is for the grantee's identity page, so it needs the identity record.
LEFT JOIN objects ro ON ro.workspace_id = g.workspace_id AND ro.key = g.from_key
    AND ri.kind IS NOT NULL
WHERE g.record_type = 'relationship' AND g.kind = 'has_permission' AND g.presence = 'present'
  AND g.to_key = ANY (sqlc.arg(scopes)::text[])
  AND g.content->'access' @> jsonb_build_array(sqlc.arg(class)::text)
  AND g.source_id = (
      SELECT n.source_id FROM inventory n
      WHERE n.workspace_id = g.workspace_id AND n.record_type = 'relationship'
        AND n.key = g.key AND n.presence = 'present'
      ORDER BY n.last_seen_at DESC, n.source_id
      LIMIT 1)
ORDER BY g.key, g.last_seen_at DESC, g.source_id
LIMIT 10000;

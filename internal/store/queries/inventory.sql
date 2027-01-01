-- name: GetSource :one
SELECT * FROM sources WHERE id = sqlc.arg(id) AND deleted_at IS NULL;

-- name: ListRuns :many
-- Newest first. The cursor uses the time and ID, so that runs created at the same
-- moment are not skipped or repeated. With a scanner, only the runs that one of
-- its tokens uploaded, also a revoked or expired one.
SELECT * FROM scan_runs
WHERE (created_at, id) < (sqlc.arg(before)::timestamptz, sqlc.arg(before_id)::uuid)
  AND (sqlc.narg(scanner_id)::uuid IS NULL
       OR actor IN (SELECT 'api_token:' || t.id::text FROM api_tokens t
                    WHERE t.scanner_id = sqlc.narg(scanner_id)))
ORDER BY created_at DESC, id DESC
LIMIT sqlc.arg(page_size);

-- name: ListSourceRuns :many
-- ListRuns for one source. It is a separate query because an optional filter
-- cannot use the source index under a generic plan.
SELECT * FROM scan_runs
WHERE source_id = sqlc.arg(source_id)
  AND (created_at, id) < (sqlc.arg(before)::timestamptz, sqlc.arg(before_id)::uuid)
  AND (sqlc.narg(scanner_id)::uuid IS NULL
       OR actor IN (SELECT 'api_token:' || t.id::text FROM api_tokens t
                    WHERE t.scanner_id = sqlc.narg(scanner_id)))
ORDER BY created_at DESC, id DESC
LIMIT sqlc.arg(page_size);

-- name: GetRunByID :one
SELECT * FROM scan_runs WHERE id = sqlc.arg(id);

-- name: ListRecords :many
-- Ordered by key, source and type, which make up the cursor.
SELECT * FROM inventory
WHERE (key, source_id, record_type)
      > (sqlc.arg(after_key)::text, sqlc.arg(after_source)::uuid, sqlc.arg(after_type)::text)
  AND (sqlc.narg(record_type)::text IS NULL OR record_type = sqlc.narg(record_type))
  AND (sqlc.narg(kind)::text IS NULL OR kind = sqlc.narg(kind))
  AND (sqlc.narg(presence)::text IS NULL OR presence = sqlc.narg(presence))
  AND (sqlc.narg(source_id)::uuid IS NULL OR source_id = sqlc.narg(source_id))
  AND (sqlc.narg(q)::text IS NULL
       OR position(lower(sqlc.narg(q)::text) IN lower(content->>'display_name')) > 0)
  AND (sqlc.narg(origin)::text IS NULL OR content->>'origin' = sqlc.narg(origin))
  AND (NOT sqlc.arg(privileged)::boolean
       OR (record_type = 'relationship' AND content->'attributes'->>'privileged' = 'true'))
  AND (sqlc.narg(expiring_before)::timestamptz IS NULL
       OR (record_type IN ('credential', 'secret_entry')
           AND CASE WHEN content->>'expiry' ~ '^[0-9]{4}-'
                    THEN (content->>'expiry')::timestamptz < sqlc.narg(expiring_before) END))
  AND (NOT sqlc.arg(no_owner)::boolean
       OR (record_type = 'identity' AND NOT EXISTS (
           SELECT 1 FROM records owner
           WHERE owner.record_type = 'relationship' AND owner.kind = 'owned_by'
             AND owner.presence = 'present' AND owner.source_id = inventory.source_id
             AND owner.from_key = inventory.key)))
  AND (sqlc.narg(key)::text IS NULL OR key = sqlc.narg(key))
  AND (sqlc.narg(holder)::text IS NULL
       OR (record_type = 'credential' AND holder_key = sqlc.narg(holder)))
  AND (sqlc.narg(last_used_before)::timestamptz IS NULL
       OR (record_type = 'usage' AND (content->>'last_used_at' IS NULL
           OR (content->>'last_used_at')::timestamptz < sqlc.narg(last_used_before))))
ORDER BY key, source_id, record_type
LIMIT sqlc.arg(page_size);

-- name: CountRecords :one
-- Counts the rows that ListRecords would return without paging. It reads records,
-- not the inventory view, because the view's joins make the count much slower and
-- are not needed.
SELECT count(*) FROM records
WHERE true
  AND (sqlc.narg(record_type)::text IS NULL OR record_type = sqlc.narg(record_type))
  AND (sqlc.narg(kind)::text IS NULL OR kind = sqlc.narg(kind))
  AND (sqlc.narg(presence)::text IS NULL OR presence = sqlc.narg(presence))
  AND (sqlc.narg(source_id)::uuid IS NULL OR source_id = sqlc.narg(source_id))
  AND (sqlc.narg(q)::text IS NULL
       OR position(lower(sqlc.narg(q)::text) IN lower(content->>'display_name')) > 0)
  AND (sqlc.narg(origin)::text IS NULL OR content->>'origin' = sqlc.narg(origin))
  AND (NOT sqlc.arg(privileged)::boolean
       OR (record_type = 'relationship' AND content->'attributes'->>'privileged' = 'true'))
  AND (sqlc.narg(expiring_before)::timestamptz IS NULL
       OR (record_type IN ('credential', 'secret_entry')
           AND CASE WHEN content->>'expiry' ~ '^[0-9]{4}-'
                    THEN (content->>'expiry')::timestamptz < sqlc.narg(expiring_before) END))
  AND (NOT sqlc.arg(no_owner)::boolean
       OR (record_type = 'identity' AND NOT EXISTS (
           SELECT 1 FROM records owner
           WHERE owner.record_type = 'relationship' AND owner.kind = 'owned_by'
             AND owner.presence = 'present' AND owner.source_id = records.source_id
             AND owner.from_key = records.key)))
  AND (sqlc.narg(key)::text IS NULL OR key = sqlc.narg(key))
  AND (sqlc.narg(holder)::text IS NULL
       OR (record_type = 'credential' AND holder_key = sqlc.narg(holder)))
  AND (sqlc.narg(last_used_before)::timestamptz IS NULL
       OR (record_type = 'usage' AND (content->>'last_used_at' IS NULL
           OR (content->>'last_used_at')::timestamptz < sqlc.narg(last_used_before))))
;

-- name: GetObjectKey :one
-- Returns the key only if a source that is not deleted has a record with it.
-- objects has no policy that hides deleted sources, because all sources share it.
-- The key of an object recorded only by deleted sources must not be shown.
SELECT o.key FROM objects o
WHERE o.id = sqlc.arg(id)
  AND EXISTS (SELECT 1 FROM records r WHERE r.workspace_id = o.workspace_id AND r.key = o.key);

-- name: ObjectRecords :many
SELECT * FROM inventory WHERE key = sqlc.arg(key) ORDER BY source_id, record_type;

-- name: RelationshipsFrom :many
SELECT * FROM inventory
WHERE record_type = 'relationship' AND from_key = sqlc.arg(key)
ORDER BY kind, key
LIMIT 500;

-- name: RelationshipsTo :many
SELECT * FROM inventory
WHERE record_type = 'relationship' AND to_key = sqlc.arg(key)
ORDER BY kind, key
LIMIT 500;

-- name: ObjectVersions :many
SELECT v.* FROM record_versions v
WHERE v.key = sqlc.arg(key)
ORDER BY v.recorded_at DESC, v.version DESC
LIMIT 100;

-- name: ListEvents :many
SELECT e.id, e.source_id, e.run_id, e.record_type, e.key, e.event, e.changed_fields,
       e.occurred_at, o.id AS object_id
FROM change_events e
LEFT JOIN objects o ON o.workspace_id = e.workspace_id AND o.key = e.key
WHERE (sqlc.narg(run_id)::uuid IS NULL OR e.run_id = sqlc.narg(run_id))
  AND (sqlc.narg(event)::text IS NULL OR e.event = sqlc.narg(event))
  AND (sqlc.arg(before_id)::bigint = 0 OR e.id < sqlc.arg(before_id)::bigint)
ORDER BY e.id DESC
LIMIT sqlc.arg(page_size);

-- name: ListObjectEvents :many
-- ListEvents for one object's key, which can use the index on the key.
SELECT e.id, e.source_id, e.run_id, e.record_type, e.key, e.event, e.changed_fields,
       e.occurred_at, o.id AS object_id
FROM change_events e
LEFT JOIN objects o ON o.workspace_id = e.workspace_id AND o.key = e.key
WHERE e.key = sqlc.arg(key)
  AND (sqlc.narg(source_id)::uuid IS NULL OR e.source_id = sqlc.narg(source_id))
  AND (sqlc.narg(run_id)::uuid IS NULL OR e.run_id = sqlc.narg(run_id))
  AND (sqlc.narg(event)::text IS NULL OR e.event = sqlc.narg(event))
  AND (sqlc.arg(before_id)::bigint = 0 OR e.id < sqlc.arg(before_id)::bigint)
ORDER BY e.id DESC
LIMIT sqlc.arg(page_size);

-- name: ListSourceEvents :many
-- ListEvents for one source. It is a separate query because an optional filter
-- cannot use the source index under a generic plan.
SELECT e.id, e.source_id, e.run_id, e.record_type, e.key, e.event, e.changed_fields,
       e.occurred_at, o.id AS object_id
FROM change_events e
LEFT JOIN objects o ON o.workspace_id = e.workspace_id AND o.key = e.key
WHERE e.source_id = sqlc.arg(source_id)
  AND (sqlc.narg(run_id)::uuid IS NULL OR e.run_id = sqlc.narg(run_id))
  AND (sqlc.narg(event)::text IS NULL OR e.event = sqlc.narg(event))
  AND (sqlc.arg(before_id)::bigint = 0 OR e.id < sqlc.arg(before_id)::bigint)
ORDER BY e.id DESC
LIMIT sqlc.arg(page_size);

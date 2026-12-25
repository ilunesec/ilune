-- A batch is stored with a fixed number of statements. It is passed as arrays of
-- equal length, which are unnested side by side into rows. COPY is not used,
-- because PostgreSQL does not allow COPY FROM on tables with row-level security.

-- name: EnsureObjects :exec
-- The caller sorts the keys, so that parallel uploads lock them in the same
-- order.
INSERT INTO objects (workspace_id, key)
SELECT sqlc.arg(workspace_id), k.key FROM unnest(sqlc.arg(keys)::text[]) AS k(key)
ON CONFLICT DO NOTHING;

-- name: LockRecords :many
-- The stored records of the batch, locked until commit.
SELECT r.record_type, r.key, r.content, r.content_hash, r.version, r.presence,
       r.last_seen_sequence
FROM records r
JOIN (SELECT unnest(sqlc.arg(record_types)::text[]) AS record_type,
            unnest(sqlc.arg(keys)::text[]) AS key) AS b
  ON r.record_type = b.record_type AND r.key = b.key
WHERE r.source_id = sqlc.arg(source_id)
FOR UPDATE OF r;

-- name: InsertRecords :exec
INSERT INTO records (workspace_id, source_id, record_type, key, unit, kind, presence,
                     content, content_hash, version, from_key, to_key, first_seen_run,
                     last_seen_run, last_seen_sequence, last_seen_at)
SELECT sqlc.arg(workspace_id), sqlc.arg(source_id), b.record_type, b.key, b.unit, b.kind,
       'present', b.content, b.content_hash, 1, NULLIF(b.from_key, ''), NULLIF(b.to_key, ''),
       sqlc.arg(run_id), sqlc.arg(run_id), sqlc.arg(sequence), sqlc.arg(seen_at)
FROM (SELECT unnest(sqlc.arg(record_types)::text[]) AS record_type,
            unnest(sqlc.arg(keys)::text[]) AS key,
            unnest(sqlc.arg(units)::text[]) AS unit,
            unnest(sqlc.arg(kinds)::text[]) AS kind,
            unnest(sqlc.arg(contents)::jsonb[]) AS content,
            unnest(sqlc.arg(content_hashes)::bytea[]) AS content_hash,
            unnest(sqlc.arg(from_keys)::text[]) AS from_key,
            unnest(sqlc.arg(to_keys)::text[]) AS to_key) AS b;

-- name: TouchRecords :exec
-- Marks records that did not change as seen.
UPDATE records r
SET presence = 'present', last_seen_run = sqlc.arg(run_id),
    last_seen_sequence = sqlc.arg(sequence), last_seen_at = sqlc.arg(seen_at)
FROM (SELECT unnest(sqlc.arg(record_types)::text[]) AS record_type,
            unnest(sqlc.arg(keys)::text[]) AS key) AS b
WHERE r.source_id = sqlc.arg(source_id) AND r.record_type = b.record_type
  AND r.key = b.key;

-- name: UpdateRecords :exec
-- Stores changed records with their new version and marks them as seen.
UPDATE records r
SET unit = b.unit, kind = b.kind, presence = 'present', content = b.content,
    content_hash = b.content_hash, version = b.version, from_key = NULLIF(b.from_key, ''),
    to_key = NULLIF(b.to_key, ''), last_seen_run = sqlc.arg(run_id),
    last_seen_sequence = sqlc.arg(sequence), last_seen_at = sqlc.arg(seen_at)
FROM (SELECT unnest(sqlc.arg(record_types)::text[]) AS record_type,
            unnest(sqlc.arg(keys)::text[]) AS key,
            unnest(sqlc.arg(units)::text[]) AS unit,
            unnest(sqlc.arg(kinds)::text[]) AS kind,
            unnest(sqlc.arg(contents)::jsonb[]) AS content,
            unnest(sqlc.arg(content_hashes)::bytea[]) AS content_hash,
            unnest(sqlc.arg(versions)::integer[]) AS version,
            unnest(sqlc.arg(from_keys)::text[]) AS from_key,
            unnest(sqlc.arg(to_keys)::text[]) AS to_key) AS b
WHERE r.source_id = sqlc.arg(source_id) AND r.record_type = b.record_type
  AND r.key = b.key;

-- name: InsertVersions :exec
INSERT INTO record_versions (workspace_id, source_id, record_type, key, version, content,
                             run_id)
SELECT sqlc.arg(workspace_id), sqlc.arg(source_id), b.record_type, b.key, b.version,
       b.content, sqlc.arg(run_id)
FROM (SELECT unnest(sqlc.arg(record_types)::text[]) AS record_type,
            unnest(sqlc.arg(keys)::text[]) AS key,
            unnest(sqlc.arg(versions)::integer[]) AS version,
            unnest(sqlc.arg(contents)::jsonb[]) AS content) AS b;

-- name: InsertEvents :exec
-- Stores change events in the given order, from a JSON array of {record_type,
-- key, event, changed_fields}.
INSERT INTO change_events (workspace_id, source_id, run_id, record_type, key, event,
                           changed_fields)
SELECT sqlc.arg(workspace_id), sqlc.arg(source_id), sqlc.arg(run_id),
       e.value->>'record_type', e.value->>'key', e.value->>'event',
       ARRAY(SELECT jsonb_array_elements_text(e.value->'changed_fields'))
FROM jsonb_array_elements(sqlc.arg(events)::jsonb) WITH ORDINALITY AS e(value, position)
ORDER BY e.position;

-- name: GetRecord :one
SELECT presence, version, content, last_seen_run
FROM records
WHERE source_id = sqlc.arg(source_id) AND record_type = sqlc.arg(record_type)
  AND key = sqlc.arg(key);

-- name: ListRunEvents :many
SELECT record_type, key, event, changed_fields
FROM change_events
WHERE run_id = sqlc.arg(run_id)
ORDER BY id;

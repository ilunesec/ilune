-- name: CreateSource :one
INSERT INTO sources (workspace_id, name, integration, config, environment, ends_on, created_by)
VALUES (sqlc.arg(workspace_id), sqlc.arg(name), sqlc.arg(integration), sqlc.arg(config),
        sqlc.narg(environment), sqlc.narg(ends_on), sqlc.narg(created_by))
RETURNING id;

-- name: ListSources :many
SELECT * FROM sources
WHERE deleted_at IS NULL
ORDER BY name;

-- name: GetSourceByName :one
SELECT id, name, integration, config, environment, ends_on, enabled
FROM sources
WHERE name = sqlc.arg(name) AND deleted_at IS NULL;

-- name: NextRunSequence :one
-- Locks the source and gives it the next run number. A disabled source gets none.
-- This is checked under the lock, so a disable that commits during an upload
-- still refuses it.
UPDATE sources SET last_run_sequence = last_run_sequence + 1, updated_at = now()
WHERE id = sqlc.arg(id) AND enabled
RETURNING last_run_sequence;

-- name: LockSourceSystems :exec
-- Locks finding and creating sources of one integration in the workspace. The
-- unique index compares settings as stored, but two sources are the same system
-- if their lists have the same items in another order (ingest.SourceForSystem).
SELECT pg_advisory_xact_lock(hashtextextended(
    'ilune.source-system:' || current_setting('ilune.workspace_id') || ':' ||
    sqlc.arg(integration)::text, 0));

-- name: ListSourceSystems :many
-- The settings of the sources of an integration.
SELECT name, config FROM sources
WHERE integration = sqlc.arg(integration) AND deleted_at IS NULL
ORDER BY name;

-- name: ResolveSources :many
-- Sources that match the refs by ID or name.
SELECT id, name FROM sources
WHERE deleted_at IS NULL
  AND (id::text = ANY(sqlc.arg(refs)::text[]) OR name = ANY(sqlc.arg(refs)::text[]));

-- name: UpdateSource :one
-- Changes the lifecycle settings. A deleted source cannot be changed.
UPDATE sources SET environment = sqlc.narg(environment), ends_on = sqlc.narg(ends_on),
                   enabled = sqlc.arg(enabled), updated_at = now()
WHERE id = sqlc.arg(id) AND deleted_at IS NULL
RETURNING id;

-- name: DeleteSource :one
-- Marks the source deleted, which hides its rows from queries. Close its scan
-- requests first, because they are hidden too.
UPDATE sources SET deleted_at = now(), deleted_by = sqlc.arg(deleted_by), updated_at = now()
WHERE id = sqlc.arg(id) AND deleted_at IS NULL
RETURNING name;

-- name: ListDeletedSources :many
-- Deleted sources that are not purged yet, newest first.
SELECT * FROM sources
WHERE deleted_at IS NOT NULL
ORDER BY deleted_at DESC, name;

-- name: RequestPurge :one
-- Requests a purge of a deleted source. A second request changes nothing.
UPDATE sources SET purge_requested_at = coalesce(purge_requested_at, now()),
                   purge_requested_by = coalesce(purge_requested_by, sqlc.arg(requested_by))
WHERE id = sqlc.arg(id) AND deleted_at IS NOT NULL
RETURNING *;

-- name: PurgeRequestedSources :many
-- Sources waiting to be purged, oldest request first.
SELECT id, name, purge_requested_by FROM sources
WHERE purge_requested_at IS NOT NULL
ORDER BY purge_requested_at;

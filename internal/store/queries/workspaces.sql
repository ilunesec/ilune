-- name: EnsureWorkspace :one
-- Returns the workspace with this name, and creates it if needed. workspaces has
-- no row-level security, so no workspace has to be set.
INSERT INTO workspaces (name) VALUES (sqlc.arg(name))
ON CONFLICT (name) DO UPDATE SET name = EXCLUDED.name
RETURNING id;

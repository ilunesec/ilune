-- What the identity list filters, counts and sorts by: each
-- identity's open issues, owner state, use and first sighting. Owner state and
-- use follow the open findings, so a filter never disagrees with the issues
-- shown beside it.

-- +goose Up
-- An identity's issues and owners, derived when its connection's findings are
-- evaluated (RefreshIdentityAttention, in the same transaction), because
-- working them out for every identity on every read does not scale to large
-- inventories. A row exists once the connection has been evaluated.
CREATE TABLE identity_attention (
    workspace_id  uuid NOT NULL,
    connection_id uuid NOT NULL,
    key           text NOT NULL,
    -- Checks with an open finding on the identity or a credential it holds.
    checks        text[] NOT NULL,
    issue_count   integer NOT NULL CHECK (issue_count >= 0),
    -- The worst open severity: 3 high, 2 medium, 1 low, 0 none.
    severity_rank integer NOT NULL CHECK (severity_rank BETWEEN 0 AND 3),
    -- Owners from present owned_by relationships and by assignment.
    owner_keys    text[] NOT NULL,
    owner_names   text NOT NULL,
    first_owner   text,
    PRIMARY KEY (workspace_id, connection_id, key),
    FOREIGN KEY (workspace_id, connection_id) REFERENCES connections (workspace_id, id)
);

ALTER TABLE identity_attention ENABLE ROW LEVEL SECURITY;
ALTER TABLE identity_attention FORCE ROW LEVEL SECURITY;
CREATE POLICY workspace_isolation ON identity_attention
    USING (workspace_id = NULLIF(current_setting('ilune.workspace_id', true), '')::uuid)
    WITH CHECK (workspace_id = NULLIF(current_setting('ilune.workspace_id', true), '')::uuid);

-- RefreshIdentityAttention looks an identity's findings up by object.
CREATE INDEX findings_open_object ON findings (workspace_id, object_id)
    WHERE resolved_at IS NULL;

CREATE VIEW identity_facts WITH (security_invoker = true) AS
SELECT i.object_id,
       i.workspace_id,
       i.connection_id,
       i.key,
       i.kind,
       i.presence,
       i.unverified,
       i.last_seen_at,
       i.content,
       lower(coalesce(i.content->>'display_name', '')) AS sort_name,
       coalesce(first_run.started_at, first_run.created_at) AS first_seen_at,
       lower(cn.connector || ' ' || cn.name) AS source_name,
       coalesce(a.checks, '{}') AS checks,
       coalesce(a.issue_count, 0) AS issue_count,
       CASE coalesce(a.severity_rank, 0) WHEN 3 THEN 'high' WHEN 2 THEN 'medium'
                                         WHEN 1 THEN 'low' ELSE 'none' END AS severity,
       coalesce(a.severity_rank, 0) AS severity_rank,
       coalesce(a.owner_keys, '{}') AS owner_keys,
       coalesce(a.owner_names, '') AS owner_names,
       a.first_owner,
       CASE WHEN 'owner_gone' = ANY (a.checks) THEN 'gone'
            WHEN 'owner_disabled' = ANY (a.checks) THEN 'disabled'
            WHEN 'no_owner' = ANY (a.checks) THEN 'none'
            WHEN cardinality(a.owner_keys) > 0 THEN 'has'
            ELSE 'not_recorded' END AS owner_state,
       u.content AS usage,
       usage_time.last_used_at,
       -- Measured from the scan that last read the use, as the unused check is.
       CASE WHEN usage_time.last_used_at >= u.last_seen_at - interval '90 days' THEN 'recent'
            WHEN 'unused' = ANY (a.checks) THEN 'idle'
            ELSE 'not_measured' END AS use_state
FROM inventory i
JOIN records r
    ON r.workspace_id = i.workspace_id AND r.connection_id = i.connection_id
   AND r.record_type = 'identity' AND r.key = i.key
LEFT JOIN scan_runs first_run
    ON first_run.workspace_id = r.workspace_id AND first_run.id = r.first_seen_run
JOIN connections cn ON cn.workspace_id = i.workspace_id AND cn.id = i.connection_id
LEFT JOIN identity_attention a
    ON a.workspace_id = i.workspace_id AND a.connection_id = i.connection_id AND a.key = i.key
LEFT JOIN records u
    ON u.workspace_id = i.workspace_id AND u.connection_id = i.connection_id
   AND u.record_type = 'usage' AND u.presence = 'present' AND u.key = i.key
CROSS JOIN LATERAL (
    SELECT CASE WHEN u.content->>'last_used_at' ~ '^[0-9]{4}-'
                THEN (u.content->>'last_used_at')::timestamptz END AS last_used_at
) usage_time
WHERE i.record_type = 'identity';

-- +goose Down
DROP VIEW identity_facts;
DROP INDEX findings_open_object;
DROP TABLE identity_attention;

-- How many of an identity's open issues are new since its connection's latest
-- scan, for "N new since the last scan". Set by
-- RefreshIdentityAttention, and filled in here for the identities already derived.

-- +goose Up
ALTER TABLE identity_attention
    ADD COLUMN new_issue_count integer NOT NULL DEFAULT 0 CHECK (new_issue_count >= 0);

-- The control plane's role owns these tables but is bound by their policies;
-- lifting FORCE for this transaction lets it fill in every workspace's rows.
ALTER TABLE identity_attention NO FORCE ROW LEVEL SECURITY;
ALTER TABLE findings NO FORCE ROW LEVEL SECURITY;
ALTER TABLE objects NO FORCE ROW LEVEL SECURITY;
ALTER TABLE records NO FORCE ROW LEVEL SECURITY;
ALTER TABLE scan_runs NO FORCE ROW LEVEL SECURITY;

UPDATE identity_attention a SET new_issue_count = fresh.n
FROM (
    SELECT a2.workspace_id, a2.connection_id, a2.key, count(*)::integer AS n
    FROM identity_attention a2
    JOIN objects io ON io.workspace_id = a2.workspace_id AND io.key = a2.key
    JOIN LATERAL (
        SELECT r.created_at AS began
        FROM scan_runs r
        WHERE r.workspace_id = a2.workspace_id AND r.connection_id = a2.connection_id
          AND r.state IN ('complete', 'complete_with_warnings', 'partial')
        ORDER BY r.sequence DESC LIMIT 1
    ) latest ON true
    JOIN findings f
        ON f.workspace_id = a2.workspace_id AND f.resolved_at IS NULL
       AND f.first_seen >= latest.began
       AND (f.object_id = io.id OR f.object_id IN (
            SELECT co.id FROM records c
            JOIN objects co ON co.workspace_id = c.workspace_id AND co.key = c.key
            WHERE c.workspace_id = a2.workspace_id AND c.connection_id = a2.connection_id
              AND c.record_type = 'credential' AND c.presence = 'present'
              AND c.holder_key = a2.key))
    GROUP BY a2.workspace_id, a2.connection_id, a2.key
) fresh
WHERE a.workspace_id = fresh.workspace_id AND a.connection_id = fresh.connection_id
  AND a.key = fresh.key;

ALTER TABLE identity_attention FORCE ROW LEVEL SECURITY;
ALTER TABLE findings FORCE ROW LEVEL SECURITY;
ALTER TABLE objects FORCE ROW LEVEL SECURITY;
ALTER TABLE records FORCE ROW LEVEL SECURITY;
ALTER TABLE scan_runs FORCE ROW LEVEL SECURITY;

-- The identity list reads the count through identity_facts.
CREATE OR REPLACE VIEW identity_facts WITH (security_invoker = true) AS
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
            ELSE 'not_measured' END AS use_state,
       coalesce(a.new_issue_count, 0) AS new_issue_count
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
-- A view cannot drop a column in place, so the previous one is restored whole.
DROP VIEW identity_facts;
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
ALTER TABLE identity_attention DROP COLUMN new_issue_count;

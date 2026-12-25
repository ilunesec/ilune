-- Secret-store entries, such as Key Vault secrets, keys and certificates, are
-- listed with identities: identity_facts reads them too
-- and says which record type each row is. RefreshIdentityAttention derives
-- their issues from now on; the entries already recorded are filled in here.

-- +goose Up
-- identity_facts read each record a second time for the scan that first saw
-- it. Joined on a record type that is not a constant, that lookup skipped
-- through every record type of the connection, so inventory now carries it.
CREATE OR REPLACE VIEW inventory WITH (security_invoker = true) AS
SELECT o.id AS object_id,
       r.workspace_id,
       r.connection_id,
       r.record_type,
       r.key,
       r.kind,
       r.unit,
       r.presence,
       (us.last_status IS DISTINCT FROM 'complete') AS unverified,
       r.version,
       r.last_seen_at,
       r.content,
       r.from_key,
       r.to_key,
       r.holder_key,
       r.first_seen_run
FROM records r
JOIN objects o ON o.workspace_id = r.workspace_id AND o.key = r.key
LEFT JOIN unit_status us
    ON us.workspace_id = r.workspace_id AND us.connection_id = r.connection_id AND us.unit = r.unit;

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
       coalesce(a.new_issue_count, 0) AS new_issue_count,
       i.record_type
FROM inventory i
LEFT JOIN scan_runs first_run
    ON first_run.workspace_id = i.workspace_id AND first_run.id = i.first_seen_run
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
WHERE i.record_type IN ('identity', 'secret_entry');

-- The control plane's role owns these tables but is bound by their policies;
-- lifting FORCE for this transaction lets it fill in every workspace's rows.
ALTER TABLE identity_attention NO FORCE ROW LEVEL SECURITY;
ALTER TABLE findings NO FORCE ROW LEVEL SECURITY;
ALTER TABLE manual_owners NO FORCE ROW LEVEL SECURITY;
ALTER TABLE objects NO FORCE ROW LEVEL SECURITY;
ALTER TABLE records NO FORCE ROW LEVEL SECURITY;
ALTER TABLE scan_runs NO FORCE ROW LEVEL SECURITY;

-- An entry holds no credentials and grants nothing, so its issues are its own
-- findings. Its owners are found as RefreshIdentityAttention finds them.
INSERT INTO identity_attention (workspace_id, connection_id, key, checks, issue_count,
                                severity_rank, owner_keys, owner_names, first_owner,
                                privileged, new_issue_count)
SELECT e.workspace_id, e.connection_id, e.key,
       coalesce(issues.checks, '{}'), issues.issue_count, coalesce(issues.worst, 0),
       coalesce(owners.owner_keys, '{}'), coalesce(owners.owner_names, ''), owners.first_owner,
       false, issues.new_count
FROM records e
JOIN objects eo ON eo.workspace_id = e.workspace_id AND eo.key = e.key
LEFT JOIN LATERAL (
    SELECT r.created_at AS began
    FROM scan_runs r
    WHERE r.workspace_id = e.workspace_id AND r.connection_id = e.connection_id
      AND r.state IN ('complete', 'complete_with_warnings', 'partial')
    ORDER BY r.sequence DESC LIMIT 1
) latest ON true
CROSS JOIN LATERAL (
    SELECT array_agg(DISTINCT f.check_id)::text[] AS checks,
           count(*)::integer AS issue_count,
           max(CASE f.severity WHEN 'high' THEN 3 WHEN 'medium' THEN 2 ELSE 1 END) AS worst,
           (count(*) FILTER (WHERE f.first_seen >= latest.began))::integer AS new_count
    FROM findings f
    WHERE f.workspace_id = e.workspace_id AND f.object_id = eo.id AND f.resolved_at IS NULL
) issues
CROSS JOIN LATERAL (
    SELECT array_agg(DISTINCT y.owner_key)::text[] AS owner_keys,
           string_agg(lower(y.name), ' ' ORDER BY lower(y.name)) AS owner_names,
           min(lower(y.name)) AS first_owner
    FROM (
        SELECT rel.to_key AS owner_key,
               coalesce(rel.content->'to'->>'display_name', rel.to_key) AS name
        FROM records rel
        WHERE rel.workspace_id = e.workspace_id AND rel.from_key = e.key
          AND rel.record_type = 'relationship' AND rel.connection_id = e.connection_id
          AND rel.kind = 'owned_by' AND rel.presence = 'present'
        UNION ALL
        SELECT m.owner_key, coalesce(nullif(m.display_name, ''), m.owner_key)
        FROM manual_owners m
        WHERE m.workspace_id = e.workspace_id AND m.object_id = eo.id
    ) y
) owners
WHERE e.record_type = 'secret_entry'
ON CONFLICT (workspace_id, connection_id, key) DO NOTHING;

ALTER TABLE identity_attention FORCE ROW LEVEL SECURITY;
ALTER TABLE findings FORCE ROW LEVEL SECURITY;
ALTER TABLE manual_owners FORCE ROW LEVEL SECURITY;
ALTER TABLE objects FORCE ROW LEVEL SECURITY;
ALTER TABLE records FORCE ROW LEVEL SECURITY;
ALTER TABLE scan_runs FORCE ROW LEVEL SECURITY;

-- +goose Down
-- A view cannot drop a column in place, so the previous ones are restored whole.
DROP VIEW identity_facts;
DROP VIEW inventory;
CREATE VIEW inventory WITH (security_invoker = true) AS
SELECT o.id AS object_id,
       r.workspace_id,
       r.connection_id,
       r.record_type,
       r.key,
       r.kind,
       r.unit,
       r.presence,
       (us.last_status IS DISTINCT FROM 'complete') AS unverified,
       r.version,
       r.last_seen_at,
       r.content,
       r.from_key,
       r.to_key,
       r.holder_key
FROM records r
JOIN objects o ON o.workspace_id = r.workspace_id AND o.key = r.key
LEFT JOIN unit_status us
    ON us.workspace_id = r.workspace_id AND us.connection_id = r.connection_id AND us.unit = r.unit;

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

ALTER TABLE identity_attention NO FORCE ROW LEVEL SECURITY;
ALTER TABLE records NO FORCE ROW LEVEL SECURITY;
DELETE FROM identity_attention a
WHERE EXISTS (
    SELECT 1 FROM records e
    WHERE e.workspace_id = a.workspace_id AND e.connection_id = a.connection_id
      AND e.record_type = 'secret_entry' AND e.key = a.key);
ALTER TABLE identity_attention FORCE ROW LEVEL SECURITY;
ALTER TABLE records FORCE ROW LEVEL SECURITY;

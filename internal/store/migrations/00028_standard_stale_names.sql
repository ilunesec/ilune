-- Standard terms: the unused check is stale and privileged_unused is
-- privileged_stale, and the identity use state idle is stale. Stored findings and the
-- identity issue lists take the new check IDs; records are not rewritten (test data is
-- reset after the renames).

-- +goose Up
-- The control plane's role owns these tables but is bound by their policies;
-- lifting FORCE for this transaction lets it rename every workspace's checks.
ALTER TABLE findings NO FORCE ROW LEVEL SECURITY;
ALTER TABLE identity_attention NO FORCE ROW LEVEL SECURITY;
ALTER TABLE findings DROP CONSTRAINT findings_check_id_check;
UPDATE findings SET check_id = CASE check_id WHEN 'unused' THEN 'stale' ELSE 'privileged_stale' END
WHERE check_id IN ('unused', 'privileged_unused');
UPDATE identity_attention
SET checks = array_replace(
    array_replace(checks, 'unused', 'stale'), 'privileged_unused', 'privileged_stale')
WHERE checks && ARRAY['unused', 'privileged_unused']::text[];
ALTER TABLE findings FORCE ROW LEVEL SECURITY;
ALTER TABLE identity_attention FORCE ROW LEVEL SECURITY;
ALTER TABLE findings ADD CONSTRAINT findings_check_id_check CHECK (check_id IN (
    'credential_expired', 'credential_expiring', 'secret_no_expiry',
    'stale', 'privileged_stale', 'no_owner', 'owner_gone',
    'owner_disabled', 'key_not_rotated', 'sas_no_expiry_policy',
    'external_privileged', 'key_too_small', 'weak_signature_algorithm',
    'certificate_not_auto_renewed', 'key_exportable'));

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
       -- Measured from the scan that last read the use, as the stale check is.
       CASE WHEN usage_time.last_used_at >= u.last_seen_at - interval '90 days' THEN 'recent'
            WHEN 'stale' = ANY (a.checks) THEN 'stale'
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

-- +goose Down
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
-- lifting FORCE for this transaction lets it rename every workspace's checks.
ALTER TABLE findings NO FORCE ROW LEVEL SECURITY;
ALTER TABLE identity_attention NO FORCE ROW LEVEL SECURITY;
ALTER TABLE findings DROP CONSTRAINT findings_check_id_check;
UPDATE findings SET check_id = CASE check_id WHEN 'stale' THEN 'unused' ELSE 'privileged_unused' END
WHERE check_id IN ('stale', 'privileged_stale');
UPDATE identity_attention
SET checks = array_replace(
    array_replace(checks, 'stale', 'unused'), 'privileged_stale', 'privileged_unused')
WHERE checks && ARRAY['stale', 'privileged_stale']::text[];
ALTER TABLE findings FORCE ROW LEVEL SECURITY;
ALTER TABLE identity_attention FORCE ROW LEVEL SECURITY;
ALTER TABLE findings ADD CONSTRAINT findings_check_id_check CHECK (check_id IN (
    'credential_expired', 'credential_expiring', 'secret_no_expiry',
    'unused', 'privileged_unused', 'no_owner', 'owner_gone',
    'owner_disabled', 'key_not_rotated', 'sas_no_expiry_policy',
    'external_privileged', 'key_too_small', 'weak_signature_algorithm',
    'certificate_not_auto_renewed', 'key_exportable'));

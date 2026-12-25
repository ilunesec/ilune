-- Four checks of keys and certificates join the named checks:
-- key_too_small, weak_signature_algorithm, certificate_not_auto_renewed and
-- key_exportable.

-- +goose Up
ALTER TABLE findings DROP CONSTRAINT findings_check_id_check;
ALTER TABLE findings ADD CONSTRAINT findings_check_id_check CHECK (check_id IN (
    'credential_expired', 'credential_expiring', 'secret_no_expiry',
    'unused', 'privileged_unused', 'no_owner', 'owner_gone',
    'owner_disabled', 'key_not_rotated', 'sas_no_expiry_policy',
    'external_privileged', 'key_too_small', 'weak_signature_algorithm',
    'certificate_not_auto_renewed', 'key_exportable'));

-- +goose Down
-- The control plane's role owns these tables but is bound by their policies;
-- lifting FORCE for this transaction lets it clean every workspace's rows.
ALTER TABLE findings NO FORCE ROW LEVEL SECURITY;
ALTER TABLE identity_attention NO FORCE ROW LEVEL SECURITY;
ALTER TABLE objects NO FORCE ROW LEVEL SECURITY;
ALTER TABLE scan_runs NO FORCE ROW LEVEL SECURITY;

DELETE FROM findings WHERE check_id IN (
    'key_too_small', 'weak_signature_algorithm', 'certificate_not_auto_renewed',
    'key_exportable');

-- The inventory reads issues from identity_attention, so the rows that listed
-- a removed check are counted again from the findings left, as
-- RefreshIdentityAttention counts them.
UPDATE identity_attention a
SET (checks, issue_count, severity_rank, new_issue_count) = (
    SELECT coalesce(array_agg(DISTINCT f.check_id), '{}')::text[],
           count(*)::integer,
           coalesce(max(CASE f.severity WHEN 'high' THEN 3 WHEN 'medium' THEN 2 ELSE 1 END), 0),
           (count(*) FILTER (WHERE f.first_seen >= (
               SELECT r.created_at FROM scan_runs r
               WHERE r.workspace_id = a.workspace_id AND r.connection_id = a.connection_id
                 AND r.state IN ('complete', 'complete_with_warnings', 'partial')
               ORDER BY r.sequence DESC LIMIT 1)))::integer
    FROM findings f
    JOIN objects o ON o.workspace_id = f.workspace_id AND o.id = f.object_id
    WHERE f.workspace_id = a.workspace_id AND o.key = a.key AND f.resolved_at IS NULL)
WHERE a.checks && ARRAY['key_too_small', 'weak_signature_algorithm',
                        'certificate_not_auto_renewed', 'key_exportable']::text[];

ALTER TABLE findings FORCE ROW LEVEL SECURITY;
ALTER TABLE identity_attention FORCE ROW LEVEL SECURITY;
ALTER TABLE objects FORCE ROW LEVEL SECURITY;
ALTER TABLE scan_runs FORCE ROW LEVEL SECURITY;

ALTER TABLE findings DROP CONSTRAINT findings_check_id_check;
ALTER TABLE findings ADD CONSTRAINT findings_check_id_check CHECK (check_id IN (
    'credential_expired', 'credential_expiring', 'secret_no_expiry',
    'unused', 'privileged_unused', 'no_owner', 'owner_gone',
    'owner_disabled', 'key_not_rotated', 'sas_no_expiry_policy',
    'external_privileged'));

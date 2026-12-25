-- The AWS and Google Cloud integrations take the provider's name, so that a
-- later service of the same account or project joins them as another area:
-- aws_secrets_manager is aws, gcp_secret_manager is gcp, and their secret kinds
-- are aws.secrets_manager_secret and gcp.secret_manager_secret. Sources,
-- records' kinds and scanners' unlisted sources take the new names, so a source
-- saved under the old name scans into the same records.
--
-- A record's stored content, its history and the audit log keep the names they
-- were written with: the content hash covers that content, so the first scan
-- after the rename stores each renamed secret as a new version with a change
-- event that names its kind, as the scanner now writes it.

-- +goose Up
-- The control plane's role owns these tables but is bound by their policies;
-- lifting FORCE for this transaction lets it rename every workspace's rows,
-- deleted sources' included.
ALTER TABLE sources NO FORCE ROW LEVEL SECURITY;
ALTER TABLE records NO FORCE ROW LEVEL SECURITY;
ALTER TABLE scanners NO FORCE ROW LEVEL SECURITY;

UPDATE sources s SET integration = m.new
FROM (VALUES ('aws_secrets_manager', 'aws'), ('gcp_secret_manager', 'gcp')) AS m(old, new)
WHERE s.integration = m.old;

UPDATE records r SET kind = m.new
FROM (VALUES ('aws_secrets_manager.secret', 'aws.secrets_manager_secret'),
             ('gcp_secret_manager.secret', 'gcp.secret_manager_secret')) AS m(old, new)
WHERE r.kind = m.old;

UPDATE scanners s
SET not_allowed = (
    SELECT jsonb_agg(CASE WHEN m.new IS NULL THEN e.item
                          ELSE jsonb_set(e.item, '{integration}', to_jsonb(m.new)) END
                     ORDER BY e.position)
    FROM jsonb_array_elements(s.not_allowed) WITH ORDINALITY AS e(item, position)
    LEFT JOIN (VALUES ('aws_secrets_manager', 'aws'), ('gcp_secret_manager', 'gcp')) AS m(old, new)
      ON e.item->>'integration' = m.old)
WHERE EXISTS (SELECT 1 FROM jsonb_array_elements(s.not_allowed) AS e(item)
              WHERE e.item->>'integration' IN ('aws_secrets_manager', 'gcp_secret_manager'));

ALTER TABLE sources FORCE ROW LEVEL SECURITY;
ALTER TABLE records FORCE ROW LEVEL SECURITY;
ALTER TABLE scanners FORCE ROW LEVEL SECURITY;

-- +goose Down
ALTER TABLE sources NO FORCE ROW LEVEL SECURITY;
ALTER TABLE records NO FORCE ROW LEVEL SECURITY;
ALTER TABLE scanners NO FORCE ROW LEVEL SECURITY;

UPDATE sources s SET integration = m.new
FROM (VALUES ('aws', 'aws_secrets_manager'), ('gcp', 'gcp_secret_manager')) AS m(old, new)
WHERE s.integration = m.old;

UPDATE records r SET kind = m.new
FROM (VALUES ('aws.secrets_manager_secret', 'aws_secrets_manager.secret'),
             ('gcp.secret_manager_secret', 'gcp_secret_manager.secret')) AS m(old, new)
WHERE r.kind = m.old;

UPDATE scanners s
SET not_allowed = (
    SELECT jsonb_agg(CASE WHEN m.new IS NULL THEN e.item
                          ELSE jsonb_set(e.item, '{integration}', to_jsonb(m.new)) END
                     ORDER BY e.position)
    FROM jsonb_array_elements(s.not_allowed) WITH ORDINALITY AS e(item, position)
    LEFT JOIN (VALUES ('aws', 'aws_secrets_manager'), ('gcp', 'gcp_secret_manager')) AS m(old, new)
      ON e.item->>'integration' = m.old)
WHERE EXISTS (SELECT 1 FROM jsonb_array_elements(s.not_allowed) AS e(item)
              WHERE e.item->>'integration' IN ('aws', 'gcp'));

ALTER TABLE sources FORCE ROW LEVEL SECURITY;
ALTER TABLE records FORCE ROW LEVEL SECURITY;
ALTER TABLE scanners FORCE ROW LEVEL SECURITY;

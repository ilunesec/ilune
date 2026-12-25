-- The azure integration's secrets, keys and certificates areas now have one
-- instance per vault, such as secrets/billing-kv, instead of one per
-- subscription, so a vault Ilune cannot read leaves only its own areas
-- incomplete. This moves what was stored under a subscription's instance to
-- the instance of each vault its entries came from: the entries themselves,
-- the findings and evidence that name their unit, and the unit's status.
--
-- Each vault's instance takes the status of its subscription's instance. A
-- complete subscription instance read every vault in full, so each vault was
-- complete in the same runs; an incomplete one stays incomplete for every
-- vault until the next scan, which is cautious but never claims a read that
-- did not happen. A vault whose entries sit under two subscriptions' instances,
-- as after a move, keeps only what both say: a status or run they disagree on
-- becomes partial, or no run. Without this step the old instances would count as unseen
-- and the findings' evidence would name a unit no scan completes again, so
-- findings that no longer match would never resolve.
--
-- An instance that already has a status, such as a vault a newer scanner read
-- before this migration ran, keeps its own: it describes that vault exactly.
--
-- Runs' coverage and warnings keep the instance names they were written with,
-- so an incomplete instance shows no reason until its next scan.

-- +goose Up
-- The control plane's role owns these tables but is bound by their policies;
-- lifting FORCE for this transaction lets it move every workspace's rows,
-- deleted sources' included.
ALTER TABLE sources NO FORCE ROW LEVEL SECURITY;
ALTER TABLE records NO FORCE ROW LEVEL SECURITY;
ALTER TABLE unit_status NO FORCE ROW LEVEL SECURITY;
ALTER TABLE findings NO FORCE ROW LEVEL SECURITY;
ALTER TABLE finding_sources NO FORCE ROW LEVEL SECURITY;
ALTER TABLE objects NO FORCE ROW LEVEL SECURITY;

-- Each entry under a subscription's instance, with its vault's instance: the
-- vault the entry names, or else the first label of the vault host in its key.
-- sqlc reads every statement here as schema; inside a DO block it does not
-- take the temporary table for a table of the schema.
-- +goose StatementBegin
DO $$
BEGIN
    CREATE TEMPORARY TABLE vault_unit_moves ON COMMIT DROP AS
    SELECT r.workspace_id, r.source_id, r.key, r.unit AS old_unit,
           split_part(r.unit, '/', 1) || '/' || lower(coalesce(
               nullif(r.content->'attributes'->>'vault', ''),
               split_part(split_part(substr(r.key, strpos(r.key, ':') + 1), '/', 1), '.', 1)))
               AS new_unit
    FROM records r
    JOIN sources s ON s.workspace_id = r.workspace_id AND s.id = r.source_id
    WHERE s.integration = 'azure' AND r.record_type = 'secret_entry'
      AND r.unit ~ '^(secrets|keys|certificates)/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$';

    INSERT INTO unit_status (workspace_id, source_id, unit, last_run, last_status,
                             first_complete_run, last_complete_run, retired_run, held_run)
    SELECT u.workspace_id, u.source_id, m.new_unit,
           min(u.last_run::text)::uuid,
           CASE WHEN count(DISTINCT u.last_run) = 1 AND count(DISTINCT u.last_status) = 1
                THEN min(u.last_status) ELSE 'partial' END,
           CASE WHEN bool_and(u.first_complete_run IS NOT NULL)
                     AND count(DISTINCT u.first_complete_run) = 1
                THEN min(u.first_complete_run::text)::uuid END,
           CASE WHEN bool_and(u.last_complete_run IS NOT NULL)
                     AND count(DISTINCT u.last_complete_run) = 1
                THEN min(u.last_complete_run::text)::uuid END,
           CASE WHEN bool_and(u.retired_run IS NOT NULL) AND count(DISTINCT u.retired_run) = 1
                THEN min(u.retired_run::text)::uuid END,
           CASE WHEN bool_and(u.held_run IS NOT NULL) AND count(DISTINCT u.held_run) = 1
                THEN min(u.held_run::text)::uuid END
    FROM unit_status u
    JOIN (SELECT DISTINCT workspace_id, source_id, old_unit, new_unit FROM vault_unit_moves) m
      ON m.workspace_id = u.workspace_id AND m.source_id = u.source_id AND m.old_unit = u.unit
    GROUP BY u.workspace_id, u.source_id, m.new_unit
    ON CONFLICT (workspace_id, source_id, unit) DO NOTHING;

    UPDATE finding_sources fs SET unit = m.new_unit
    FROM findings f, objects o, vault_unit_moves m
    WHERE f.workspace_id = fs.workspace_id AND f.id = fs.finding_id
      AND o.workspace_id = f.workspace_id AND o.id = f.object_id
      AND m.workspace_id = fs.workspace_id AND m.source_id = fs.source_id
      AND m.key = o.key AND m.old_unit = fs.unit;

    UPDATE findings f SET unit = m.new_unit
    FROM objects o, vault_unit_moves m
    WHERE o.workspace_id = f.workspace_id AND o.id = f.object_id
      AND m.workspace_id = f.workspace_id AND m.source_id = f.source_id
      AND m.key = o.key AND m.old_unit = f.unit;

    UPDATE records r SET unit = m.new_unit
    FROM vault_unit_moves m
    WHERE m.workspace_id = r.workspace_id AND m.source_id = r.source_id
      AND r.record_type = 'secret_entry' AND m.key = r.key;

    -- Every subscription instance goes, those that held no entries too: left
    -- behind, a complete discovery would count them as unseen.
    DELETE FROM unit_status u
    USING sources s
    WHERE s.workspace_id = u.workspace_id AND s.id = u.source_id AND s.integration = 'azure'
      AND u.unit ~ '^(secrets|keys|certificates)/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$';
END
$$;
-- +goose StatementEnd

ALTER TABLE sources FORCE ROW LEVEL SECURITY;
ALTER TABLE records FORCE ROW LEVEL SECURITY;
ALTER TABLE unit_status FORCE ROW LEVEL SECURITY;
ALTER TABLE findings FORCE ROW LEVEL SECURITY;
ALTER TABLE finding_sources FORCE ROW LEVEL SECURITY;
ALTER TABLE objects FORCE ROW LEVEL SECURITY;

-- +goose Down
-- Each vault instance goes back to its subscription's, named in the entry's
-- vault reference, azure-resource:/subscriptions/<ID>/.... The subscription's
-- instance keeps only what all its vaults' instances say, as above. A vault
-- instance that holds no entries names no subscription, so it is dropped, and
-- its status with it.
ALTER TABLE sources NO FORCE ROW LEVEL SECURITY;
ALTER TABLE records NO FORCE ROW LEVEL SECURITY;
ALTER TABLE unit_status NO FORCE ROW LEVEL SECURITY;
ALTER TABLE findings NO FORCE ROW LEVEL SECURITY;
ALTER TABLE finding_sources NO FORCE ROW LEVEL SECURITY;
ALTER TABLE objects NO FORCE ROW LEVEL SECURITY;

-- +goose StatementBegin
DO $$
BEGIN
    CREATE TEMPORARY TABLE vault_unit_moves ON COMMIT DROP AS
    SELECT r.workspace_id, r.source_id, r.key, r.unit AS old_unit,
           split_part(r.unit, '/', 1) || '/' || split_part(r.content->'store'->>'key', '/', 3)
               AS new_unit
    FROM records r
    JOIN sources s ON s.workspace_id = r.workspace_id AND s.id = r.source_id
    WHERE s.integration = 'azure' AND r.record_type = 'secret_entry'
      AND r.unit ~ '^(secrets|keys|certificates)/'
      AND r.unit !~ '^(secrets|keys|certificates)/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
      AND split_part(r.content->'store'->>'key', '/', 3)
          ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$';

    INSERT INTO unit_status (workspace_id, source_id, unit, last_run, last_status,
                             first_complete_run, last_complete_run, retired_run, held_run)
    SELECT u.workspace_id, u.source_id, m.new_unit,
           min(u.last_run::text)::uuid,
           CASE WHEN count(DISTINCT u.last_run) = 1 AND count(DISTINCT u.last_status) = 1
                THEN min(u.last_status) ELSE 'partial' END,
           CASE WHEN bool_and(u.first_complete_run IS NOT NULL)
                     AND count(DISTINCT u.first_complete_run) = 1
                THEN min(u.first_complete_run::text)::uuid END,
           CASE WHEN bool_and(u.last_complete_run IS NOT NULL)
                     AND count(DISTINCT u.last_complete_run) = 1
                THEN min(u.last_complete_run::text)::uuid END,
           CASE WHEN bool_and(u.retired_run IS NOT NULL) AND count(DISTINCT u.retired_run) = 1
                THEN min(u.retired_run::text)::uuid END,
           CASE WHEN bool_and(u.held_run IS NOT NULL) AND count(DISTINCT u.held_run) = 1
                THEN min(u.held_run::text)::uuid END
    FROM unit_status u
    JOIN (SELECT DISTINCT workspace_id, source_id, old_unit, new_unit FROM vault_unit_moves) m
      ON m.workspace_id = u.workspace_id AND m.source_id = u.source_id AND m.old_unit = u.unit
    GROUP BY u.workspace_id, u.source_id, m.new_unit
    ON CONFLICT (workspace_id, source_id, unit) DO NOTHING;

    UPDATE finding_sources fs SET unit = m.new_unit
    FROM findings f, objects o, vault_unit_moves m
    WHERE f.workspace_id = fs.workspace_id AND f.id = fs.finding_id
      AND o.workspace_id = f.workspace_id AND o.id = f.object_id
      AND m.workspace_id = fs.workspace_id AND m.source_id = fs.source_id
      AND m.key = o.key AND m.old_unit = fs.unit;

    UPDATE findings f SET unit = m.new_unit
    FROM objects o, vault_unit_moves m
    WHERE o.workspace_id = f.workspace_id AND o.id = f.object_id
      AND m.workspace_id = f.workspace_id AND m.source_id = f.source_id
      AND m.key = o.key AND m.old_unit = f.unit;

    UPDATE records r SET unit = m.new_unit
    FROM vault_unit_moves m
    WHERE m.workspace_id = r.workspace_id AND m.source_id = r.source_id
      AND r.record_type = 'secret_entry' AND m.key = r.key;

    DELETE FROM unit_status u
    USING sources s
    WHERE s.workspace_id = u.workspace_id AND s.id = u.source_id AND s.integration = 'azure'
      AND u.unit ~ '^(secrets|keys|certificates)/'
      AND u.unit !~ '^(secrets|keys|certificates)/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$';
END
$$;
-- +goose StatementEnd

ALTER TABLE sources FORCE ROW LEVEL SECURITY;
ALTER TABLE records FORCE ROW LEVEL SECURITY;
ALTER TABLE unit_status FORCE ROW LEVEL SECURITY;
ALTER TABLE findings FORCE ROW LEVEL SECURITY;
ALTER TABLE finding_sources FORCE ROW LEVEL SECURITY;
ALTER TABLE objects FORCE ROW LEVEL SECURITY;

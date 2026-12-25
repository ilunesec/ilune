-- The run that last asserted a coverage unit instance. A run whose discovery
-- could not list an instance records it as not read in that run (last_run and
-- last_status) without asserting it. Retirement still needs to know when the
-- instance was last listed, and a held reconciliation which run held it, so
-- they read asserted_run. Until now every last_run was a run that asserted the
-- instance, so it fills the column.

-- +goose Up
ALTER TABLE unit_status ADD COLUMN asserted_run uuid;

-- The control plane's role owns the table but is bound by its policy; lifting
-- FORCE for this transaction lets it fill every workspace's rows.
ALTER TABLE unit_status NO FORCE ROW LEVEL SECURITY;
UPDATE unit_status SET asserted_run = last_run;
ALTER TABLE unit_status FORCE ROW LEVEL SECURITY;

-- +goose Down
ALTER TABLE unit_status DROP COLUMN asserted_run;

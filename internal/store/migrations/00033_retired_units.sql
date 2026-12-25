-- A fan-out instance a complete discovery no longer lists, such as a deleted
-- subscription, is retired: retired_run is the run that found it
-- gone. Its row keeps its history, so a returning instance is not a baseline again,
-- but area coverage leaves it out. Asserting the instance again clears it.

-- +goose Up
ALTER TABLE unit_status ADD COLUMN retired_run uuid;

-- +goose Down
ALTER TABLE unit_status DROP COLUMN retired_run;

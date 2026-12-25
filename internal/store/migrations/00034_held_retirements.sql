-- A fan-out instance a complete discovery no longer lists, whose retirement the
-- deletion threshold held: held_run is the first run that held it. Until a
-- later run retires the instance or asserts it again, its records still show
-- as present, so report coverage and GET /health name it as held.

-- +goose Up
ALTER TABLE unit_status ADD COLUMN held_run uuid;

-- +goose Down
ALTER TABLE unit_status DROP COLUMN held_run;

-- +goose Up
-- Secret-store entries are stored like the other data records.
ALTER TABLE records DROP CONSTRAINT records_record_type_check;
ALTER TABLE records ADD CONSTRAINT records_record_type_check CHECK (record_type IN (
    'identity', 'credential', 'secret_entry', 'relationship', 'usage'));

-- +goose Down
DELETE FROM record_versions WHERE record_type = 'secret_entry';
DELETE FROM records WHERE record_type = 'secret_entry';
ALTER TABLE records DROP CONSTRAINT records_record_type_check;
ALTER TABLE records ADD CONSTRAINT records_record_type_check CHECK (record_type IN (
    'identity', 'credential', 'relationship', 'usage'));

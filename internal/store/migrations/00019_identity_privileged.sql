-- Whether an identity holds privileged access, for the people view's counts.
-- Set by RefreshIdentityAttention, and filled in here for
-- the identities already derived.

-- +goose Up
ALTER TABLE identity_attention ADD COLUMN privileged boolean NOT NULL DEFAULT false;
-- PeopleCounts finds a person's identities by owner.
CREATE INDEX identity_attention_owners ON identity_attention USING gin (owner_keys);

-- The control plane's role owns these tables but is bound by their policies;
-- lifting FORCE for this transaction lets it fill in every workspace's rows.
ALTER TABLE identity_attention NO FORCE ROW LEVEL SECURITY;
ALTER TABLE records NO FORCE ROW LEVEL SECURITY;

UPDATE identity_attention a SET privileged = true
WHERE EXISTS (
    SELECT 1 FROM records g
    WHERE g.workspace_id = a.workspace_id AND g.from_key = a.key
      AND g.record_type = 'relationship' AND g.connection_id = a.connection_id
      AND g.kind = 'granted' AND g.presence = 'present'
      AND g.content->'attributes'->>'high_privilege' = 'true');

ALTER TABLE identity_attention FORCE ROW LEVEL SECURITY;
ALTER TABLE records FORCE ROW LEVEL SECURITY;

-- +goose Down
DROP INDEX identity_attention_owners;
ALTER TABLE identity_attention DROP COLUMN privileged;

-- Three roles, pending users and tokens that carry their creator's role.

-- +goose Up
-- Everyone who has signed in, and everyone granted a role. A user without a
-- role is pending: signed in, but with no access until an administrator
-- grants one.
ALTER TABLE administrators RENAME TO users;
ALTER TABLE users RENAME CONSTRAINT administrators_pkey TO users_pkey;
ALTER TABLE users
    ADD COLUMN role text CHECK (role IN ('viewer', 'operator', 'administrator')),
    ADD COLUMN first_seen_at timestamptz,
    ADD COLUMN last_seen_at timestamptz,
    ALTER COLUMN granted_by DROP NOT NULL,
    ALTER COLUMN granted_at DROP NOT NULL,
    ALTER COLUMN granted_at DROP DEFAULT;

-- An API token records the person who created it and the role it acts with,
-- which is the creator's role when it was made.
ALTER TABLE api_tokens
    ADD COLUMN creator_issuer text,
    ADD COLUMN creator_subject text,
    ADD COLUMN role text CHECK (role IN ('viewer', 'operator', 'administrator'));

-- The control plane's role owns these tables but is bound by their policies;
-- lifting FORCE for this transaction lets it rewrite every workspace's rows.
ALTER TABLE users NO FORCE ROW LEVEL SECURITY;
ALTER TABLE api_tokens NO FORCE ROW LEVEL SECURITY;

-- Every existing grant was the administrator role.
UPDATE users SET role = 'administrator';

-- Every existing token was made by an administrator, either a person
-- ("user:issuer#subject") or another token ("api_token:id"); follow tokens
-- made by tokens back to the person. An issuer has no "#", so the first one
-- ends it.
WITH RECURSIVE chain (workspace_id, id, actor) AS (
    SELECT workspace_id, id, created_by FROM api_tokens
    UNION ALL
    SELECT chain.workspace_id, chain.id, parent.created_by
    FROM chain
    JOIN api_tokens parent
      ON parent.workspace_id = chain.workspace_id
     AND chain.actor = 'api_token:' || parent.id::text
)
UPDATE api_tokens
SET creator_issuer = substring(chain.actor FROM '^user:([^#]*)#'),
    creator_subject = substring(chain.actor FROM '^user:[^#]*#(.*)$'),
    role = 'administrator'
FROM chain
WHERE chain.workspace_id = api_tokens.workspace_id AND chain.id = api_tokens.id
  AND chain.actor LIKE 'user:%';

-- A token no person can be found for cannot carry a role: revoke it.
UPDATE api_tokens
SET creator_issuer = '', creator_subject = '', role = 'viewer',
    revoked_at = coalesce(revoked_at, now())
WHERE role IS NULL;

-- A token whose creator holds no role now would be refused, such as
-- one made by an administrator since removed: revoke it, so the token list
-- says so.
UPDATE api_tokens
SET revoked_at = now()
WHERE revoked_at IS NULL
  AND NOT EXISTS (
      SELECT 1 FROM users
      WHERE users.workspace_id = api_tokens.workspace_id
        AND users.issuer = api_tokens.creator_issuer
        AND users.subject = api_tokens.creator_subject);

ALTER TABLE users FORCE ROW LEVEL SECURITY;
ALTER TABLE api_tokens FORCE ROW LEVEL SECURITY;

ALTER TABLE users
    ADD CONSTRAINT users_grant_complete CHECK (
        (role IS NULL) = (granted_by IS NULL) AND (role IS NULL) = (granted_at IS NULL));
ALTER TABLE api_tokens
    ALTER COLUMN creator_issuer SET NOT NULL,
    ALTER COLUMN creator_subject SET NOT NULL,
    ALTER COLUMN role SET NOT NULL;

-- Finds a creator's tokens when their role is lowered or removed.
CREATE INDEX api_tokens_creator ON api_tokens (workspace_id, creator_issuer, creator_subject);

-- +goose Down
DROP INDEX api_tokens_creator;
ALTER TABLE api_tokens DROP COLUMN role, DROP COLUMN creator_subject, DROP COLUMN creator_issuer;
ALTER TABLE users NO FORCE ROW LEVEL SECURITY;
DELETE FROM users WHERE role IS DISTINCT FROM 'administrator';
ALTER TABLE users FORCE ROW LEVEL SECURITY;
ALTER TABLE users
    DROP CONSTRAINT users_grant_complete,
    DROP COLUMN last_seen_at,
    DROP COLUMN first_seen_at,
    DROP COLUMN role,
    ALTER COLUMN granted_at SET DEFAULT now(),
    ALTER COLUMN granted_at SET NOT NULL,
    ALTER COLUMN granted_by SET NOT NULL;
ALTER TABLE users RENAME CONSTRAINT users_pkey TO administrators_pkey;
ALTER TABLE users RENAME TO administrators;

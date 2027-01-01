-- name: FindUser :one
SELECT name, role, last_seen_at, disabled_at, password_changed_at FROM users
WHERE issuer = sqlc.arg(issuer) AND subject = sqlc.arg(subject);

-- name: RecordSignIn :one
-- Adds a person who signed in, or updates when they were last seen. A new person
-- has no role and is pending. Returns the role, which is NULL while pending, and
-- when the person was disabled.
INSERT INTO users (workspace_id, issuer, subject, name, first_seen_at, last_seen_at)
VALUES (sqlc.arg(workspace_id), sqlc.arg(issuer), sqlc.arg(subject), sqlc.arg(name), now(), now())
ON CONFLICT (workspace_id, issuer, subject) DO UPDATE
SET name = CASE WHEN EXCLUDED.name = '' OR (sqlc.arg(keep_name)::boolean AND users.name <> '')
                THEN users.name ELSE EXCLUDED.name END,
    first_seen_at = coalesce(users.first_seen_at, now()),
    last_seen_at = now()
RETURNING name, role, disabled_at;

-- name: CountAdministrators :one
SELECT count(*) FROM users WHERE role = 'administrator';

-- name: LockAdministrators :exec
-- Locks role changes and token creation in the workspace until the transaction
-- ends. Without it:
--   - two changes could each remove the other's administrator
--   - a person could create a token while being demoted
SELECT pg_advisory_xact_lock(hashtext('ilune.administrators:' || current_setting('ilune.workspace_id')));

-- name: CurrentRole :one
-- The role of a person, NULL while pending. There is no row if Ilune has never
-- seen the person.
SELECT role FROM users WHERE issuer = sqlc.arg(issuer) AND subject = sqlc.arg(subject)
FOR UPDATE;

-- name: SetRole :exec
-- Gives a person a role or changes it, even before their first sign-in.
INSERT INTO users (workspace_id, issuer, subject, name, role, granted_by, granted_at)
VALUES (sqlc.arg(workspace_id), sqlc.arg(issuer), sqlc.arg(subject), sqlc.arg(name),
        sqlc.arg(role)::text, sqlc.arg(granted_by)::text, now())
ON CONFLICT (workspace_id, issuer, subject) DO UPDATE
SET role = EXCLUDED.role, granted_by = EXCLUDED.granted_by, granted_at = now(),
    name = CASE WHEN users.name = '' THEN EXCLUDED.name ELSE users.name END;

-- name: RemoveRole :execrows
-- Removes a person's role, so they are pending again.
UPDATE users SET role = NULL, granted_by = NULL, granted_at = NULL
WHERE issuer = sqlc.arg(issuer) AND subject = sqlc.arg(subject) AND role IS NOT NULL;

-- name: AddUser :exec
-- Adds a person with a new local account, before they sign in.
INSERT INTO users (workspace_id, issuer, subject, name)
VALUES (sqlc.arg(workspace_id), sqlc.arg(issuer), sqlc.arg(subject), sqlc.arg(name))
ON CONFLICT (workspace_id, issuer, subject) DO NOTHING;

-- name: SetDisabled :exec
-- Disables a person, or enables them again with a NULL time.
UPDATE users SET disabled_at = sqlc.narg(disabled_at)
WHERE issuer = sqlc.arg(issuer) AND subject = sqlc.arg(subject);

-- name: SetPasswordChanged :exec
-- Records when a person's password was reset or changed.
UPDATE users SET password_changed_at = sqlc.arg(changed_at)::timestamptz
WHERE issuer = sqlc.arg(issuer) AND subject = sqlc.arg(subject);

-- name: DeleteUser :execrows
DELETE FROM users WHERE issuer = sqlc.arg(issuer) AND subject = sqlc.arg(subject);

-- name: ListUsers :many
-- Pending people come first, because they are waiting for an administrator.
-- disabled_by comes from the latest audit event that disabled the person. The
-- match is by target, not by time, because the two times come from different
-- clocks.
SELECT u.issuer, u.subject, u.name, u.role, u.granted_by, u.granted_at, u.first_seen_at,
       u.last_seen_at, u.disabled_at,
       coalesce(d.actor, '')::text AS disabled_by, coalesce(du.name, '')::text AS disabled_by_name
FROM users u
LEFT JOIN LATERAL (
    SELECT e.actor FROM audit_events e
    WHERE u.disabled_at IS NOT NULL AND e.action = 'user.disabled'
      AND e.outcome = 'succeeded' AND e.target = u.issuer || '#' || u.subject
    ORDER BY e.occurred_at DESC
    LIMIT 1
) d ON true
LEFT JOIN users du ON d.actor = 'user:' || du.issuer || '#' || du.subject
ORDER BY u.role IS NULL DESC, lower(u.name), u.issuer, u.subject
LIMIT sqlc.arg(page_size);

-- name: ReplaceBootstrapToken :exec
INSERT INTO bootstrap_tokens (workspace_id, token_hash)
VALUES (sqlc.arg(workspace_id), sqlc.arg(token_hash))
ON CONFLICT (workspace_id) DO UPDATE
SET token_hash = EXCLUDED.token_hash, created_at = now(), claimed_at = NULL, claimed_by = NULL;

-- name: ClaimBootstrapToken :execrows
-- Claims a token that is not yet claimed. No row changes for a wrong or used
-- token.
UPDATE bootstrap_tokens SET claimed_at = now(), claimed_by = sqlc.arg(claimed_by)
WHERE token_hash = sqlc.arg(token_hash) AND claimed_at IS NULL;

-- name: CreateAPIToken :one
INSERT INTO api_tokens (workspace_id, name, token_hash, created_by, creator_issuer,
                        creator_subject, role, scope, scanner_id, expires_at)
VALUES (sqlc.arg(workspace_id), sqlc.arg(name), sqlc.arg(token_hash), sqlc.arg(created_by),
        sqlc.arg(creator_issuer), sqlc.arg(creator_subject), sqlc.arg(role), sqlc.arg(scope),
        sqlc.narg(scanner_id), sqlc.arg(expires_at))
RETURNING id, created_at;

-- name: FindAPIToken :one
-- Returns a token that is not revoked or expired and does not belong to a retired
-- scanner. creator_role is the creator's current role, NULL if removed, and the
-- caller compares it with the token's role. A scanner token has the sources of
-- its scanner.
SELECT t.id, t.name, t.role, t.scope, t.scanner_id, t.creator_issuer, t.creator_subject,
       u.role AS creator_role,
       COALESCE((SELECT array_agg(ss.source_id ORDER BY ss.source_id) FROM scanner_sources ss
                 WHERE ss.workspace_id = t.workspace_id AND ss.scanner_id = t.scanner_id),
                '{}')::uuid[] AS sources
FROM api_tokens t
LEFT JOIN users u
  ON u.workspace_id = t.workspace_id AND u.issuer = t.creator_issuer
 AND u.subject = t.creator_subject
WHERE t.token_hash = sqlc.arg(token_hash) AND t.revoked_at IS NULL AND t.expires_at > now()
  AND (t.scanner_id IS NULL
       OR EXISTS (SELECT 1 FROM scanners s
                  WHERE s.workspace_id = t.workspace_id AND s.id = t.scanner_id
                    AND s.retired_at IS NULL));

-- name: TouchAPIToken :exec
-- Updates the last use at most every five minutes, so that a shared token does
-- not cause lock contention.
UPDATE api_tokens SET last_used_at = now()
WHERE id = sqlc.arg(id)
  AND (last_used_at IS NULL OR last_used_at < now() - interval '5 minutes');

-- name: ListAPITokens :many
-- All tokens, or only those of the given creator.
SELECT id, name, created_by, role, scope, scanner_id, created_at, expires_at, revoked_at,
       last_used_at
FROM api_tokens
WHERE sqlc.narg(creator_issuer)::text IS NULL
   OR (creator_issuer = sqlc.narg(creator_issuer) AND creator_subject = sqlc.narg(creator_subject))
ORDER BY created_at DESC;

-- name: RevokeAPIToken :many
-- Revokes a token with a role up to max_role. If a creator is given, only one of
-- their tokens.
UPDATE api_tokens SET revoked_at = now()
WHERE id = sqlc.arg(id) AND revoked_at IS NULL
  AND array_position(ARRAY['viewer', 'operator', 'administrator'], role)
   <= array_position(ARRAY['viewer', 'operator', 'administrator'], sqlc.arg(max_role)::text)
  AND (sqlc.narg(creator_issuer)::text IS NULL
       OR (creator_issuer = sqlc.narg(creator_issuer)
           AND creator_subject = sqlc.narg(creator_subject)))
RETURNING id;

-- name: RevokeTokensAbove :many
-- Revokes the creator's tokens that have a higher role than new_role. It revokes
-- all of them if new_role is NULL.
UPDATE api_tokens SET revoked_at = now()
WHERE creator_issuer = sqlc.arg(creator_issuer) AND creator_subject = sqlc.arg(creator_subject)
  AND revoked_at IS NULL
  AND (sqlc.narg(new_role)::text IS NULL
       OR array_position(ARRAY['viewer', 'operator', 'administrator'], role)
        > array_position(ARRAY['viewer', 'operator', 'administrator'], sqlc.narg(new_role)::text))
RETURNING id;

-- name: RecordAudit :exec
INSERT INTO audit_events (workspace_id, actor, action, target, outcome, detail)
VALUES (sqlc.arg(workspace_id), sqlc.arg(actor), sqlc.arg(action), sqlc.arg(target),
        sqlc.arg(outcome), sqlc.arg(detail));

-- name: ListAudit :many
-- Newest first. For the next page, pass the last ID as before_id. Use 0 for the
-- first page.
SELECT id, occurred_at, actor, action, target, outcome, detail FROM audit_events
WHERE sqlc.arg(before_id)::bigint = 0 OR id < sqlc.arg(before_id)::bigint
ORDER BY id DESC
LIMIT sqlc.arg(page_size);

-- name: MarkRefusedTokenPresented :one
-- Records that someone used a revoked or expired token, at most every five
-- minutes. Both kinds keep that time in expired_presented_at. Returns no row if
-- there is nothing to record, as for an unknown token.
UPDATE api_tokens SET expired_presented_at = now()
WHERE token_hash = sqlc.arg(token_hash) AND (revoked_at IS NOT NULL OR expires_at <= now())
  AND (expired_presented_at IS NULL OR expired_presented_at < now() - interval '5 minutes')
RETURNING id, name, (revoked_at IS NOT NULL)::boolean AS revoked;

-- name: TokenHealth :one
-- Counts the tokens that are not revoked and expire before expiring_before, and
-- the expired ones that were used after presented_after.
SELECT
    count(*) FILTER (WHERE revoked_at IS NULL AND expires_at > now()
                       AND expires_at <= sqlc.arg(expiring_before)::timestamptz) AS expiring,
    count(*) FILTER (WHERE revoked_at IS NULL AND expires_at <= now()
                       AND expired_presented_at > sqlc.arg(presented_after)::timestamptz)
        AS expired_in_use
FROM api_tokens;

-- name: TokenNames :many
-- Names of the given tokens, including revoked ones, to show who did a run or an
-- event. A scanner token also has its scanner.
SELECT id, name, scanner_id FROM api_tokens WHERE id = ANY(sqlc.arg(ids)::uuid[]);

-- name: UserNames :many
-- Names of the users given by issuer and subject, which are matched by position.
-- Users with no name are left out.
SELECT issuer, subject, name
FROM users
WHERE (issuer, subject) IN (
        SELECT unnest(sqlc.arg(issuers)::text[]), unnest(sqlc.arg(subjects)::text[]))
  AND name <> '';

-- name: UserSubjects :many
-- The subjects of people who have signed in through the issuer. The subject shows
-- the sign-in provider, so people can be counted by provider. People who have not
-- signed in yet are not counted.
SELECT subject FROM users WHERE issuer = sqlc.arg(issuer) AND first_seen_at IS NOT NULL;

-- name: SetUserName :execrows
-- Sets the display name a person chose.
UPDATE users SET name = sqlc.arg(name)
WHERE issuer = sqlc.arg(issuer) AND subject = sqlc.arg(subject);

-- name: TryLockGuesses :one
-- Takes the lock on a person's password and bootstrap-token attempts until the
-- transaction ends. Returns false at once if another attempt holds it. Parallel
-- guesses are then counted one by one, and none waits while holding a
-- connection.
SELECT pg_try_advisory_xact_lock(hashtextextended(
    'ilune.guesses:' || current_setting('ilune.workspace_id') || ':' ||
    sqlc.arg(actor)::text,
    0));

-- name: CountRecentDenials :one
-- Counts the actor's denied attempts at these actions in the last window_minutes,
-- by the database clock.
SELECT count(*) FROM audit_events
WHERE actor = sqlc.arg(actor) AND outcome = 'denied'
  AND action = ANY(sqlc.arg(actions)::text[])
  AND occurred_at >= now() - make_interval(mins => sqlc.arg(window_minutes)::integer);

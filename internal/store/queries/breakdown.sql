-- name: IdentityAuthentication :one
-- Counts present identities by how they sign in, using the present credentials
-- and federated_with relationships in their own source. An identity with neither
-- is platform-managed if the platform issues credentials for its kind.
SELECT count(*) FILTER (WHERE stored AND NOT federated) AS stored_only,
       count(*) FILTER (WHERE stored AND federated) AS stored_and_federated,
       count(*) FILTER (WHERE federated AND NOT stored) AS federated_only,
       count(*) FILTER (WHERE NOT stored AND NOT federated AND platform) AS platform_managed,
       count(*) FILTER (WHERE NOT stored AND NOT federated AND NOT platform) AS none_recorded,
       count(*) FILTER (WHERE unverified) AS unverified
FROM (
    SELECT i.unverified,
           i.kind = ANY (sqlc.arg(platform_kinds)::text[]) AS platform,
           EXISTS (
               SELECT 1 FROM records c
               WHERE c.workspace_id = i.workspace_id AND c.record_type = 'credential'
                 AND c.presence = 'present' AND c.source_id = i.source_id
                 AND c.holder_key = i.key) AS stored,
           EXISTS (
               SELECT 1 FROM records r
               WHERE r.workspace_id = i.workspace_id AND r.record_type = 'relationship'
                 AND r.kind = 'federated_with' AND r.presence = 'present'
                 AND r.source_id = i.source_id AND r.from_key = i.key) AS federated
    FROM inventory i
    WHERE i.record_type = 'identity' AND i.presence = 'present'
) x;

-- name: RecordAges :many
-- Counts present identities and credentials by age, from the creation time the
-- source gives. A credential without one uses valid_from, as Microsoft Entra ID
-- and Vault give only that. A missing or invalid time is counted as unknown, so
-- that one bad value does not make the query fail.
SELECT record_type::text AS record_type,
       count(*) FILTER (WHERE created IS NULL) AS unknown,
       count(*) FILTER (WHERE created > sqlc.arg(now)::timestamptz - interval '90 days')
           AS under_90_days,
       count(*) FILTER (WHERE created <= sqlc.arg(now)::timestamptz - interval '90 days'
                          AND created > sqlc.arg(now)::timestamptz - interval '1 year')
           AS under_1_year,
       count(*) FILTER (WHERE created <= sqlc.arg(now)::timestamptz - interval '1 year'
                          AND created > sqlc.arg(now)::timestamptz - interval '3 years')
           AS under_3_years,
       count(*) FILTER (WHERE created <= sqlc.arg(now)::timestamptz - interval '3 years')
           AS older,
       count(*) FILTER (WHERE unverified) AS unverified
FROM (
    SELECT i.record_type, i.unverified,
           CASE WHEN x.at ~ '^[0-9]{4}-' AND pg_input_is_valid(x.at, 'timestamptz')
                THEN x.at::timestamptz END AS created
    FROM inventory i
    CROSS JOIN LATERAL (
        SELECT coalesce(i.content->>'created_at',
                        CASE WHEN i.record_type = 'credential'
                             THEN i.content->'attributes'->>'valid_from' END) AS at
    ) x
    WHERE i.record_type IN ('identity', 'credential') AND i.presence = 'present'
) x
GROUP BY record_type;

-- name: TopOwners :many
-- The people with the most present identities, counted as in PeopleCounts, with
-- their latest name and account state.
WITH owned AS (
    SELECT o.owner_key, count(*) AS identities
    FROM identity_attention a
    JOIN records i
        ON i.workspace_id = a.workspace_id AND i.source_id = a.source_id
       AND i.record_type = 'identity' AND i.key = a.key AND i.presence = 'present'
    CROSS JOIN LATERAL unnest(a.owner_keys) AS o(owner_key)
    GROUP BY o.owner_key
)
SELECT p.key, p.display_name, p.contact, p.account_state
FROM owned
JOIN LATERAL (
    SELECT r.to_key::text AS key,
           coalesce(r.content->'to'->>'display_name', '')::text AS display_name,
           coalesce(r.content->'to'->>'contact', '')::text AS contact,
           coalesce(r.content->'to'->>'account_state', '')::text AS account_state
    FROM records r
    WHERE r.record_type = 'relationship' AND r.kind = 'owned_by' AND r.presence = 'present'
      AND r.content->'to'->>'ref_kind' = 'human' AND r.to_key = owned.owner_key
    ORDER BY r.last_seen_at DESC
    LIMIT 1
) p ON true
ORDER BY owned.identities DESC, lower(p.display_name), p.key
LIMIT sqlc.arg(page_size);

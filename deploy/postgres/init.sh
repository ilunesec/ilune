#!/bin/bash
# Creates the databases and roles. It is safe to run again: Compose runs it on every start, so an
# existing volume gains what a newer version adds. A password is set only when its role is created.
# Changing it later does nothing.
#
#   - ilune: the role the control plane connects as. It owns the ilune databases but is not a
#     superuser and cannot bypass row-level security, which the control plane checks at startup.
#   - dex: the role Dex, the bundled sign-in provider, connects as, with its own database for
#     local accounts. Created only when DEX_DB_PASSWORD is set, because CI runs no Dex.
#
# Each role can connect only to its own databases, so the control plane cannot read Dex's password
# hashes, and Dex cannot read the inventory.
set -euo pipefail

psql -v ON_ERROR_STOP=1 --username "$POSTGRES_USER" --dbname postgres \
  -v ilune_password="$ILUNE_DB_PASSWORD" -v dex_password="${DEX_DB_PASSWORD:-}" <<'SQL'
SELECT format('CREATE ROLE ilune LOGIN PASSWORD %L NOSUPERUSER NOBYPASSRLS NOCREATEROLE NOCREATEDB',
              :'ilune_password')
WHERE NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'ilune') \gexec
SELECT format('CREATE DATABASE %I OWNER ilune', name)
FROM unnest(ARRAY['ilune', 'ilune_test']) AS name
WHERE NOT EXISTS (SELECT 1 FROM pg_database WHERE datname = name) \gexec

SELECT format('CREATE ROLE dex LOGIN PASSWORD %L NOSUPERUSER NOBYPASSRLS NOCREATEROLE NOCREATEDB',
              :'dex_password')
WHERE :'dex_password' <> ''
  AND NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'dex') \gexec
SELECT 'CREATE DATABASE dex OWNER dex'
WHERE :'dex_password' <> ''
  AND NOT EXISTS (SELECT 1 FROM pg_database WHERE datname = 'dex') \gexec

SELECT format('REVOKE CONNECT, TEMPORARY ON DATABASE %I FROM PUBLIC', datname)
FROM pg_database WHERE datname IN ('ilune', 'ilune_test', 'dex') \gexec
SQL

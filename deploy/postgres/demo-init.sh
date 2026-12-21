#!/bin/sh
# One-shot: create the demo database and least-privilege roles on the shared PostgreSQL server.
#   orders_app        owns only the "orders" database; connection-limited so the demo service
#                     can never exhaust the server that SentinelAI also uses.
#   metrics_exporter  read-only statistics (pg_monitor) for postgres-exporter.
# Idempotent: safe to run on every start. Passwords come from the environment.
set -eu

psql -v ON_ERROR_STOP=1 \
     -v orders_pw="$ORDERS_DB_PASSWORD" \
     -v exporter_pw="$EXPORTER_DB_PASSWORD" <<'SQL'
SELECT format('CREATE ROLE orders_app LOGIN PASSWORD %L', :'orders_pw')
 WHERE NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'orders_app')\gexec
SELECT format('ALTER ROLE orders_app LOGIN PASSWORD %L CONNECTION LIMIT 70', :'orders_pw')\gexec

SELECT 'CREATE DATABASE orders OWNER orders_app'
 WHERE NOT EXISTS (SELECT FROM pg_database WHERE datname = 'orders')\gexec
REVOKE ALL ON DATABASE orders FROM PUBLIC;
GRANT CONNECT, TEMPORARY ON DATABASE orders TO orders_app;

SELECT format('CREATE ROLE metrics_exporter LOGIN PASSWORD %L', :'exporter_pw')
 WHERE NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'metrics_exporter')\gexec
SELECT format('ALTER ROLE metrics_exporter LOGIN PASSWORD %L CONNECTION LIMIT 3', :'exporter_pw')\gexec
GRANT pg_monitor TO metrics_exporter;
SQL
echo "demo database ready"

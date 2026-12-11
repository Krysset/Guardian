#!/bin/sh
# Runs once, when the bundled Postgres creates its database directory (the official image runs the
# scripts in /docker-entrypoint-initdb.d). It makes Guardian's two roles, neither a superuser:
#   GUARDIAN_MIGRATE_USER  runs the migrations (`guardian migrate`, before Guardian starts) and owns the
#                          database and its tables; it grants Guardian's role what it needs.
#   GUARDIAN_DB_USER       Guardian's own connection: reads and writes rows, never changes the schema.
# The passwords come from the environment (the chart's Secret, or docker-compose.yml), never from this file.
# The superuser (POSTGRES_USER, "postgres") can only connect from inside the container (pg_hba.conf).
set -e
for v in GUARDIAN_DB_NAME GUARDIAN_DB_USER GUARDIAN_DB_PASSWORD GUARDIAN_MIGRATE_USER GUARDIAN_MIGRATE_PASSWORD; do
	eval "[ -n \"\${$v:-}\" ]" || { echo "postgres-init: $v is not set" >&2; exit 1; }
done
psql -v ON_ERROR_STOP=1 --no-psqlrc --username "$POSTGRES_USER" --dbname postgres \
	-v db="$GUARDIAN_DB_NAME" -v app="$GUARDIAN_DB_USER" -v app_pw="$GUARDIAN_DB_PASSWORD" \
	-v mig="$GUARDIAN_MIGRATE_USER" -v mig_pw="$GUARDIAN_MIGRATE_PASSWORD" <<'SQL'
CREATE ROLE :"app" LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION PASSWORD :'app_pw';
CREATE ROLE :"mig" LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION PASSWORD :'mig_pw';
CREATE DATABASE :"db" OWNER :"mig";
REVOKE ALL ON DATABASE :"db" FROM PUBLIC;
GRANT CONNECT, TEMPORARY ON DATABASE :"db" TO :"app", :"mig";
SQL
echo "postgres-init: made the roles $GUARDIAN_DB_USER and $GUARDIAN_MIGRATE_USER and the database $GUARDIAN_DB_NAME"

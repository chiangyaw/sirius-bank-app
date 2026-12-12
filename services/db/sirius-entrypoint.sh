#!/usr/bin/env bash
# Sirius Bank db container entrypoint (runs as root, before the official
# postgres entrypoint).
#
#  1. Plants the DB FLAG at /var/lib/postgresql/db-flag.txt (owner postgres,
#     mode 0400). Reaching it means code execution as the postgres OS user on
#     the database host, i.e. the lateral-movement step.
#  2. Hands the scenario values to the one-time init script through a
#     postgres-readable file that the init script deletes after use.
#  3. Removes the scenario secrets from the environment so they cannot be read
#     from /proc/<pid>/environ of the server.
set -euo pipefail

for v in DB_APP_USER DB_APP_PASSWORD VICTIM_USER VICTIM_PASSWORD VICTIM_BALANCE FLAG_USER FLAG_DB POSTGRES_PASSWORD; do
  if [[ -z "${!v:-}" ]]; then
    echo "[sirius-db] missing required env $v; generate a scenario first (scripts/new-scenario.sh)" >&2
    exit 1
  fi
done

install -d -o postgres -g postgres -m 0755 /var/lib/postgresql
printf '%s\n' "$FLAG_DB" > /var/lib/postgresql/db-flag.txt
chown postgres:postgres /var/lib/postgresql/db-flag.txt
chmod 0400 /var/lib/postgresql/db-flag.txt

# Only consumed on first init (empty PGDATA); deleted by the init script. On a
# restart with an existing data dir nothing is staged.
umask 077
if [[ ! -s "${PGDATA:-/var/lib/postgresql/data}/PG_VERSION" ]]; then
{
  printf 'DB_APP_USER=%q\n'     "$DB_APP_USER"
  printf 'DB_APP_PASSWORD=%q\n' "$DB_APP_PASSWORD"
  printf 'VICTIM_USER=%q\n'     "$VICTIM_USER"
  printf 'VICTIM_PASSWORD=%q\n' "$VICTIM_PASSWORD"
  printf 'VICTIM_BALANCE=%q\n'  "$VICTIM_BALANCE"
  printf 'FLAG_USER=%q\n'       "$FLAG_USER"
} > /var/lib/postgresql/.sirius-scenario.env
chown postgres:postgres /var/lib/postgresql/.sirius-scenario.env
fi

echo "[sirius-db] scenario ${SCENARIO_ID:-unknown} staged; starting postgres"
exec env -u DB_APP_USER -u DB_APP_PASSWORD -u VICTIM_USER -u VICTIM_PASSWORD \
         -u VICTIM_BALANCE -u FLAG_USER -u FLAG_DB \
         docker-entrypoint.sh "$@"

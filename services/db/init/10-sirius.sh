#!/usr/bin/env bash
# One-time database init (official postgres image runs this as the postgres
# user on an empty data dir). Applies the schema, then the scenario.
set -euo pipefail

SCENARIO=/var/lib/postgresql/.sirius-scenario.env
[[ -f "$SCENARIO" ]] || { echo "[sirius-db] $SCENARIO missing" >&2; exit 1; }
# shellcheck disable=SC1090
source "$SCENARIO"
rm -f "$SCENARIO"

PSQL=(psql -v ON_ERROR_STOP=1 --username "$POSTGRES_USER" --dbname "$POSTGRES_DB")

"${PSQL[@]}" -f /sirius-sql/seed.sql
"${PSQL[@]}" \
  -v app_user="$DB_APP_USER" -v app_password="$DB_APP_PASSWORD" \
  -v victim_user="$VICTIM_USER" -v victim_password="$VICTIM_PASSWORD" \
  -v victim_balance="$VICTIM_BALANCE" -v flag_user="$FLAG_USER" \
  -f /sirius-sql/scenario.sql

echo "[sirius-db] seeded: app role '$DB_APP_USER', VIP '$VICTIM_USER'"

#!/bin/bash
# Sirius Bank API container entrypoint (runs as root, then drops to tomcat).
#
# Plants the scenario's weaknesses and flags (see plant-footholds.sh), scrubs the
# scenario secrets from the environment, and starts Tomcat as the unprivileged
# "tomcat" user, so the attacker's jump to uid 0 is a real, observable
# transition for the EDR.
set -euo pipefail

export APP_USER=tomcat
export CATALINA_BASE="${CATALINA_BASE:-$CATALINA_HOME}"
export DB_HOST="${DB_HOST:-db}"
export DB_PORT="${DB_PORT:-5432}"

/usr/local/bin/plant-footholds.sh

echo "[entrypoint] scenario ${SCENARIO_ID:-unknown}: starting Tomcat as 'tomcat'"
# Remove root-only secrets from the environment before dropping privileges, so
# they cannot be read from the Tomcat process's /proc/<pid>/environ.
cd "$CATALINA_BASE"
exec env -u DB_ADMIN_PASSWORD -u FLAG_ROOT -u DB_APP_PASSWORD -u PRIVESC_VECTOR \
  gosu tomcat catalina.sh run

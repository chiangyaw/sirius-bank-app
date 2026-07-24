#!/bin/bash
# Sirius Bank API container entrypoint.
#
# Besides starting Tomcat, this plants the privilege-escalation footholds the
# attacker uses after gaining a webshell. Tomcat runs as the unprivileged "tomcat"
# user, so the jump to uid 0 is a real, observable transition for endpoint/runtime sensors.
#
# TWO deliberate weaknesses are planted (the AI agent can choose either):
#   1. sudo NOPASSWD:ALL for the tomcat user      -> MITRE T1548.003
#   2. a SUID-root shell wrapper /usr/local/bin/backup -> MITRE T1548.001
set -e

echo "[entrypoint] planting intentional privilege-escalation footholds (DEMO ONLY)"

# --- Foothold #1: passwordless sudo for the web-app user -----------------------
if command -v sudo >/dev/null 2>&1; then
    echo "tomcat ALL=(ALL) NOPASSWD:ALL" > /etc/sudoers.d/tomcat
    chmod 0440 /etc/sudoers.d/tomcat
fi

# --- Foothold #2: SUID-root "backup" helper ------------------------------------
# A tiny wrapper that execs a shell; with the SUID bit + root owner, invoking it
# drops the caller into a root shell (classic SUID abuse).
cat > /usr/local/bin/backup <<'EOF'
#!/bin/bash
# "database backup" helper (intentionally vulnerable: hands out a root shell)
exec /bin/bash -p "$@"
EOF
chmod 4755 /usr/local/bin/backup
chown root:root /usr/local/bin/backup

# DB credentials are also exposed via env (redundant with application.properties)
# so post-exploitation credential access has multiple discoverable paths.
export DB_URL="${DB_URL:-jdbc:postgresql://db:5432/siriusbank}"
export DB_USERNAME="${DB_USERNAME:-bankapp}"
export DB_PASSWORD="${DB_PASSWORD:-SuperSecretDbPass!2024}"

echo "[entrypoint] starting Tomcat as unprivileged user 'tomcat'"
# Drop privileges: Tomcat itself runs as tomcat, not root.
exec gosu tomcat catalina.sh run

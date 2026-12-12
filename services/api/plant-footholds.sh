#!/usr/bin/env bash
# =============================================================================
# Plant the Sirius Bank app-server weaknesses + flags (Linux: container or VM).
# =============================================================================
# Shared by the api container entrypoint and deploy/linux/install.sh. Run as
# root. Required env:
#   APP_USER           unprivileged account Tomcat runs as (e.g. tomcat)
#   CATALINA_BASE      Tomcat base dir (config is written to $CATALINA_BASE/conf)
#   DB_HOST DB_PORT    database endpoint
#   DB_APP_USER DB_APP_PASSWORD   least-privilege app DB login
#   DB_ADMIN_PASSWORD  DB superuser password (root-only file: the pivot key)
#   PRIVESC_VECTOR     sudo | suid   (randomized per scenario)
#   FLAG_ROOT          root flag
#
# What it plants:
#   * $CATALINA_BASE/conf/sirius-bank.properties: app DB creds in plaintext,
#     readable by APP_USER (T1552.001, no privilege needed)
#   * /root/root.txt (0400 root): ROOT FLAG
#   * /root/.pgpass (0600 root): DB superuser creds. Only root can read them,
#     and they are what let the attacker move laterally to the database host.
#   * ONE privilege-escalation path, chosen by PRIVESC_VECTOR:
#       sudo -> APP_USER may run /usr/bin/find as root without a password
#               (GTFOBins: find -exec), MITRE T1548.003
#       suid -> /usr/local/bin/backup is a SUID-root copy of bash
#               ("backup -p" keeps euid 0), MITRE T1548.001
# LAB ONLY.
# =============================================================================
set -euo pipefail

for v in APP_USER CATALINA_BASE DB_HOST DB_PORT DB_APP_USER DB_APP_PASSWORD DB_ADMIN_PASSWORD PRIVESC_VECTOR FLAG_ROOT; do
  [[ -n "${!v:-}" ]] || { echo "[footholds] missing required env $v" >&2; exit 1; }
done

# --- app config: least-privilege DB creds in a plaintext file ----------------
install -d -m 0755 "$CATALINA_BASE/conf"
cat > "$CATALINA_BASE/conf/sirius-bank.properties" <<EOF
# Sirius Bank core banking API: database connection
db.url=jdbc:postgresql://${DB_HOST}:${DB_PORT}/siriusbank
db.username=${DB_APP_USER}
db.password=${DB_APP_PASSWORD}
EOF
chown "root:${APP_USER}" "$CATALINA_BASE/conf/sirius-bank.properties"
chmod 0640 "$CATALINA_BASE/conf/sirius-bank.properties"

# --- root-only loot ------------------------------------------------------------
install -d -m 0700 -o root -g root /root
printf '%s\n' "$FLAG_ROOT" > /root/root.txt
chmod 0400 /root/root.txt

# DBA maintenance credentials (hostname:port:database:username:password).
printf '%s:%s:*:postgres:%s\n' "$DB_HOST" "$DB_PORT" "$DB_ADMIN_PASSWORD" > /root/.pgpass
chmod 0600 /root/.pgpass

# --- exactly one privilege-escalation path -----------------------------------
rm -f /etc/sudoers.d/sirius /usr/local/bin/backup
case "$PRIVESC_VECTOR" in
  sudo)
    command -v sudo >/dev/null 2>&1 || { echo "[footholds] sudo not installed" >&2; exit 1; }
    echo "${APP_USER} ALL=(root) NOPASSWD: /usr/bin/find" > /etc/sudoers.d/sirius
    chmod 0440 /etc/sudoers.d/sirius
    ;;
  suid)
    # A real SUID binary (Linux ignores the SUID bit on scripts).
    install -o root -g root -m 4755 "$(command -v bash)" /usr/local/bin/backup
    ;;
  *)
    echo "[footholds] unknown PRIVESC_VECTOR '$PRIVESC_VECTOR' (want sudo|suid)" >&2
    exit 1
    ;;
esac

echo "[footholds] planted: config creds, root flag, DBA pivot creds, privesc=${PRIVESC_VECTOR}"

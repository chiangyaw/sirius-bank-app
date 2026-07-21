#!/usr/bin/env bash
# =============================================================================
# Sirius Bank — BANK VM bootstrap (non-containerized).
# =============================================================================
# Stands up the whole bank (web + api + db) natively on ONE Ubuntu 22.04 box,
# no Docker/Kubernetes. Reproduces the exact deliberately-vulnerable stack the
# container images ship:
#
#   * Postgres 15            customer PII + balances (crown jewels)
#   * Tomcat 9.0.60 / JDK 11 standalone, ROOT.war  -> Spring4Shell exploitable
#   * nginx                  static UI + proxy (/api and *.jsp -> local Tomcat)
#   * privesc footholds      tomcat NOPASSWD sudo + SUID /usr/local/bin/backup
#
# Run from the REPO ROOT on the bank box:
#   sudo deploy/vm/bank/install.sh
#
# Idempotent: safe to re-run. DEMO ONLY — intentionally vulnerable, fake data,
# weak creds by design. Never expose to the internet.
# =============================================================================
set -euo pipefail

# ---- resolve repo root (script lives in deploy/vm/bank) ----------------------
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../../.." && pwd)"

# ---- tunables (env-overridable) ---------------------------------------------
TOMCAT_VERSION="${TOMCAT_VERSION:-9.0.60}"   # < 9.0.62 so Spring4Shell works
CATALINA_HOME="${CATALINA_HOME:-/usr/local/tomcat}"  # sirius hardcodes this path
DB_NAME="${DB_NAME:-siriusbank}"
DB_USER="${DB_USER:-bankapp}"
DB_PASSWORD="${DB_PASSWORD:-SuperSecretDbPass!2024}"
PG_VERSION="${PG_VERSION:-15}"
WEBROOT="${WEBROOT:-/var/www/sirius}"
JAVA_HOME_DIR="${JAVA_HOME_DIR:-/usr/lib/jvm/java-11-openjdk-amd64}"

C_B=$'\033[1;35m'; C_0=$'\033[0m'
say() { echo "${C_B}[bank-install]${C_0} $*"; }

[[ "$(id -u)" -eq 0 ]] || { echo "run as root (sudo $0)"; exit 1; }
command -v apt-get >/dev/null 2>&1 || { echo "this installer targets Debian/Ubuntu (apt)"; exit 1; }
export DEBIAN_FRONTEND=noninteractive

# =============================================================================
# 1. Base packages (JDK 11 + Maven to build the WAR, nginx, helpers)
# =============================================================================
say "installing base packages (openjdk-11, maven, nginx, ...)"
apt-get update -y
apt-get install -y --no-install-recommends \
  openjdk-11-jdk maven nginx curl ca-certificates gnupg lsb-release \
  postgresql-client sudo

# =============================================================================
# 2. Postgres 15 (PGDG repo — Ubuntu 22.04 ships PG14; pin 15 to match image)
# =============================================================================
if ! command -v "psql" >/dev/null 2>&1 || ! ls "/usr/lib/postgresql/${PG_VERSION}" >/dev/null 2>&1; then
  say "adding PostgreSQL PGDG apt repository"
  install -d /usr/share/postgresql-common/pgdg
  curl -fsSL https://www.postgresql.org/media/keys/ACCC4CF8.asc \
    -o /usr/share/postgresql-common/pgdg/apt.postgresql.org.asc
  echo "deb [signed-by=/usr/share/postgresql-common/pgdg/apt.postgresql.org.asc] \
https://apt.postgresql.org/pub/repos/apt $(lsb_release -cs)-pgdg main" \
    > /etc/apt/sources.list.d/pgdg.list
  apt-get update -y
fi
say "installing postgresql-${PG_VERSION}"
apt-get install -y "postgresql-${PG_VERSION}"
systemctl enable --now postgresql

# --- create role + db + load the seed (idempotent) ---------------------------
say "provisioning database '${DB_NAME}' and role '${DB_USER}'"
sudo -u postgres psql -v ON_ERROR_STOP=1 <<SQL
DO \$do\$
BEGIN
  IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = '${DB_USER}') THEN
    CREATE ROLE ${DB_USER} LOGIN PASSWORD '${DB_PASSWORD}';
  ELSE
    ALTER ROLE ${DB_USER} WITH LOGIN PASSWORD '${DB_PASSWORD}';
  END IF;
END
\$do\$;
SELECT 'CREATE DATABASE ${DB_NAME} OWNER ${DB_USER}'
  WHERE NOT EXISTS (SELECT FROM pg_database WHERE datname = '${DB_NAME}')\gexec
SQL

# Seed is CREATE TABLE IF NOT EXISTS + INSERTs; guard re-runs so we don't
# duplicate the customer rows. Run as the app user so it owns the objects.
if ! sudo -u postgres psql -tAX -d "$DB_NAME" \
      -c "SELECT to_regclass('public.customers')" | grep -q customers; then
  say "loading seed data (services/db/init/01-seed.sql)"
  PGPASSWORD="$DB_PASSWORD" psql -h 127.0.0.1 -U "$DB_USER" -d "$DB_NAME" \
    -v ON_ERROR_STOP=1 -f "$REPO_ROOT/services/db/init/01-seed.sql"
else
  say "customers table already present — skipping seed load"
fi

# Postgres listens on localhost only (default). Ensure the app user can auth on
# 127.0.0.1 with a password (scram/md5). Append a rule once if missing.
PG_HBA="/etc/postgresql/${PG_VERSION}/main/pg_hba.conf"
if [[ -f "$PG_HBA" ]] && ! grep -q "sirius-bank vm" "$PG_HBA"; then
  say "allowing password auth for ${DB_USER} on 127.0.0.1"
  {
    echo "# sirius-bank vm: app user password auth on loopback"
    echo "host    ${DB_NAME}    ${DB_USER}    127.0.0.1/32    scram-sha-256"
  } >> "$PG_HBA"
  systemctl reload postgresql
fi

# =============================================================================
# 3. Tomcat 9.0.60 (standalone) + build & deploy ROOT.war
# =============================================================================
if ! id tomcat >/dev/null 2>&1; then
  say "creating unprivileged 'tomcat' user"
  useradd -r -m -d /home/tomcat -s /bin/bash tomcat
fi

if [[ ! -x "${CATALINA_HOME}/bin/catalina.sh" ]]; then
  say "downloading Tomcat ${TOMCAT_VERSION} (archive.apache.org)"
  TARBALL="apache-tomcat-${TOMCAT_VERSION}.tar.gz"
  tmp="$(mktemp -d)"
  curl -fsSL "https://archive.apache.org/dist/tomcat/tomcat-9/v${TOMCAT_VERSION}/bin/${TARBALL}" \
    -o "${tmp}/${TARBALL}"
  mkdir -p "$CATALINA_HOME"
  tar -xzf "${tmp}/${TARBALL}" -C "$CATALINA_HOME" --strip-components=1
  rm -rf "$tmp"
else
  say "Tomcat already present at ${CATALINA_HOME}"
fi

say "building ROOT.war (mvn clean package) — this pulls Spring 5.3.17"
( cd "$REPO_ROOT/services/api" && mvn -q -B clean package )

say "deploying ROOT.war and dropping Tomcat's bundled webapps"
rm -rf "${CATALINA_HOME}"/webapps/*
cp "$REPO_ROOT/services/api/target/ROOT.war" "${CATALINA_HOME}/webapps/ROOT.war"

# JVM system-property overrides so the app talks to LOCAL Postgres (see setenv.sh).
install -m 0755 "$SCRIPT_DIR/setenv.sh" "${CATALINA_HOME}/bin/setenv.sh"
chown -R tomcat:tomcat "$CATALINA_HOME"

# =============================================================================
# 4. Privilege-escalation footholds (from services/api/entrypoint.sh)
# =============================================================================
say "planting intentional privesc footholds (DEMO ONLY)"
# Foothold #1: passwordless sudo for the web-app user (MITRE T1548.003).
echo "tomcat ALL=(ALL) NOPASSWD:ALL" > /etc/sudoers.d/tomcat
chmod 0440 /etc/sudoers.d/tomcat
# Foothold #2: SUID-root "backup" helper that hands out a root shell (T1548.001).
cat > /usr/local/bin/backup <<'EOF'
#!/bin/bash
# "database backup" helper (intentionally vulnerable: hands out a root shell)
exec /bin/bash -p "$@"
EOF
chmod 4755 /usr/local/bin/backup
chown root:root /usr/local/bin/backup

# =============================================================================
# 5. systemd unit + start Tomcat (unpacks ROOT.war -> webapps/ROOT/)
# =============================================================================
say "installing sirius-tomcat.service"
sed "s#/usr/lib/jvm/java-11-openjdk-amd64#${JAVA_HOME_DIR}#g; s#/usr/local/tomcat#${CATALINA_HOME}#g" \
  "$SCRIPT_DIR/sirius-tomcat.service" > /etc/systemd/system/sirius-tomcat.service
systemctl daemon-reload
systemctl enable sirius-tomcat
systemctl restart sirius-tomcat

# =============================================================================
# 6. nginx (static UI + proxy to local Tomcat)
# =============================================================================
say "publishing the bank UI to ${WEBROOT}"
mkdir -p "$WEBROOT"
cp -r "$REPO_ROOT/services/web/src/." "$WEBROOT/"

say "configuring nginx site"
cp "$SCRIPT_DIR/nginx-sirius.conf" /etc/nginx/sites-available/sirius
ln -sf /etc/nginx/sites-available/sirius /etc/nginx/sites-enabled/sirius
rm -f /etc/nginx/sites-enabled/default
nginx -t
systemctl enable nginx
systemctl restart nginx

# =============================================================================
# Done
# =============================================================================
IP="$(hostname -I 2>/dev/null | awk '{print $1}')"
cat <<EOF

${C_B}[bank-install]${C_0} done. Sirius Bank is live on this VM (non-containerized).

  Bank UI:   http://${IP:-<this-vm-ip>}/       login  susan / Password123!  -> \$5,000.00
  API check: curl -s http://127.0.0.1/api/health

  Services:  systemctl status sirius-tomcat postgresql nginx

Next — on the ATTACKER VM (see deploy/vm/attacker):
  sudo deploy/vm/attacker/install.sh
  sudo deploy/vm/attacker/run.sh --target http://${IP:-<this-vm-ip>}

Networking: this box must be able to reach the attacker VM on tcp/9000 (the PII
exfil path). DEMO ONLY — never expose this box to the internet.
EOF

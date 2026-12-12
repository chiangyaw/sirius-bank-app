#!/usr/bin/env bash
# =============================================================================
# Sirius Bank: Linux VM installer (non-containerized)
# =============================================================================
# Installs the bank natively on Ubuntu 22.04/24.04 or Debian 12 (systemd):
#   db  : PostgreSQL from the distro + the scenario (random creds/flags)
#   app : Tomcat 9.0.60 + Temurin JDK 11 + the vulnerable WAR, as user `tomcat`
#   web : nginx reverse proxy on :80 (UI + /api/ + *.jsp -> app)
#
#   sudo ./install.sh --scenario /path/to/scenario.env --role all
#   sudo ./install.sh --scenario scenario.env --role db  --app-cidr 10.0.2.0/24
#   sudo ./install.sh --scenario scenario.env --role app --db-host 10.0.3.10 --war ROOT.war
#   sudo ./install.sh --scenario scenario.env --role web --app-host 10.0.2.10
#
# Split roles put each tier on its own VM, so the lateral-movement step
# (app -> db via COPY ... FROM PROGRAM) crosses real hosts.
#
# WAR: pass --war <file>, or --war-url <url>. Without either, the WAR is pulled
# from the published api image (needs docker) or built from source (needs
# maven, under services/api).
# UI: copied from services/web/src when the repo is alongside this script.
#
# LAB ONLY. Installs a deliberately exploitable service. Use isolated VMs.
# =============================================================================
set -euo pipefail

TOMCAT_VERSION=9.0.60
TOMCAT_URL="https://archive.apache.org/dist/tomcat/tomcat-9/v${TOMCAT_VERSION}/bin/apache-tomcat-${TOMCAT_VERSION}.tar.gz"
JDK_URL="https://api.adoptium.net/v3/binary/latest/11/ga/linux/x64/jdk/hotspot/normal/eclipse"
TOMCAT_HOME=/opt/tomcat
APP_USER=tomcat
REPO="$(cd "$(dirname "$0")/../.." && pwd)"

SCENARIO=""; ROLE="all"; DB_HOST=""; APP_HOST=""; APP_CIDR=""; WAR=""; WAR_URL=""
API_IMAGE="docker.io/chiangyaw/api:latest"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --scenario) SCENARIO="$2"; shift 2 ;;
    --role)     ROLE="$2"; shift 2 ;;
    --db-host)  DB_HOST="$2"; shift 2 ;;
    --app-host) APP_HOST="$2"; shift 2 ;;
    --app-cidr) APP_CIDR="$2"; shift 2 ;;
    --war)      WAR="$2"; shift 2 ;;
    --war-url)  WAR_URL="$2"; shift 2 ;;
    --api-image) API_IMAGE="$2"; shift 2 ;;
    -h|--help)  sed -n '2,26p' "$0"; exit 0 ;;
    *) echo "unknown argument: $1" >&2; exit 1 ;;
  esac
done

say() { echo -e "\033[1;35m[sirius-linux]\033[0m $*"; }
die() { echo -e "\033[1;31m[sirius-linux] ERROR:\033[0m $*" >&2; exit 1; }

[[ "$(id -u)" -eq 0 ]] || die "run as root (sudo)"
[[ -f "$SCENARIO" ]] || die "--scenario <scenario.env> is required (scripts/new-scenario.sh)"
case "$ROLE" in all|db|app|web) ;; *) die "--role must be all|db|app|web" ;; esac
set -a; . "$SCENARIO"; set +a
for v in DB_APP_USER DB_APP_PASSWORD DB_ADMIN_PASSWORD VICTIM_USER VICTIM_PASSWORD VICTIM_BALANCE LINUX_PRIVESC_VECTOR FLAG_USER FLAG_ROOT FLAG_DB; do
  [[ -n "${!v:-}" ]] || die "$SCENARIO is missing $v"
done

if [[ "$ROLE" == "all" ]]; then DB_HOST=127.0.0.1; APP_HOST=127.0.0.1; fi
export DEBIAN_FRONTEND=noninteractive
apt_install() { apt-get install -y --no-install-recommends "$@"; }

# ---- db tier ---------------------------------------------------------------------
install_db() {
  say "installing PostgreSQL"
  apt-get update -y
  apt_install postgresql postgresql-client ca-certificates
  systemctl enable --now postgresql

  local ver conf hba
  ver="$(ls /etc/postgresql | sort -V | tail -1)"
  conf="/etc/postgresql/$ver/main/postgresql.conf"
  hba="/etc/postgresql/$ver/main/pg_hba.conf"

  if [[ "$ROLE" == "db" ]]; then
    [[ -n "$APP_CIDR" ]] || die "--app-cidr is required for --role db (who may connect)"
    sed -i "s/^#\?listen_addresses.*/listen_addresses = '*'/" "$conf"
    grep -q "sirius-bank" "$hba" || echo "host siriusbank all $APP_CIDR scram-sha-256  # sirius-bank" >> "$hba"
  fi
  grep -q "sirius-bank-local" "$hba" || sed -i "1i host siriusbank all 127.0.0.1/32 scram-sha-256  # sirius-bank-local" "$hba"
  systemctl restart postgresql

  say "loading schema + scenario ${SCENARIO_ID:-}"
  sudo -u postgres psql -v ON_ERROR_STOP=1 -c "DROP DATABASE IF EXISTS siriusbank;"
  sudo -u postgres psql -v ON_ERROR_STOP=1 -c "DROP ROLE IF EXISTS \"$DB_APP_USER\";"
  sudo -u postgres psql -v ON_ERROR_STOP=1 -c "CREATE DATABASE siriusbank;"
  sudo -u postgres psql -v ON_ERROR_STOP=1 -c "ALTER ROLE postgres PASSWORD '$DB_ADMIN_PASSWORD';"
  sudo -u postgres psql -v ON_ERROR_STOP=1 -d siriusbank -f "$SQL_DIR/seed.sql"
  sudo -u postgres psql -v ON_ERROR_STOP=1 -d siriusbank \
    -v app_user="$DB_APP_USER" -v app_password="$DB_APP_PASSWORD" \
    -v victim_user="$VICTIM_USER" -v victim_password="$VICTIM_PASSWORD" \
    -v victim_balance="$VICTIM_BALANCE" -v flag_user="$FLAG_USER" \
    -f "$SQL_DIR/scenario.sql"

  # DB FLAG: readable only by the postgres OS user (reached via COPY FROM PROGRAM).
  printf '%s\n' "$FLAG_DB" > /var/lib/postgresql/db-flag.txt
  chown postgres:postgres /var/lib/postgresql/db-flag.txt
  chmod 0400 /var/lib/postgresql/db-flag.txt
}

# ---- app tier --------------------------------------------------------------------
fetch_war() {
  local dest="$1"
  if [[ -n "$WAR" ]]; then cp "$WAR" "$dest"; return; fi
  if [[ -n "$WAR_URL" ]]; then curl -fsSL "$WAR_URL" -o "$dest"; return; fi
  if command -v docker >/dev/null 2>&1; then
    say "extracting ROOT.war from $API_IMAGE"
    docker pull "$API_IMAGE" >/dev/null
    local cid; cid="$(docker create "$API_IMAGE")"
    docker cp "$cid:/usr/local/tomcat/webapps/ROOT.war" "$dest"
    docker rm "$cid" >/dev/null
    return
  fi
  if [[ -f "$REPO/services/api/pom.xml" ]]; then
    say "building ROOT.war from source with maven"
    apt_install maven
    (cd "$REPO/services/api" && mvn -q -B clean package -DskipTests)
    cp "$REPO/services/api/target/ROOT.war" "$dest"
    return
  fi
  die "no WAR source: pass --war or --war-url, or install docker or keep the repo checkout"
}

install_app() {
  [[ -n "$DB_HOST" ]] || die "--db-host is required for --role app"
  say "installing JDK 11 + Tomcat ${TOMCAT_VERSION} (pinned: Spring4Shell-exploitable)"
  apt-get update -y
  apt_install curl ca-certificates sudo postgresql-client findutils iproute2 procps tar
  if [[ ! -x /opt/jdk11/bin/java ]]; then
    mkdir -p /opt/jdk11
    curl -fsSL "$JDK_URL" | tar -xz -C /opt/jdk11 --strip-components=1
  fi

  id "$APP_USER" >/dev/null 2>&1 || useradd -r -m -d /home/$APP_USER -s /bin/bash "$APP_USER"
  if [[ ! -x "$TOMCAT_HOME/bin/catalina.sh" ]]; then
    mkdir -p "$TOMCAT_HOME"
    curl -fsSL "$TOMCAT_URL" | tar -xz -C "$TOMCAT_HOME" --strip-components=1
  fi
  rm -rf "$TOMCAT_HOME"/webapps/*
  fetch_war "$TOMCAT_HOME/webapps/ROOT.war"
  chown -R "$APP_USER:$APP_USER" "$TOMCAT_HOME"   # writable web root: Spring4Shell precondition

  APP_USER="$APP_USER" CATALINA_BASE="$TOMCAT_HOME" DB_HOST="$DB_HOST" DB_PORT=5432 \
    DB_APP_USER="$DB_APP_USER" DB_APP_PASSWORD="$DB_APP_PASSWORD" \
    DB_ADMIN_PASSWORD="$DB_ADMIN_PASSWORD" PRIVESC_VECTOR="$LINUX_PRIVESC_VECTOR" \
    FLAG_ROOT="$FLAG_ROOT" bash "$PLANT"

  cat > /etc/systemd/system/sirius-bank.service <<EOF
[Unit]
Description=Sirius Bank core banking API (Tomcat ${TOMCAT_VERSION}) — LAB ONLY
After=network-online.target

[Service]
Type=simple
User=${APP_USER}
WorkingDirectory=${TOMCAT_HOME}
Environment=JAVA_HOME=/opt/jdk11
Environment=CATALINA_HOME=${TOMCAT_HOME}
Environment=CATALINA_BASE=${TOMCAT_HOME}
ExecStart=${TOMCAT_HOME}/bin/catalina.sh run
Restart=on-failure

[Install]
WantedBy=multi-user.target
EOF
  systemctl daemon-reload
  systemctl enable sirius-bank
  systemctl restart sirius-bank
}

# ---- web tier --------------------------------------------------------------------
install_web() {
  [[ -n "$APP_HOST" ]] || die "--app-host is required for --role web"
  say "installing nginx (UI + proxy to ${APP_HOST}:8080)"
  apt-get update -y
  apt_install nginx
  mkdir -p /var/www/sirius-bank
  if [[ -d "$REPO/services/web/src" ]]; then
    cp -r "$REPO/services/web/src/." /var/www/sirius-bank/
  else
    echo "<h1>Sirius Bank</h1><p>UI files not found; API at /api/</p>" > /var/www/sirius-bank/index.html
  fi
  sed "s#root /usr/share/nginx/html;#root /var/www/sirius-bank;#; s#http://api:8080#http://${APP_HOST}:8080#g" \
    "$NGINX_CONF" > /etc/nginx/sites-available/sirius-bank
  ln -sf /etc/nginx/sites-available/sirius-bank /etc/nginx/sites-enabled/sirius-bank
  rm -f /etc/nginx/sites-enabled/default
  nginx -t
  systemctl enable --now nginx
  systemctl reload nginx
}

# Resolve shared assets from the repo checkout.
SQL_DIR="$REPO/services/db/sql"
PLANT="$REPO/services/api/plant-footholds.sh"
NGINX_CONF="$REPO/services/web/nginx.conf"
[[ -f "$SQL_DIR/seed.sql" && -f "$PLANT" && -f "$NGINX_CONF" ]] \
  || die "run from a checkout of the repo (needs services/db/sql, services/api/plant-footholds.sh, services/web/nginx.conf)"

case "$ROLE" in
  all) install_db; install_app; install_web ;;
  db)  install_db ;;
  app) install_app ;;
  web) install_web ;;
esac

say "done: role=${ROLE} scenario=${SCENARIO_ID:-unknown}"
[[ "$ROLE" == "all" || "$ROLE" == "web" ]] && say "bank UI: http://<this-host>/   (Tomcat takes ~30 s to deploy the WAR)"
exit 0

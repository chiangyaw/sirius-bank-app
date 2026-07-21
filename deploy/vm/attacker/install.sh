#!/usr/bin/env bash
# =============================================================================
# Sirius Bank — ATTACKER/C2 VM bootstrap (non-containerized).
# =============================================================================
# Installs the AI attacker + C2 exfil listener (sirius/) natively via Node on an
# Ubuntu 22.04 box — no Docker. Starts the always-on C2 listener; fire the kill
# chain with run.sh.
#
# Run from the REPO ROOT on the attacker box:
#   sudo deploy/vm/attacker/install.sh
#
# Idempotent: safe to re-run. DEMO ONLY. The attack itself is only launched by
# run.sh, never here.
# =============================================================================
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../../.." && pwd)"

NODE_MAJOR="${NODE_MAJOR:-20}"        # sirius requires Node >= 20
APP_DIR="${APP_DIR:-/opt/sirius/app}"
LOOT_DIR="${LOOT_DIR:-/opt/sirius/loot}"

C_R=$'\033[1;31m'; C_0=$'\033[0m'
say() { echo "${C_R}[attacker-install]${C_0} $*"; }

[[ "$(id -u)" -eq 0 ]] || { echo "run as root (sudo $0)"; exit 1; }
command -v apt-get >/dev/null 2>&1 || { echo "this installer targets Debian/Ubuntu (apt)"; exit 1; }
export DEBIAN_FRONTEND=noninteractive

# ---- 1. Node 20 (NodeSource) ------------------------------------------------
if ! command -v node >/dev/null 2>&1 || [[ "$(node -v | sed 's/^v\([0-9]*\).*/\1/')" -lt "$NODE_MAJOR" ]]; then
  say "installing Node.js ${NODE_MAJOR} (NodeSource)"
  apt-get update -y
  apt-get install -y --no-install-recommends curl ca-certificates gnupg
  curl -fsSL "https://deb.nodesource.com/setup_${NODE_MAJOR}.x" | bash -
  apt-get install -y nodejs
else
  say "Node $(node -v) already present"
fi

# ---- 2. dedicated unprivileged user -----------------------------------------
if ! id sirius >/dev/null 2>&1; then
  say "creating 'sirius' service user"
  useradd -r -m -d /opt/sirius -s /bin/bash sirius
fi

# ---- 3. deploy the sirius app (copy source + install deps) -------------------
say "deploying sirius app to ${APP_DIR}"
mkdir -p "$APP_DIR" "$LOOT_DIR"
cp -r "$REPO_ROOT/sirius/package.json" "$REPO_ROOT/sirius/package-lock.json" "$APP_DIR/"
cp -r "$REPO_ROOT/sirius/src" "$APP_DIR/"
( cd "$APP_DIR" && npm install --omit=dev --no-audit --no-fund )
chown -R sirius:sirius /opt/sirius

# ---- 4. C2 listener as a systemd service ------------------------------------
say "installing + starting sirius-c2.service (exfil listener on :9000)"
sed "s#/opt/sirius/app#${APP_DIR}#g; s#/opt/sirius/loot#${LOOT_DIR}#g" \
  "$SCRIPT_DIR/sirius-c2.service" > /etc/systemd/system/sirius-c2.service
systemctl daemon-reload
systemctl enable sirius-c2
systemctl restart sirius-c2

IP="$(hostname -I 2>/dev/null | awk '{print $1}')"
cat <<EOF

${C_R}[attacker-install]${C_0} done. C2 listener is up.

  C2 check:  curl -s http://127.0.0.1:9000        # -> sirius-c2: online
  Loot dir:  ${LOOT_DIR}   (also: journalctl -u sirius-c2 -f)

Fire the kill chain at the bank:
  sudo deploy/vm/attacker/run.sh --target http://<bank-vm-ip>
  # LLM mode: ANTHROPIC_API_KEY=sk-ant-... sudo -E deploy/vm/attacker/run.sh --target http://<bank-vm-ip>

This box (${IP:-<this-vm-ip>}) must be reachable FROM the bank VM on tcp/9000 —
that is the exfil path. DEMO ONLY.
EOF

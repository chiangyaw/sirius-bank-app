#!/usr/bin/env bash
# Load a scenario into Kubernetes as three Secrets (one per tier), so each pod
# only receives the values it needs:
#   sirius-db   <- db.env   (DB superuser + app role + VIP + user/db flags)
#   sirius-api  <- api.env  (app DB creds, DBA pivot creds, privesc, root flag)
#   sirius-c2   <- c2.env   (flag hashes only)
#
#   ./scripts/k8s-scenario.sh scenarios/SB-20261212-ab12 [namespace]
set -euo pipefail

DIR="${1:?usage: k8s-scenario.sh <scenario-dir> [namespace]}"
NS="${2:-sirius-bank}"
for f in db.env api.env c2.env; do
  [[ -f "$DIR/$f" ]] || { echo "missing $DIR/$f (run scripts/new-scenario.sh)" >&2; exit 1; }
done

kubectl get ns "$NS" >/dev/null 2>&1 || kubectl create ns "$NS"
for tier in db api c2; do
  kubectl -n "$NS" create secret generic "sirius-$tier" \
    --from-env-file="$DIR/$tier.env" --dry-run=client -o yaml | kubectl apply -f -
done
echo "[k8s-scenario] loaded $(grep ^SCENARIO_ID= "$DIR/db.env" | cut -d= -f2) into namespace $NS"

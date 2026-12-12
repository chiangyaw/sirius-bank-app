#!/usr/bin/env bash
# Reset the Kubernetes lab with a NEW scenario, so the next run has a fresh goal:
#   - delete the sirius-attack Job
#   - generate a new scenario (new creds, victim, privesc path, flags) and load it
#   - restart db (emptyDir: re-seeds), api (wipes webshells, re-plants) and c2 (clears score)
#
#   ./scripts/reset-demo.sh                          # new random scenario
#   SCENARIO_DIR=scenarios/SB-... ./scripts/reset-demo.sh   # replay a specific one
set -euo pipefail

NS="sirius-bank"
ROOT="$(cd "$(dirname "$0")/.." && pwd)"

echo "[reset] deleting attack Job (if present)..."
kubectl -n "$NS" delete job sirius-attack --ignore-not-found

SCENARIO_DIR="${SCENARIO_DIR:-$("$ROOT/scripts/new-scenario.sh" --print-dir)}"
"$ROOT/scripts/k8s-scenario.sh" "$SCENARIO_DIR" "$NS"

echo "[reset] restarting db, api, c2 with the new scenario..."
kubectl -n "$NS" rollout restart deploy/db deploy/api deploy/c2
kubectl -n "$NS" rollout status deploy/db --timeout=120s
kubectl -n "$NS" rollout status deploy/api --timeout=180s
kubectl -n "$NS" rollout status deploy/c2 --timeout=120s

echo "[reset] done. New scenario: $SCENARIO_DIR"
echo "        brief: $SCENARIO_DIR/brief.md   answers: $SCENARIO_DIR/answers.md"

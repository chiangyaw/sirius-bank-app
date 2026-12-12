#!/usr/bin/env bash
# Deploy the bank (web/api/db) + attacker C2 into Kubernetes with a scenario.
# Does NOT launch the attack; apply deploy/k8s/sirius.yaml for that.
#
#   REGISTRY=your-registry/sirius ./scripts/deploy.sh                  # new random scenario
#   REGISTRY=your-registry/sirius SCENARIO_DIR=scenarios/SB-... ./scripts/deploy.sh
#
# If ANTHROPIC_API_KEY is set, an LLM-agent Secret is created; otherwise the
# attacker runs in deterministic scripted mode.
set -euo pipefail

REGISTRY="${REGISTRY:-sirius}"
NS="sirius-bank"
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
export REGISTRY

command -v envsubst >/dev/null 2>&1 || { echo "envsubst not found (install gettext)"; exit 1; }

SCENARIO_DIR="${SCENARIO_DIR:-$("$ROOT/scripts/new-scenario.sh" --print-dir)}"
"$ROOT/scripts/k8s-scenario.sh" "$SCENARIO_DIR" "$NS"

echo "[deploy] rendering manifests with REGISTRY=${REGISTRY} and applying..."
# Only substitute ${REGISTRY} so we don't clobber shell-like text in manifests.
kubectl kustomize "$ROOT/deploy/k8s" | envsubst '${REGISTRY}' | kubectl apply -f -

if [[ -n "${ANTHROPIC_API_KEY:-}" ]]; then
  echo "[deploy] creating sirius-secrets (LLM agent enabled)"
  kubectl -n "$NS" create secret generic sirius-secrets \
    --from-literal=ANTHROPIC_API_KEY="$ANTHROPIC_API_KEY" \
    --from-literal=SIRIUS_MODEL="${SIRIUS_MODEL:-claude-opus-4-8}" \
    --dry-run=client -o yaml | kubectl apply -f -
else
  echo "[deploy] ANTHROPIC_API_KEY not set — attacker will run in scripted mode."
fi

echo "[deploy] waiting for rollouts..."
kubectl -n "$NS" rollout status deploy/db --timeout=120s
kubectl -n "$NS" rollout status deploy/api --timeout=180s
kubectl -n "$NS" rollout status deploy/web --timeout=120s
kubectl -n "$NS" rollout status deploy/c2 --timeout=120s

cat <<EOF

[deploy] done. Scenario: ${SCENARIO_DIR}
  Mission brief: ${SCENARIO_DIR}/brief.md
  Answer key:    ${SCENARIO_DIR}/answers.md   (operator only; holds the victim login)
  Baseline UI:   kubectl -n ${NS} port-forward svc/web 8080:80   # http://localhost:8080

  Launch attack: envsubst '\${REGISTRY}' < deploy/k8s/sirius.yaml | kubectl -n ${NS} apply -f -
                 kubectl -n ${NS} logs -f job/sirius-attack
  Scoreboard:    kubectl -n ${NS} exec deploy/c2 -- curl -s localhost:9000/score
EOF

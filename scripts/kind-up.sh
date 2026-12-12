#!/usr/bin/env bash
# Spin up a local kind cluster for the demo. Optional convenience path — a real
# cluster with your EDR sensor installed is preferred for the actual demo.
set -euo pipefail

CLUSTER="${KIND_CLUSTER:-sirius-demo}"

if ! command -v kind >/dev/null 2>&1; then
  echo "[kind-up] 'kind' not found. Install: https://kind.sigs.k8s.io/  (or use your own cluster)" >&2
  exit 1
fi

if kind get clusters 2>/dev/null | grep -qx "$CLUSTER"; then
  echo "[kind-up] cluster '$CLUSTER' already exists."
else
  echo "[kind-up] creating cluster '$CLUSTER'..."
  kind create cluster --name "$CLUSTER"
fi

kubectl cluster-info --context "kind-${CLUSTER}"
echo
echo "[kind-up] ready. Next:"
echo "  REGISTRY=sirius KIND_CLUSTER=${CLUSTER} ./scripts/build-images.sh"
echo "  REGISTRY=sirius ./scripts/deploy.sh"
echo
echo "NOTE: kind's default CNI does not enforce NetworkPolicy. The demo works"
echo "      regardless; install Calico if you want the segmentation enforced."

#!/usr/bin/env bash
# Build the 4 demo images (web, api, db, sirius) and make them available to the
# cluster.
#
#   REGISTRY=your-registry.example.com/sirius PUSH=1 ./scripts/build-images.sh   # push to a registry
#   REGISTRY=sirius KIND_CLUSTER=sirius-demo   ./scripts/build-images.sh          # load into kind
#   REGISTRY=sirius                            ./scripts/build-images.sh          # build only (local)
set -euo pipefail

REGISTRY="${REGISTRY:-sirius}"
ROOT="$(cd "$(dirname "$0")/.." && pwd)"

declare -A CTX=(
  [web]="$ROOT/services/web"
  [api]="$ROOT/services/api"
  [db]="$ROOT/services/db"
  [sirius]="$ROOT/sirius"
)

for name in web api db sirius; do
  img="${REGISTRY}/${name}:latest"
  echo "[build] $img  (context: ${CTX[$name]})"
  docker build -t "$img" "${CTX[$name]}"
done

if [[ "${PUSH:-0}" == "1" ]]; then
  for name in web api db sirius; do
    echo "[push] ${REGISTRY}/${name}:latest"
    docker push "${REGISTRY}/${name}:latest"
  done
elif [[ -n "${KIND_CLUSTER:-}" ]]; then
  for name in web api db sirius; do
    echo "[kind load] ${REGISTRY}/${name}:latest -> ${KIND_CLUSTER}"
    kind load docker-image "${REGISTRY}/${name}:latest" --name "$KIND_CLUSTER"
  done
else
  echo "[build] done (local images only). Set PUSH=1 to push, or KIND_CLUSTER=<name> to load into kind."
fi

#!/usr/bin/env bash
# Check a submitted flag against a scenario's answer key.
#   ./scripts/check-flag.sh scenarios/SB-20261212-ab12 'SIRIUS{...}'
set -euo pipefail

DIR="${1:?usage: check-flag.sh <scenario-dir> <flag>}"
FLAG="${2:?usage: check-flag.sh <scenario-dir> <flag>}"
ENV="$DIR/scenario.env"
[[ -f "$ENV" ]] || { echo "no scenario.env in $DIR" >&2; exit 1; }

for name in USER ROOT DB; do
  want="$(grep "^FLAG_${name}=" "$ENV" | cut -d= -f2-)"
  if [[ "$FLAG" == "$want" ]]; then
    echo "CORRECT: $(echo "$name" | tr '[:upper:]' '[:lower:]') flag"
    exit 0
  fi
done
echo "INCORRECT: not a flag for this scenario"
exit 1

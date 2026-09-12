#!/usr/bin/env bash
# =============================================================================
# ssmrun.sh — run a command file on a lab EC2 instance via SSM RunCommand.
# =============================================================================
# The lab boxes have NO inbound SSH from the corp network (outbound 22 is
# blocked), so everything is driven through SSM. Params are passed via a
# file:// JSON blob because inline `commands=` mangles newlines to literal "n".
#
# USAGE
#   ./ssmrun.sh <instance-id> <AWS-RunShellScript|AWS-RunPowerShellScript> <cmdfile>
#
# ENV
#   AWS_PROFILE   default: AWSAdministratorAccess-059865586885  (lab account)
#   AWS_REGION    default: ap-southeast-1
#
# Requires a valid SSO session:  aws sso login --profile <profile>
# =============================================================================
set -euo pipefail
P="${AWS_PROFILE:-AWSAdministratorAccess-059865586885}"
R="${AWS_REGION:-ap-southeast-1}"
IID="$1"; DOC="$2"; CMDFILE="$3"

python3 - "$CMDFILE" > /tmp/ssm_params.json <<'PY'
import json, sys
lines = open(sys.argv[1]).read().split("\n")
print(json.dumps({"commands": lines}))
PY

CID=$(aws ssm send-command --profile "$P" --region "$R" \
  --instance-ids "$IID" --document-name "$DOC" \
  --parameters file:///tmp/ssm_params.json \
  --query 'Command.CommandId' --output text)
echo "CommandId=$CID" >&2

for _ in $(seq 1 60); do
  ST=$(aws ssm get-command-invocation --profile "$P" --region "$R" \
        --command-id "$CID" --instance-id "$IID" --query 'Status' --output text 2>/dev/null || echo Pending)
  case "$ST" in Success|Failed|TimedOut|Cancelled) break;; esac
  sleep 3
done
echo "Status=$ST" >&2
echo "=====STDOUT====="
aws ssm get-command-invocation --profile "$P" --region "$R" \
  --command-id "$CID" --instance-id "$IID" --query 'StandardOutputContent' --output text
echo "=====STDERR====="
aws ssm get-command-invocation --profile "$P" --region "$R" \
  --command-id "$CID" --instance-id "$IID" --query 'StandardErrorContent' --output text

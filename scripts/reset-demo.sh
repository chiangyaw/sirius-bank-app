#!/usr/bin/env bash
# Reset the lab to its pre-attack state so you can run the demo again:
#   - delete the sirius-attack Job
#   - restart api (wipes the dropped webshell, re-plants clean footholds)
#   - restore Susan's $5,000 balance and clear demo transactions
#   - clear C2 loot
set -euo pipefail

NS="sirius-bank"

echo "[reset] deleting attack Job (if present)..."
kubectl -n "$NS" delete job sirius-attack --ignore-not-found

echo "[reset] restarting api (clears webshell, re-plants footholds)..."
kubectl -n "$NS" rollout restart deploy/api
kubectl -n "$NS" rollout status deploy/api --timeout=180s

echo "[reset] restoring balances + clearing transactions..."
kubectl -n "$NS" exec deploy/db -- \
  psql -U bankapp -d siriusbank -v ON_ERROR_STOP=1 -c \
  "UPDATE customers SET balance=5000.00 WHERE username='susan';
   TRUNCATE transactions;
   INSERT INTO transactions (username, kind, amount, note)
     VALUES ('susan','login',0.00,'initial account setup');"

echo "[reset] clearing C2 loot..."
kubectl -n "$NS" exec deploy/c2 -- sh -c 'rm -f /data/loot/* 2>/dev/null || true'

echo "[reset] done — Susan is back to \$5,000.00. Ready for another run."

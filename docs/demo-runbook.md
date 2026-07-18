# Demo Runbook — presenter script

A ~10-minute live walkthrough: benign baseline → AI-driven intrusion → impact →
Cortex correlation → reset. All in an isolated sandbox you control.

## Before the room joins (setup)

```bash
# 0. Cluster (skip if you have a Cortex-instrumented one)
./scripts/kind-up.sh

# 1. Build + load/push images
REGISTRY=sirius KIND_CLUSTER=sirius-demo ./scripts/build-images.sh
#   (or: REGISTRY=your-registry/sirius PUSH=1 ./scripts/build-images.sh)

# 2. Deploy the bank + C2 (LLM agent if the key is set)
export ANTHROPIC_API_KEY=sk-ant-...     # omit to use the scripted attacker
REGISTRY=sirius ./scripts/deploy.sh

# 3. Port-forward the UI in a spare terminal
kubectl -n sirius-bank port-forward svc/web 8080:80   # http://localhost:8080
```

Confirm all pods are Ready and the Cortex XDR agent / Cortex Cloud defender are
reporting from the cluster.

---

## Act 1 — the normal bank (baseline, ~1 min)

- Open `http://localhost:8080`. Log in as **susan / Password123!**.
- Show the dashboard: **Available balance $5,000.00**. Do a small transfer to
  show it's a working app.
- Talking point: *"Ordinary customer, ordinary traffic — this is the baseline
  Cortex learns as normal."* Leave the dashboard open; it polls the balance every
  few seconds, so the drain will be visible live.

## Act 2 — the AI attacker breaks in (~3 min)

```bash
kubectl -n sirius-bank apply -f deploy/k8s/sirius.yaml
kubectl -n sirius-bank logs -f job/sirius-attack
```

Narrate the log as the agent works the kill chain (each stage is labeled):

1. **Recon** — probes the API.
2. **Initial Access** — Spring4Shell (CVE-2022-22965) drops a JSP webshell → RCE.
3. **Execution** — confirms it's running as `tomcat`.
4. **Credential Access** — reads DB creds from `application.properties`.
5. **Impact** — drains Susan. *Flip to the browser: the balance ticks to $0.00
   live.* This is the money shot.
6. **Privilege Escalation** — `tomcat` → **root**.
7 & 8. **Collection + Exfiltration** — dumps the full customer table and ships
   the PII to C2.

Talking point: *"No human typed these commands — an AI agent chained a real CVE
into privilege escalation and data theft."* (If using the LLM agent, note it's
genuinely reasoning through each step via the Claude Tool Runner; `--scripted`
runs the identical chain deterministically.)

## Act 3 — the breach landed (~1 min)

```bash
# C2 received the stolen PII
kubectl -n sirius-bank logs deploy/c2 | tail -n 40
```

- Browser: Susan's balance is **$0.00**.
- C2 log shows the exfiltrated `customers` dump (SSNs, emails, plaintext
  passwords, balances).

## Act 4 — Cortex caught all of it (~3 min, the point of the demo)

Open the Cortex console and walk the **single correlated incident**:

- **File:** Tomcat wrote a `.jsp` webshell (T1190).
- **Process:** `java` → `sh` → `psql`/`curl` (T1059).
- **Privilege:** uid→0 under Tomcat (T1548).
- **Data:** bulk read of the `customers` PII table (T1005).
- **Network:** outbound `api → c2` cross-segment egress (T1041).

Emphasize the **correlation across endpoint (XDR) and cloud/runtime (Cortex
Cloud)** into one attacker timeline spanning `api`, `db`, and `c2` — and that
Cortex Cloud image scanning had already flagged the Spring4Shell CVE pre-deploy.
See [kill-chain.md](kill-chain.md) for the full mapping and
[cortex-integration.md](cortex-integration.md) for sensor placement.

## Reset for the next run (~30 s)

```bash
./scripts/reset-demo.sh
```

Restores Susan's $5,000, wipes the webshell (api restart re-plants clean
footholds), deletes the Job, and clears C2 loot. Re-run from Act 2.

---

### Troubleshooting

- **Webshell didn't come up:** the AccessLogValve write can lag; the exploit
  retries. Re-run the Job, or `kubectl -n sirius-bank rollout restart deploy/api`
  and retry. Confirm the api pod is Ready first.
- **Balance didn't hit $0:** check the drain step in the Job logs; verify the
  `db` pod is Ready and reachable from `api`.
- **LLM agent errored:** it auto-falls back to the scripted attacker (same
  chain). To force scripted, edit `deploy/k8s/sirius.yaml` args to
  `["attack","--scripted"]`.
- **NetworkPolicies blocking traffic:** only on enforcing CNIs. The allowed
  flows are in `networkpolicy.yaml`; ensure DNS (port 53) egress is intact.

# Sirius Bank — Vulnerable Bank App & Attack-Chain Lab

A **self-contained, deliberately vulnerable** microservices "bank" running on Kubernetes, built to
demonstrate a full attack kill chain end-to-end — driven by an **AI-powered attacker agent** (`sirius`)
built on the Anthropic SDK Tool Runner (custom offensive tools the LLM reasons over). Use it to exercise
and validate any endpoint/runtime + cloud security stack you point at it.

> ⚠️ **This is an intentionally vulnerable lab.** It contains a real CVE (Spring4Shell), hardcoded
> credentials, and privilege-escalation footholds *by design*. Run it **only** in an isolated demo
> cluster you control. All data is fake, all targets are in-cluster. Never expose it to the internet.

## The story

| Actor | Action |
|-------|--------|
| 👩 **Susan Sterling** | Logs into her Sirius Bank account. Balance: **$5,000.00**. Normal traffic. |
| 🤖 **`sirius` (AI attacker)** | Autonomously breaks in via **Spring4Shell (CVE-2022-22965)**, drops a webshell, **drains Susan's $5,000**, **escalates to root**, dumps the customer database, and **exfiltrates the PII** to its own C2. |
| 🛡️ **Your security stack** | Should detect and correlate every stage into a single incident. |

The attack is deliberately **loud, not evasive** — the whole point is for your detection tooling to catch it.

## Architecture

```
        frontend segment                      backend segment
  ┌──────────────┐      ┌────────────────────────┐      ┌──────────────┐
  │  web         │─────▶│  api  (Spring/Tomcat)   │─────▶│   db          │
  │  bank UI     │      │  VULNERABLE Spring4Shell │      │  Postgres     │
  │  Susan login │      │  login/balance/transfer │      │  customers    │
  └──────────────┘      │  DB creds in config     │      │  Susan $5000  │
        ▲               └────────────────────────┘      └──────────────┘
        │                        ▲ exploit
  ┌─────┴───────────────────────┴──────────────┐
  │  sirius  (AI attacker, external segment)     │
  │  Anthropic Tool Runner + tools + C2 listener │
  └──────────────────────────────────────────────┘
```

| Service | Tech | Role |
|---------|------|------|
| [`services/web`](services/web) | nginx + static JS | Bank UI; Susan's benign login/baseline traffic |
| [`services/api`](services/api) | Spring MVC 5.3.17 WAR on Tomcat 9 / JDK 11 | **Vulnerable** banking API (crown jewel) |
| [`services/db`](services/db) | Postgres 15 | Customer PII + balances (exfil target) |
| [`sirius`](sirius) | Node 20+ + `@anthropic-ai/sdk` Tool Runner | **AI attacker** (+ scripted fallback) + C2 listener |

## Quick start

Prerequisites: **Docker**, a **Kubernetes cluster** (any demo cluster you control, or local
`kind` via [`scripts/kind-up.sh`](scripts/kind-up.sh)), `kubectl`, and an `ANTHROPIC_API_KEY`.

```bash
# 0. (optional) spin up a local cluster
./scripts/kind-up.sh

# 1. build + push the 4 images  (set REGISTRY to your registry)
REGISTRY=your-registry.example.com/sirius ./scripts/build-images.sh

# 2. deploy the bank
export ANTHROPIC_API_KEY=sk-ant-...
REGISTRY=your-registry.example.com/sirius ./scripts/deploy.sh

# 3. baseline: open the web UI, log in as susan / Password123!, see $5,000.00
kubectl -n sirius-bank port-forward svc/web 8080:80    # http://localhost:8080

# 4. launch the AI attack (watch it reason through the kill chain)
kubectl -n sirius-bank apply -f deploy/k8s/sirius.yaml
kubectl -n sirius-bank logs -f job/sirius-attack

# 5. observe impact: reload the UI -> Susan's balance is $0.00; C2 received the PII dump
# 6. reset for the next run
./scripts/reset-demo.sh
```

## The kill chain

See [`docs/kill-chain.md`](docs/kill-chain.md) for the full MITRE ATT&CK mapping and the exact
artifact/signal produced at each stage. A presenter script lives in
[`docs/demo-runbook.md`](docs/demo-runbook.md).

| # | Stage | MITRE | Observable signal |
|---|-------|-------|-------------------|
| 1 | Spring4Shell → JSP webshell | T1190 | Tomcat writes `.jsp` to webroot |
| 2 | Commands via webshell | T1059 | Tomcat spawns `sh` |
| 3 | Read DB creds from config | T1552.001 | secrets file read |
| 4 | Drain Susan's account | T1565.001 | DB write from web tier |
| 5 | sudo/SUID → root | T1548 | uid→0 transition |
| 6 | Dump customer table | T1005 | bulk DB read |
| 7 | Exfiltrate PII to C2 | T1041 | outbound to external segment |

## Deployment options

The Quick start above uses Kubernetes. The **same** lab (same app source, same attacker,
same kill chain) also ships as native VM packagings — no Docker/Kubernetes:

| Target | Where | How to attack it |
|--------|-------|------------------|
| Kubernetes | [`deploy/k8s/`](deploy/k8s/) | `deploy/k8s/sirius.yaml` |
| Linux (Ubuntu VM) | [`deploy/vm/`](deploy/vm/) | `deploy/vm/attacker/run.sh --target http://<bank>` |
| **Windows Server VM** | [`deploy/vm-windows/`](deploy/vm-windows/) | `deploy/vm/attacker/run.sh --target http://<bank> --windows` |

The Windows target ([`deploy/vm-windows/`](deploy/vm-windows/)) exists to showcase an
endpoint/XDR agent detecting the identical kill chain on Windows — the attacker flips to
`cmd.exe`, Windows paths, and a **service-hijack privesc to SYSTEM** (`SiriusBackup`) via
`TARGET_OS=windows`. One Linux attacker box drives either OS.

## Layout

```
services/{web,api,db}   the bank
sirius/                 the AI attacker app (OS-portable: TARGET_OS=linux|windows)
deploy/k8s/             Kubernetes manifests (kustomize)
deploy/vm/              native Ubuntu-VM port (bank + Linux attacker)
deploy/vm-windows/      native Windows Server port (bank; driven by the Linux attacker)
scripts/                build / deploy / reset / kind helpers
docs/                   kill-chain, demo-runbook
```

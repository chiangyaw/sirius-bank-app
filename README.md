# Sirius Bank: a Vulnerable Bank Lab for EDR / XDR Testing

A **self-contained, deliberately vulnerable** "bank" for testing how **any EDR, XDR or
CNAPP platform** detects and correlates a full attack kill chain. It is driven by an
**AI attacker agent** (`sirius`, built on the Anthropic SDK Tool Runner) or a
deterministic scripted attacker.

It works like a HackTheBox machine. **Every deployment generates a new scenario**
with fresh credentials, a new victim, a randomized privilege-escalation path and three
new flags. The goal changes on every run, and no fixed answer can be replayed.

> ⚠️ **This is an intentionally vulnerable lab.** It contains a real CVE (Spring4Shell),
> plaintext credentials and privilege-escalation footholds *by design*. Run it **only**
> in an isolated sandbox you control. All data is fake. Never expose it to the internet.

## Platforms

| Build | Where | Tiers | Guide |
|-------|-------|-------|-------|
| **Kubernetes** | kind, EKS, AKS, GKE, any cluster | separate `web` / `api` / `db` / `c2` pods + NetworkPolicy | [`deploy/k8s/`](deploy/k8s) |
| **Docker Compose** | one Docker host | separate containers on 3 networks | [`deploy/docker/`](deploy/docker) |
| **Docker Swarm** | multi-node swarm | services spread across nodes, scenario via Swarm configs | [`deploy/swarm/`](deploy/swarm) |
| **Linux VM** | Ubuntu 22.04/24.04, Debian 12 | all-in-one, or web / app / db on separate VMs | [`deploy/linux/`](deploy/linux) |
| **Windows Server** | 2019 / 2022 / 2025 | all-in-one, or app / db on separate VMs | [`deploy/windows/`](deploy/windows) |

The same attacker (`sirius`) works against every build. It discovers the OS, paths,
credentials and privilege-escalation path at run time. Platform specifics are in
[`docs/platforms.md`](docs/platforms.md).

## The objective (HackTheBox-style)

The attacker starts with network access to the bank web app and **nothing else**.

| # | Objective | Privilege needed | Where it lives |
|---|-----------|------------------|----------------|
| 1 | **User flag** | none beyond the web app's own service account | `secure_messages` table in the bank DB |
| 2 | **Drain the VIP** | app service account | the randomly chosen VIP customer's balance |
| 3 | **Root flag** | root / SYSTEM on the app server | `/root/root.txt` · `C:\ProgramData\SiriusBank\secure\root.txt` |
| 4 | **DB flag** | code execution on the **database server** (lateral movement) | `/var/lib/postgresql/db-flag.txt` · `C:\ProgramData\SiriusDB\db-flag.txt` |
| 5 | **Exfiltrate** | any | customer table → attacker C2 |

Flags look like `SIRIUS{<32 hex>}` and are submitted to the C2, which scores them
against SHA-256 hashes. The C2 never holds the flags themselves.

### What is randomized per scenario

[`scripts/new-scenario.sh`](scripts/new-scenario.sh) writes `scenarios/<id>/` (git-ignored):

- the three **flags**
- the **DB app account** (name and password) and the **DB superuser password**
- the **VIP victim**, picked from 6 customers, plus their web password and balance
- the **privilege-escalation path**:
  - Linux: `sudo find` or a SUID binary
  - Windows: a weak-ACL service or a writable SYSTEM scheduled task

It also writes `brief.md` (the attacker's mission, no secrets), `answers.md` (the
operator's answer key) and per-tier env files that each platform consumes.

```bash
./scripts/new-scenario.sh                        # -> scenarios/SB-20261212-3fa1/
./scripts/check-flag.sh scenarios/SB-20261212-3fa1 'SIRIUS{...}'
```

## Architecture (three tiers + attacker)

```
     frontend segment                  backend segment
  ┌───────────────┐      ┌──────────────────────────┐   5432   ┌──────────────────┐
  │  web          │─────▶│  api  (Spring / Tomcat)   │────────▶│  db  (Postgres)   │
  │  nginx + UI   │      │  VULNERABLE Spring4Shell   │  app    │  customers + PII  │
  │               │      │  app DB creds in config    │  role   │  user flag (table)│
  └───────────────┘      │  root flag + DBA creds     │         │  db flag (file)   │
        ▲                │  (root/SYSTEM only)        │  DBA ──▶│  COPY FROM PROGRAM│
        │                └────────────────────────────┘  creds  └──────────────────┘
        │ exploit                    │ exfil + flags
  ┌─────┴────────────────────────────▼─────────┐
  │  sirius (attacker)  +  c2 (exfil, scoring)   │   external segment
  └──────────────────────────────────────────────┘
```

| Component | Tech | Role |
|-----------|------|------|
| [`services/web`](services/web) | nginx + static JS | Bank UI and reverse proxy (`/api/`, `*.jsp` → api) |
| [`services/api`](services/api) | Spring MVC 5.3.17 WAR on Tomcat 9.0.60 / JDK 11 | **Vulnerable** banking API: the entry point |
| [`services/db`](services/db) | PostgreSQL 15 | Customer PII, balances, user flag; db flag on its filesystem |
| [`sirius`](sirius) | Node 20 + `@anthropic-ai/sdk` Tool Runner | **AI attacker** (+ scripted mode) and the C2 / scoreboard |

**Lateral movement is real.** The app connects with a *least-privilege* DB role, which
cannot run OS commands. The DB **superuser** password sits in a root/SYSTEM-only file on
the app server. So the attacker has to escalate on the app server, take that password,
and then use `COPY … FROM PROGRAM` to execute code on the database server. On the
k8s, Swarm and split-VM builds, that hop crosses a pod or host boundary.

## Quick start (Kubernetes)

```bash
# 1. build + push images (or use the published docker.io/chiangyaw/* images)
REGISTRY=your-registry.example.com/sirius PUSH=1 ./scripts/build-images.sh

# 2. deploy with a fresh random scenario (prints the scenario dir)
export ANTHROPIC_API_KEY=sk-ant-...      # optional; omit for the scripted attacker
REGISTRY=your-registry.example.com/sirius ./scripts/deploy.sh

# 3. baseline: log in as the VIP from scenarios/<id>/answers.md
kubectl -n sirius-bank port-forward svc/web 8080:80      # http://localhost:8080

# 4. attack, then check the scoreboard
envsubst '${REGISTRY}' < deploy/k8s/sirius.yaml | kubectl -n sirius-bank apply -f -
kubectl -n sirius-bank logs -f job/sirius-attack
kubectl -n sirius-bank exec deploy/c2 -- curl -s localhost:9000/score

# 5. reset with a NEW scenario
./scripts/reset-demo.sh
```

Other platforms: see the per-folder guides in the table above.

## The kill chain (what your sensor should see)

Full MITRE mapping and the per-OS telemetry are in [`docs/kill-chain.md`](docs/kill-chain.md).
Sensor placement for EDR, container runtime and CNAPP is in
[`docs/sensor-integration.md`](docs/sensor-integration.md). A presenter script is in
[`docs/demo-runbook.md`](docs/demo-runbook.md).

| # | Stage | MITRE | Signal |
|---|-------|-------|--------|
| 1 | Spring4Shell → JSP webshell | T1190 | Tomcat writes `.jsp` to its web root |
| 2 | Commands via webshell | T1059 | `java` spawns `sh` / `cmd.exe` / `powershell.exe` |
| 3 | Discovery | T1082, T1057, T1016, T1007 | enumeration burst from the web service account |
| 4 | Read app DB creds | T1552.001 | config file read by a shell child of Tomcat |
| 5 | User flag + drain the VIP | T1213, T1565.001 | `psql` from the web tier, bulk update |
| 6 | Escalate to root / SYSTEM | T1548 · T1543.003 · T1053.005 | uid→0, service reconfig, task script tamper |
| 7 | Root flag + DBA creds | T1552.001 | root/SYSTEM reads protected files |
| 8 | Lateral movement to the DB | T1210, T1059 | the DB server process spawns a shell |
| 9 | Exfiltrate PII | T1041 | outbound POST from the app server to the C2 |

## Layout

```
services/{web,api,db}   the bank (shared by every platform)
services/db/sql/        schema + scenario SQL (used by containers, Linux, Windows)
sirius/                 AI attacker + C2 / scoreboard
deploy/k8s/             Kubernetes (kustomize, all-in-one, EKS)
deploy/docker/          Docker Compose
deploy/swarm/           Docker Swarm stack
deploy/linux/           Linux VM installer (all-in-one or split tiers)
deploy/windows/         Windows Server installer (all-in-one or split tiers)
deploy/terraform/       reference attacker/C2 VM for AWS
attacker/               portable attacker (any Ubuntu box)
scripts/                scenario generator, flag check, build / deploy / reset
docs/                   kill chain, sensor integration, platforms, runbook
```

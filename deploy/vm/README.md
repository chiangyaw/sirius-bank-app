# VM deployment — Sirius Bank, non-containerized

Run the **exact same** deliberately-vulnerable lab as [`deploy/k8s/`](../k8s/), but
**natively on Ubuntu VMs with no Docker/Kubernetes anywhere**. Same app source
([`services/`](../../services/)), same AI attacker ([`sirius/`](../../sirius/)), same
kill chain and detection signals — only the packaging differs.

> ⚠️ **Intentionally vulnerable lab.** Real CVE (Spring4Shell), hardcoded creds,
> privesc footholds *by design*, fake data. Run only on isolated VMs you control.
> Never expose to the internet.

## Topology (two VMs)

```
   ATTACKER VM                         BANK VM  (all native, no containers)
  ┌─────────────────┐   exploit :80   ┌──────────────────────────────────┐
  │ sirius attacker │ ───────────────▶│ nginx  ─▶ Tomcat 9.0.60 (ROOT.war)│
  │ + C2 (Node)     │                 │           Spring4Shell-vulnerable  │
  │ listens :9000   │◀─── PII exfil ──│ Postgres 15 (customers, Susan $5k) │
  └─────────────────┘     :9000       └──────────────────────────────────┘
```

- **Bank VM**: Postgres 15 + standalone Tomcat 9.0.60 / JDK 11 (`ROOT.war`, run as the
  unprivileged `tomcat` user) + nginx. Privesc footholds planted: passwordless `sudo` for
  `tomcat` and a SUID-root `/usr/local/bin/backup`.
- **Attacker VM**: the `sirius` attacker + C2 exfil listener, run natively via Node 20.

The PII exfil is a **real cross-host egress** from the bank box to the attacker's C2 —
the clean endpoint-detection story for whatever EDR/runtime sensor runs on the bank VM.

## Prerequisites

- Two **Ubuntu 22.04** VMs with internet access (to fetch packages, Tomcat, Maven deps,
  npm deps, and — in LLM mode — the Anthropic API).
- The repo checked out on **each** VM (`git clone ...`), and `sudo`.
- Network path: attacker → bank `tcp/80`; bank → attacker `tcp/9000`. On AWS that is a
  security-group rule (the same node-SG → VM:9000 rule the
  [terraform template](../terraform/README.md) documents).

## Deploy

### 1. Bank VM

```bash
cd <repo>
sudo deploy/vm/bank/install.sh
# -> builds ROOT.war, provisions Postgres 15, starts Tomcat + nginx, plants footholds
```

Verify: browse `http://<bank-vm-ip>/`, log in `susan` / `Password123!`, see **$5,000.00**.
(`curl -s http://127.0.0.1/api/health` should return healthy.)

### 2. Attacker VM

```bash
cd <repo>
sudo deploy/vm/attacker/install.sh
# -> installs Node 20 + sirius, starts the always-on C2 listener on :9000
```

Verify: `curl -s http://127.0.0.1:9000` → `sirius-c2: online`.

### 3. Fire the kill chain (from the attacker VM)

```bash
# scripted (deterministic, no API key):
sudo deploy/vm/attacker/run.sh --target http://<bank-vm-ip>

# LLM agent mode (the AI reasons over the tools):
ANTHROPIC_API_KEY=sk-ant-... sudo -E deploy/vm/attacker/run.sh --target http://<bank-vm-ip>

# stop the C2 listener when done:
sudo deploy/vm/attacker/run.sh --stop
```

Watch Susan's balance go to **$0.00** in the bank UI; the received customer PII lands in
`/opt/sirius/loot/` on the attacker box (`journalctl -u sirius-c2 -f`).

## Kill chain & detection signals (host-native)

Same stages as the [top-level README](../../README.md) / [docs/kill-chain.md](../../docs/kill-chain.md),
now observable directly on the **host** (not a container runtime):

| # | Stage | What a sensor sees on the bank VM |
|---|-------|-----------------------------------|
| 1 | Spring4Shell → JSP webshell | Tomcat writes `.jsp` under `/usr/local/tomcat/webapps/ROOT/` |
| 2 | Commands via webshell | `tomcat` user spawns `sh` |
| 3 | Read DB creds from config | read of `application.properties` |
| 4 | Drain Susan's account | DB write from the web tier |
| 5 | sudo / SUID → root | uid→0 transition (`sudo` / `/usr/local/bin/backup`) |
| 6 | Dump customer table | bulk DB read via `psql` |
| 7 | Exfiltrate PII to C2 | outbound `curl` to the attacker VM on `:9000` |

## How the VM port works (no app changes)

The application source is used **verbatim** — the port is provisioning + config only:

- **Tomcat lives at `/usr/local/tomcat`** so the paths the attacker hardcodes
  ([`sirius/src/tools.js`](../../sirius/src/tools.js), [`sirius/src/scripted.js`](../../sirius/src/scripted.js))
  line up exactly with the container layout.
- **DB target** is overridden to local Postgres via JVM system properties in
  [`bank/setenv.sh`](bank/setenv.sh) (`-Ddb.url=...127.0.0.1...`); Spring resolves these over
  the WAR's bundled `application.properties`, so no rebuild is needed to repoint the DB.
- **Attacker endpoints** come from env in [`attacker/run.sh`](attacker/run.sh): `TARGET_URL`
  (the bank), `C2_URL` (this box's auto-detected IP:9000), and `DB_HOST=127.0.0.1` (the
  drain/dump `psql` runs on the bank box, where Postgres is local).

## Files

```
bank/
  install.sh            bootstrap the bank VM (idempotent)
  setenv.sh             Tomcat DB-target override (-> 127.0.0.1)
  sirius-tomcat.service systemd unit (Tomcat as user 'tomcat')
  nginx-sirius.conf     UI + proxy (/api and *.jsp -> 127.0.0.1:8080)
attacker/
  install.sh            bootstrap the attacker VM (Node 20 + sirius)
  run.sh                fire the kill chain (native, replaces the docker attack.sh)
  sirius-c2.service     systemd unit (always-on C2 exfil listener :9000)
```

## Not included (yet)

VM creation is manual/script-only by design. To auto-provision the two boxes (AWS +
cloud-init running these installers on boot), the [terraform template](../terraform/) is the
starting point — ask and we can add a two-VM variant.

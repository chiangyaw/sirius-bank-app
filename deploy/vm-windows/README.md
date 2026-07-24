# VM deployment — Sirius Bank on WINDOWS SERVER (non-containerized)

Run the **same** deliberately-vulnerable lab as [`deploy/vm/`](../vm/), but with the
**bank box on Windows Server** — so you can watch an endpoint/XDR agent (e.g. **Cortex
XDR**) detect the *same* kill chain on Windows. Same app source
([`services/`](../../services/)), same AI attacker ([`sirius/`](../../sirius/)); only the
victim OS and its provisioning differ.

> ⚠️ **Intentionally vulnerable lab.** Real CVE (Spring4Shell), hardcoded creds, a privesc
> foothold *by design*, fake data. Run only on an isolated Windows VM you control.
> Never expose to the internet.

## Topology (two VMs)

```
   ATTACKER VM (Linux)                 BANK VM  (Windows Server, all native)
  ┌─────────────────┐   exploit :80   ┌────────────────────────────────────────┐
  │ sirius attacker │ ───────────────▶│ nginx ─▶ Tomcat 9.0.60 (ROOT.war)        │
  │ + C2 (Node)     │                 │          Spring4Shell-vulnerable          │
  │ listens :9000   │◀─── PII exfil ──│          runs as low-priv 'svc_tomcat'    │
  └─────────────────┘     :9000       │ PostgreSQL 15 (customers, Susan $5k)      │
                                      │ SiriusBackup svc (LocalSystem foothold)   │
                                      └────────────────────────────────────────┘
```

- **Bank VM (Windows)**: PostgreSQL 15 + standalone Tomcat 9.0.60 / JDK 11 (`ROOT.war`, run
  as the **unprivileged `svc_tomcat`** account) + nginx (static UI + reverse proxy). Privesc
  foothold planted: the **`SiriusBackup`** LocalSystem service, whose ACL lets `svc_tomcat`
  reconfigure and start it → SYSTEM.
- **Attacker VM (Linux)**: the **existing** [`deploy/vm/attacker`](../vm/attacker/) box,
  unchanged — it drives the Windows target simply by setting `TARGET_OS=windows`.

The PII exfil is a **real cross-host egress** from the Windows bank box to the attacker's
C2 — the clean endpoint-detection story for the sensor running on the Windows VM.

## Why no separate Windows attacker?

The attacker is OS-portable ([`sirius/src/config.js`](../../sirius/src/config.js) `TARGET_OS`).
The one Linux attacker box drives **either** target; against Windows it flips the webshell
interpreter to `cmd.exe`, uses Windows paths, and escalates via the `SiriusBackup` service
hijack instead of `sudo`. See [`sirius/src/profiles/windows.js`](../../sirius/src/profiles/windows.js).

## Prerequisites

- **Bank VM:** Windows Server 2019 or 2022, with internet access (to fetch JDK/Maven,
  Tomcat, PostgreSQL, nginx, nssm, Maven deps), and local Administrator. The repo checked
  out on the box (`git clone ...`).
- **Attacker VM:** an Ubuntu box provisioned per [`deploy/vm/`](../vm/) (`attacker/install.sh`).
- Network path: attacker → bank `tcp/80`; bank → attacker `tcp/9000` (PII exfil). The
  installer opens inbound `80/tcp` on the bank box; you must allow the bank box outbound to
  the attacker's `9000/tcp`.

## Deploy

### 1. Bank VM (Windows) — elevated PowerShell, from the repo root

```powershell
powershell -ExecutionPolicy Bypass -File deploy\vm-windows\bank\install.ps1
```

This builds `ROOT.war`, installs PostgreSQL 15 + Tomcat 9.0.60 (as `svc_tomcat`) + nginx,
plants the `SiriusBackup` foothold, and starts everything. **Idempotent** — safe to re-run.

Verify: browse `http://<bank-vm-ip>/`, log in `susan` / `Password123!`, see **$5,000.00**.
(`curl http://127.0.0.1/api/health` should return healthy.)

### 2. Attacker VM (Linux) — install once

```bash
cd <repo>
sudo deploy/vm/attacker/install.sh    # Node 20 + sirius + always-on C2 :9000
```

### 3. Fire the kill chain at the Windows bank (from the attacker VM)

```bash
# scripted (deterministic, no API key) — note --windows (or TARGET_OS=windows):
sudo deploy/vm/attacker/run.sh --target http://<win-bank-ip> --windows --scripted

# LLM agent mode (the AI reasons over the Windows-native tools):
ANTHROPIC_API_KEY=sk-ant-... sudo -E deploy/vm/attacker/run.sh -t http://<win-bank-ip> --windows

# stop the C2 listener when done:
sudo deploy/vm/attacker/run.sh --stop
```

Watch Susan's balance go to **$0.00** in the bank UI; the received customer PII lands on the
attacker box (`journalctl -u sirius-c2 -f`).

## Kill chain & detection signals (Windows host-native)

Same stages as the [top-level README](../../README.md) / [docs/kill-chain.md](../../docs/kill-chain.md),
now observable on a **Windows endpoint**:

| # | Stage | What a sensor sees on the Windows bank VM |
|---|-------|-------------------------------------------|
| 1 | Spring4Shell → JSP webshell | Tomcat (`svc_tomcat`) writes `.jsp` under `C:\tomcat\webapps\ROOT\` |
| 2 | Commands via webshell | Tomcat spawns `cmd.exe /c ...` (and `powershell -EncodedCommand`) |
| 3 | Read DB creds from config | read of `application.properties` |
| 4 | Drain Susan's account | `psql` DB write from the web tier |
| 5 | Service hijack → SYSTEM | `sc config SiriusBackup binPath=` + `sc start` → LocalSystem process |
| 6 | Dump customer table | bulk DB read via `psql` (as SYSTEM) |
| 7 | Exfiltrate PII to C2 | outbound `curl.exe` to the attacker VM on `:9000` |

The encoded-command PowerShell and the service-control (`sc config`/`sc start`) sequence are
themselves high-signal Windows telemetry — exactly what the XDR agent should correlate.

## How the Windows port works (no app changes)

The application source is used **verbatim** — the port is provisioning + config only:

- **Tomcat lives at `C:\tomcat`** so the paths the attacker hardcodes
  ([`sirius/src/config.js`](../../sirius/src/config.js) `PATHS`) line up exactly.
- **DB target** is overridden to local Postgres via JVM system properties set on the Tomcat
  **service** (prunsrv `++JvmOptions -Ddb.url=…127.0.0.1…`). In Windows service mode prunsrv
  ignores `setenv.bat`, so this replaces the Linux [`setenv.sh`](../vm/bank/setenv.sh); no WAR
  rebuild is needed to repoint the DB.
- **Privesc foothold** is the `SiriusBackup` LocalSystem service with a deliberately weak DACL
  (analog of the Linux passwordless-`sudo` + SUID-`backup` footholds).
- **Attacker endpoints** come from env in [`attacker/run.sh`](../vm/attacker/run.sh):
  `TARGET_URL`, `C2_URL`, `TARGET_OS=windows`, and `DB_HOST=127.0.0.1` (the drain/dump `psql`
  runs on the bank box, where Postgres is local).

## Files

```
bank/
  install.ps1          bootstrap the Windows bank VM (idempotent, PowerShell 5.1)
  nginx-sirius.conf    full Windows nginx.conf (UI + proxy /api and *.jsp -> 127.0.0.1:8080)
```

Tunables are env-overridable (see the `param(...)` block in `install.ps1`): component
versions, `CATALINA_HOME`, DB name/user/password, and the service-account password.

## Not included (yet)

VM creation is manual/script-only by design. Auto-provisioning the Windows box (e.g. an AWS
Windows AMI running `install.ps1` via `<powershell>` user-data) mirrors the Linux
[terraform template](../terraform/) — ask and we can add a Windows variant.

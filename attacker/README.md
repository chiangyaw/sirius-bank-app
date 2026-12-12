# Portable attacker — `attack.sh`

Drop [`attack.sh`](attack.sh) onto **any Ubuntu box** and run it to showcase the
full Sirius Bank kill chain from an *external* host. The box becomes both the
**attacker** and the **off-cluster C2 / exfil listener**, so the stolen data is a
real egress **out of the cluster** to this machine. That is exactly what your EDR / runtime sensor should flag.
It works against every build (k8s, Docker, Swarm, Linux VM, Windows Server).

> **Sandbox / demo only.** Run this solely against the lab bank you control.

## What it does

Runs the published `chiangyaw/sirius` image in two roles on this box:

1. `sirius … c2` — a long-lived exfil listener on `:9000` (the C2).
2. `sirius … attack` — the attacker, pointed at your bank endpoint, driving:
   recon → **Spring4Shell (CVE-2022-22965)** → webshell RCE → discovery → app DB
   creds → **user flag** → **drain the VIP** → **privesc** → **root flag** + DBA creds →
   **lateral move to the DB server** → **db flag** → **exfil to C2**.

The exfil `curl` executes on the compromised **api pod** and connects back to
this box — a genuine cross-boundary egress.

## Requirements

- Ubuntu (or any `apt`/`systemd` Linux) with outbound internet (to pull the image).
  The script installs Docker automatically if it's missing.
- **Network:** the cluster nodes must be able to reach this box on the C2 port
  (default `9000`). On AWS that's a security-group rule allowing the EKS node SG
  inbound to this instance on `9000/tcp`.
- The bank's web endpoint must be reachable **from this box** (public or internal
  NLB DNS) — you pass it as `--target`.

## Usage

```bash
# Deterministic scripted attacker (no API key needed). Pass the scenario's
# c2.env so the C2 can score the flags:
sudo ./attack.sh --target http://<bank-web-endpoint> --c2-env scenarios/<id>/c2.env

# Live LLM-driven agent (genuine Claude reasoning through each step):
TARGET_URL=http://<bank-web-endpoint> \
ANTHROPIC_API_KEY=sk-ant-... SIRIUS_MODEL=claude-opus-4-8 \
sudo -E ./attack.sh

# Tear down the local C2 container when finished:
./attack.sh --stop
```

### Options / environment

| Flag | Env | Default | Meaning |
|------|-----|---------|---------|
| `--target`, `-t` | `TARGET_URL` | — (required) | Bank web endpoint |
| `--c2-host` | `C2_HOST` | auto-detected | IP the api pod calls back to |
| `--c2-port` | `C2_PORT` | `9000` | C2 listen port |
| `--image` | `IMAGE` | `docker.io/chiangyaw/sirius:latest` | Attacker/C2 image |
| `--c2-env` | `C2_ENV` | — | Scenario `c2.env` (flag hashes) for scoring |
| `--scripted` | — | off | Force the deterministic attacker |
| `--stop` | — | — | Stop/remove the local C2 and exit |

`C2_HOST` defaults to this box's default-route source IP. If the cluster reaches
you on a different address (NAT, secondary interface), set it explicitly.

## Verifying success

The script prints each labelled kill-chain stage, then the C2 log and the
scoreboard. A full run shows:

- `webshell … os=linux|windows user=…`
- the VIP balance dropping to `$0.00`
- `[C2] FLAG CAPTURED user`, `root`, `db`
- `[C2] EXFIL RECEIVED` followed by the `customers` dump

## Reset between runs

Reset means deploying a **new scenario**, so the next run has a new goal:

- Kubernetes: `./scripts/reset-demo.sh`
- other builds: see [`docs/platforms.md`](../docs/platforms.md)

Then re-run `attack.sh` with the new scenario's `c2.env`.

## Provisioning the box

This script is provisioning-agnostic — it runs on any Ubuntu. For a ready-to-use
reference that stands up a suitable VM in the cluster's VPC (SSM access, the
`9000` security-group rule), see [`deploy/terraform/`](../deploy/terraform/).
Real/production provisioning is expected to live in your separate Terraform-agent
app; that folder is a template.

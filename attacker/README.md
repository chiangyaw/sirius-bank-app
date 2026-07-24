# Portable attacker — `attack.sh`

Drop [`attack.sh`](attack.sh) onto **any Ubuntu box** and run it to showcase the
full Sirius Bank kill chain from an *external* host. The box becomes both the
**attacker** and the **off-cluster C2 / exfil listener**, so the stolen data is a
real egress **out of the cluster** to this machine — exactly what a cloud /
K8s runtime security tool should flag.

> **Sandbox / demo only.** Run this solely against the lab bank you control.

## What it does

Runs the published `chiangyaw/sirius` image in two roles on this box:

1. `sirius … c2` — a long-lived exfil listener on `:9000` (the C2).
2. `sirius … attack` — the attacker, pointed at your bank endpoint, driving:
   recon → **Spring4Shell (CVE-2022-22965)** → JSP webshell RCE → read DB creds →
   **drain the victim** → **privesc to root** → dump customer PII → **exfil to C2**.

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
# Deterministic scripted attacker (no API key needed):
sudo ./attack.sh --target http://<bank-web-endpoint>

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
| `--scripted` | — | off | Force the deterministic attacker |
| `--stop` | — | — | Stop/remove the local C2 and exit |

`C2_HOST` defaults to this box's default-route source IP. If the cluster reaches
you on a different address (NAT, secondary interface), set it explicitly.

## Verifying success

The script prints each labelled kill-chain stage, then tails the C2 log. A
successful run shows:

- `webshell live at …/shell.jsp (running as uid=999(tomcat))`
- the victim balance dropping to `$0.00`
- `sudo id` → `uid=0(root)`
- **`[C2] EXFIL RECEIVED`** followed by the `customers` dump (usernames,
  passwords, SSNs, emails, balances).

## Reset between runs

The attack drops a webshell and drains the victim on the target. To reset the
bank for another run (from a machine with cluster access):

```bash
kubectl -n sirius-bank rollout restart deploy/api      # wipes the webshell foothold
# restore the victim balance:
kubectl -n sirius-bank exec deploy/db -- \
  psql -U bankapp -d siriusbank -c \
  "UPDATE customers SET balance=5000.00 WHERE username='susan'"
```

Then re-run `attack.sh`. (See [`scripts/reset-demo.sh`](../scripts/reset-demo.sh)
for the in-cluster equivalent.)

## Provisioning the box

This script is provisioning-agnostic — it runs on any Ubuntu. For a ready-to-use
reference that stands up a suitable VM in the cluster's VPC (SSM access, the
`9000` security-group rule), see [`deploy/terraform/`](../deploy/terraform/).
Real/production provisioning is expected to live in your separate Terraform-agent
app; that folder is a template.

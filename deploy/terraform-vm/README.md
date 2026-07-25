# Terraform — self-contained native-VM lab (Linux + Windows)

Stands up an **isolated VPC** with three EC2 boxes that provision themselves from
this repo on first boot, so you can validate the whole lab end-to-end:

| Box | AMI | Runs | Purpose |
|-----|-----|------|---------|
| `attacker` | Ubuntu 22.04 | [`deploy/vm/attacker`](../vm/attacker/) | sirius attacker + C2 (:9000) |
| `linux-bank` | Ubuntu 22.04 | [`deploy/vm/bank`](../vm/bank/) | Linux target (regression) |
| `windows-bank` | Windows Server 2022 | [`deploy/vm-windows/bank`](../vm-windows/bank/) | Windows target (E2E) |

Unlike [`deploy/terraform/`](../terraform/) (which attaches to an existing EKS
cluster), this module is **fully self-contained** — its own VPC, subnet, IGW, and
security groups. Access is via **SSM Session Manager** (no SSH, no key pairs, and
**no inbound from the internet** — the SGs only admit attacker⇄bank traffic).

> `terraform apply` creates **real, billed** resources. `terraform destroy` when
> done. DEMO ONLY — intentionally vulnerable; never expose to the internet.

## Prerequisites

- Terraform ≥ 1.3, valid AWS creds (`aws sso login --profile <p>`), and the AWS
  **SSM Session Manager plugin** for the `start-session` shells.
- The `repo_branch` must be **pushed** to `repo_url` (the boxes clone/download it).

## Usage

```bash
cd deploy/terraform-vm
terraform init
terraform apply                       # region defaults to ap-southeast-1

# The Windows box takes ~10-20 min to self-provision (downloads JDK/PG/Tomcat/
# nginx + builds the WAR). Watch for its readiness marker before attacking it.
```

### Drive the attack (over SSM, from the attacker box)

```bash
# open a shell on the attacker box
eval "$(terraform output -raw ssm_attacker)"

# in that shell — Linux regression:
sudo deploy/vm/attacker/run.sh --target http://<linux_bank_private_ip> --scripted

# Windows E2E:
sudo deploy/vm/attacker/run.sh --target http://<windows_bank_private_ip> --windows --scripted
```

`terraform output attack_linux` / `attack_windows` print these commands with the
IPs already filled in. The attacker auto-detects its own private IP for the C2
callback. For LLM mode, export `ANTHROPIC_API_KEY` and drop `--scripted`.

### Check provisioning progress

```bash
# Linux boxes:   /var/log/cloud-init-output.log  (marker: /opt/sirius-src/.bootstrap-done)
# Windows box:   C:\sirius-install.log           (marker: C:\sirius-bootstrap-done)
```

## Useful variables

| Variable | Default | Purpose |
|----------|---------|---------|
| `region` | `ap-southeast-1` | AWS region |
| `repo_branch` | `feat/vm-native-deploy` | Branch the boxes pull |
| `provision_linux_bank` | `true` | Create the Linux bank |
| `provision_windows_bank` | `true` | Create the Windows bank |
| `windows_bank_instance_type` | `t3.large` | Windows box size |
| `windows_root_volume_gb` | `60` | Windows root disk |

Example — Windows only: `terraform apply -var=provision_linux_bank=false`.

## Teardown

```bash
terraform destroy
```

## Caveats

- **SSM readiness:** boxes need a minute to register in SSM and the Windows box
  much longer to finish `install.ps1`. If `start-session` can't find a target,
  check `aws ssm describe-instance-information`.
- **Public IPs, no inbound:** instances get public IPs (for SSM + downloads) but
  the SGs open **no** ports to `0.0.0.0/0` — only attacker⇄bank. Still, treat the
  whole VPC as throwaway and destroy it after the demo.
- **Version pins in `install.ps1`:** the Windows installer downloads pinned
  component builds (EDB Postgres, nginx, nssm). If a URL 404s, bump the matching
  `param` default (overridable via env in the installer).

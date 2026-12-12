# Terraform template — attacker/C2 VM

A **reference template** that stands up one Ubuntu box in the EKS cluster's VPC to
run the portable attacker ([`attacker/attack.sh`](../../attacker/attack.sh)). It
hosts the off-cluster C2 and fires the kill chain at the bank.

> This is a **template for testing**. Real/production provisioning is expected to
> live in your separate Terraform-agent app. The value here is that it documents
> the exact VPC placement and the one security-group rule the exfil path needs
> (EKS node SG → VM on the C2 port).

## What it creates

- **1× Ubuntu 22.04 EC2** (`t3.small` by default) in the cluster's VPC, **no
  public IP**. Reached via **SSM Session Manager**.
- **IAM role + instance profile** with `AmazonSSMManagedInstanceCore`.
- **Security group**: inbound `9000/tcp` (the C2 port) **from the EKS node
  security group** — the exfil path — and all egress.
- **user-data** that installs Docker, drops `attack.sh` at `/opt/sirius/attack.sh`,
  and pre-pulls the sirius image. It does **not** auto-fire the attack.

Everything is discovered from the cluster name via data sources — no hardcoded
VPC/subnet/SG IDs.

## Usage

```bash
# 1. Refresh AWS creds first (this template uses your current AWS session).
aws sso login --profile <your-profile>

# 2. Provision.
cd deploy/terraform
terraform init
terraform apply -var=cluster_name=sirius-demo    # region defaults to ap-southeast-1

# 3. Open a shell on the box (no SSH keys).
eval "$(terraform output -raw ssm_start_session)"

# 4. On the box, fire the kill chain at your bank endpoint.
sudo /opt/sirius/attack.sh --target http://<bank-web-endpoint> --c2-env /path/to/c2.env
```

Copy the scenario's `c2.env` to the box first if you want flags scored. It holds
hashes only, so it is safe to put on the attacker host.

Tear down with `terraform destroy`.

## Variables

| Variable | Default | Purpose |
|----------|---------|---------|
| `region` | `ap-southeast-1` | AWS region of the cluster |
| `cluster_name` | `sirius-demo` | EKS cluster to discover VPC/subnets/node-SG from |
| `instance_type` | `t3.small` | VM size |
| `subnet_id` | `""` (first cluster subnet) | Where to place the VM — prefer a **private** subnet |
| `c2_port` | `9000` | C2 listen port (must match `attack.sh --c2-port`) |
| `image` | `docker.io/chiangyaw/sirius:latest` | Image to pre-pull |
| `name_prefix` | `sirius-attacker` | Resource name prefix |

## Notes / caveats

- **Private subnet + SSM** needs outbound reachability to the SSM endpoints —
  a NAT gateway (typical) or SSM/EC2Messages VPC endpoints. If the box never
  appears in `aws ssm describe-instance-information`, that's the usual cause.
- **Reaching the bank:** the VM must be able to reach the bank's web endpoint. If
  the `web` Service is an internal NLB, the VM (in-VPC) resolves it privately; if
  it's public, the VM reaches it over the internet via NAT.
- `terraform apply` creates **real, billed AWS resources**. Destroy when done.
- `subnet_id` defaults to the first subnet EKS reports, which may be public —
  set it explicitly to a private subnet for a faithful assumed-breach setup.

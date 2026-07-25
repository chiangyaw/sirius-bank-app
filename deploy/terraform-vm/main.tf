# =============================================================================
# Sirius Bank — self-contained native-VM lab (attacker + Linux bank + Windows bank)
# =============================================================================
# Stands up an ISOLATED VPC with:
#   * 1x Ubuntu attacker/C2 box   (deploy/vm/attacker)
#   * 1x Ubuntu bank box          (deploy/vm/bank)          — Linux regression
#   * 1x Windows Server bank box  (deploy/vm-windows/bank)  — Windows E2E
#
# No EKS, no Docker. Each box pulls the repo (var.repo_branch) and runs its native
# installer from user-data. Access is via SSM Session Manager (no SSH, no inbound
# from the internet — the security groups only admit attacker<->bank traffic).
#
#   terraform init && terraform apply
#   # then drive the attack over SSM (see outputs / README).
#
# `terraform apply` creates REAL, BILLED resources. `terraform destroy` when done.
# DEMO ONLY — intentionally vulnerable; never expose to the internet.
# =============================================================================

locals {
  common_tags = merge({ Project = "sirius-bank", Lab = "native-vm", ManagedBy = "terraform" }, var.tags)
}

# ---- AMIs (latest, via public SSM parameters) -------------------------------
data "aws_ssm_parameter" "ubuntu" {
  name = "/aws/service/canonical/ubuntu/server/22.04/stable/current/amd64/hvm/ebs-gp2/ami-id"
}

data "aws_ssm_parameter" "windows" {
  name = "/aws/service/ami-windows-latest/Windows_Server-2022-English-Full-Base"
}

# ---- Network: a small self-contained VPC ------------------------------------
resource "aws_vpc" "lab" {
  cidr_block           = var.vpc_cidr
  enable_dns_support   = true
  enable_dns_hostnames = true
  tags                 = merge(local.common_tags, { Name = "${var.name_prefix}-vpc" })
}

resource "aws_internet_gateway" "lab" {
  vpc_id = aws_vpc.lab.id
  tags   = merge(local.common_tags, { Name = "${var.name_prefix}-igw" })
}

data "aws_availability_zones" "available" {
  state = "available"
}

resource "aws_subnet" "public" {
  vpc_id                  = aws_vpc.lab.id
  cidr_block              = cidrsubnet(var.vpc_cidr, 8, 1)
  availability_zone       = data.aws_availability_zones.available.names[0]
  map_public_ip_on_launch = true # public IP for SSM + package/repo downloads (no inbound from internet)
  tags                    = merge(local.common_tags, { Name = "${var.name_prefix}-public" })
}

resource "aws_route_table" "public" {
  vpc_id = aws_vpc.lab.id
  route {
    cidr_block = "0.0.0.0/0"
    gateway_id = aws_internet_gateway.lab.id
  }
  tags = merge(local.common_tags, { Name = "${var.name_prefix}-rt" })
}

resource "aws_route_table_association" "public" {
  subnet_id      = aws_subnet.public.id
  route_table_id = aws_route_table.public.id
}

# ---- IAM: SSM-managed instances (no SSH keys) -------------------------------
data "aws_iam_policy_document" "assume" {
  statement {
    actions = ["sts:AssumeRole"]
    principals {
      type        = "Service"
      identifiers = ["ec2.amazonaws.com"]
    }
  }
}

resource "aws_iam_role" "vm" {
  name               = "${var.name_prefix}-ssm"
  assume_role_policy = data.aws_iam_policy_document.assume.json
  tags               = local.common_tags
}

resource "aws_iam_role_policy_attachment" "ssm" {
  role       = aws_iam_role.vm.name
  policy_arn = "arn:aws:iam::aws:policy/AmazonSSMManagedInstanceCore"
}

resource "aws_iam_instance_profile" "vm" {
  name = "${var.name_prefix}-ssm"
  role = aws_iam_role.vm.name
  tags = local.common_tags
}

# ---- Security groups ---------------------------------------------------------
# Attacker: inbound C2 from anywhere in the VPC (the banks exfil here); all egress.
resource "aws_security_group" "attacker" {
  name        = "${var.name_prefix}-attacker-sg"
  description = "Sirius attacker/C2: inbound C2 from the VPC; all egress."
  vpc_id      = aws_vpc.lab.id
  tags        = merge(local.common_tags, { Name = "${var.name_prefix}-attacker-sg" })
}

resource "aws_security_group_rule" "attacker_c2_in" {
  type              = "ingress"
  description       = "C2/exfil from the bank boxes (in-VPC)"
  from_port         = var.c2_port
  to_port           = var.c2_port
  protocol          = "tcp"
  cidr_blocks       = [var.vpc_cidr]
  security_group_id = aws_security_group.attacker.id
}

resource "aws_security_group_rule" "attacker_egress" {
  type              = "egress"
  description       = "All egress (repo/pkg pulls, reach the banks, Anthropic API)"
  from_port         = 0
  to_port           = 0
  protocol          = "-1"
  cidr_blocks       = ["0.0.0.0/0"]
  security_group_id = aws_security_group.attacker.id
}

# Banks (shared SG): inbound :80 from the attacker only; all egress (exfil + pkgs).
resource "aws_security_group" "bank" {
  name        = "${var.name_prefix}-bank-sg"
  description = "Sirius bank boxes: inbound :80 from the attacker; all egress."
  vpc_id      = aws_vpc.lab.id
  tags        = merge(local.common_tags, { Name = "${var.name_prefix}-bank-sg" })
}

resource "aws_security_group_rule" "bank_http_in" {
  type                     = "ingress"
  description              = "Exploit/UI HTTP from the attacker box"
  from_port                = 80
  to_port                  = 80
  protocol                 = "tcp"
  security_group_id        = aws_security_group.bank.id
  source_security_group_id = aws_security_group.attacker.id
}

resource "aws_security_group_rule" "bank_egress" {
  type              = "egress"
  description       = "All egress (repo/pkg pulls, PII exfil to the attacker C2)"
  from_port         = 0
  to_port           = 0
  protocol          = "-1"
  cidr_blocks       = ["0.0.0.0/0"]
  security_group_id = aws_security_group.bank.id
}

# ---- Instances ---------------------------------------------------------------
# Attacker/C2 (Ubuntu). user-data clones the repo and runs the native installer;
# the C2 listener comes up on :9000. The attack itself is fired on demand via SSM.
resource "aws_instance" "attacker" {
  ami                    = data.aws_ssm_parameter.ubuntu.value
  instance_type          = var.attacker_instance_type
  subnet_id              = aws_subnet.public.id
  vpc_security_group_ids = [aws_security_group.attacker.id]
  iam_instance_profile   = aws_iam_instance_profile.vm.name

  user_data = templatefile("${path.module}/templates/attacker.sh.tftpl", {
    repo_url    = var.repo_url
    repo_branch = var.repo_branch
  })

  metadata_options {
    http_tokens   = "required" # IMDSv2 only
    http_endpoint = "enabled"
  }
  tags = merge(local.common_tags, { Name = "${var.name_prefix}-attacker", Role = "attacker-c2" })
}

# Linux bank (Ubuntu). user-data clones the repo and runs deploy/vm/bank/install.sh.
resource "aws_instance" "linux_bank" {
  count                  = var.provision_linux_bank ? 1 : 0
  ami                    = data.aws_ssm_parameter.ubuntu.value
  instance_type          = var.linux_bank_instance_type
  subnet_id              = aws_subnet.public.id
  vpc_security_group_ids = [aws_security_group.bank.id]
  iam_instance_profile   = aws_iam_instance_profile.vm.name

  user_data = templatefile("${path.module}/templates/linux-bank.sh.tftpl", {
    repo_url    = var.repo_url
    repo_branch = var.repo_branch
  })

  metadata_options {
    http_tokens   = "required"
    http_endpoint = "enabled"
  }
  root_block_device {
    volume_size = 20
    volume_type = "gp3"
  }
  tags = merge(local.common_tags, { Name = "${var.name_prefix}-linux-bank", Role = "bank-linux" })
}

# Windows bank (Windows Server 2022). user-data (<powershell>) downloads the repo
# zip (no git needed) and runs deploy/vm-windows/bank/install.ps1.
resource "aws_instance" "windows_bank" {
  count                  = var.provision_windows_bank ? 1 : 0
  ami                    = data.aws_ssm_parameter.windows.value
  instance_type          = var.windows_bank_instance_type
  subnet_id              = aws_subnet.public.id
  vpc_security_group_ids = [aws_security_group.bank.id]
  iam_instance_profile   = aws_iam_instance_profile.vm.name

  user_data = templatefile("${path.module}/templates/windows-bank.ps1.tftpl", {
    repo_url    = var.repo_url
    repo_branch = var.repo_branch
  })

  metadata_options {
    http_tokens   = "required"
    http_endpoint = "enabled"
  }
  root_block_device {
    volume_size = var.windows_root_volume_gb
    volume_type = "gp3"
  }
  tags = merge(local.common_tags, { Name = "${var.name_prefix}-windows-bank", Role = "bank-windows" })
}

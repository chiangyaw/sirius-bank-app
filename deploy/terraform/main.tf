# =============================================================================
# Sirius Bank — attacker/C2 VM (REFERENCE TEMPLATE for testing)
# =============================================================================
# Stands up one Ubuntu box in the EKS cluster's VPC that runs the portable
# attacker (../../attacker/attack.sh): it hosts the off-cluster C2 and fires the
# kill chain at the bank. Access is via SSM Session Manager (no SSH, no public IP).
#
# This is a TEMPLATE. Production provisioning is expected to live in your separate
# Terraform-agent app; here it documents the exact VPC placement + security-group
# rule (node SG -> VM:9000) that the exfil path needs.
#
#   terraform init && terraform apply -var=cluster_name=sirius-demo
#   # then, from the VM (via SSM):  sudo /opt/sirius/attack.sh --target http://<bank>
# =============================================================================

data "aws_eks_cluster" "this" {
  name = var.cluster_name
}

# Latest Canonical Ubuntu 22.04 (amd64) AMI, via the public SSM parameter.
data "aws_ssm_parameter" "ubuntu" {
  name = "/aws/service/canonical/ubuntu/server/22.04/stable/current/amd64/hvm/ebs-gp2/ami-id"
}

locals {
  vpc_id     = data.aws_eks_cluster.this.vpc_config[0].vpc_id
  subnet_ids = data.aws_eks_cluster.this.vpc_config[0].subnet_ids
  # Managed EKS nodes attach the cluster security group to their ENIs; allow it
  # inbound to the VM so the compromised api pod's exfil curl can reach the C2.
  node_sg_id  = data.aws_eks_cluster.this.vpc_config[0].cluster_security_group_id
  subnet_id   = var.subnet_id != "" ? var.subnet_id : tolist(local.subnet_ids)[0]
  attack_b64  = base64encode(file("${path.module}/../../attacker/attack.sh"))
  common_tags = merge({ Project = "sirius-bank", Role = "attacker-c2", ManagedBy = "terraform" }, var.tags)
}

# ---- IAM: SSM-managed instance (no SSH keys) --------------------------------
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

# ---- Security group ----------------------------------------------------------
resource "aws_security_group" "vm" {
  name        = "${var.name_prefix}-sg"
  description = "Sirius attacker/C2 box: inbound C2 from EKS nodes; all egress."
  vpc_id      = local.vpc_id
  tags        = local.common_tags
}

# The exfil path: the compromised api pod -> this VM's C2 listener. Pods egress
# via the node's ENI security group (a managed-node-group SG that the EKS data
# source doesn't expose), so allow the C2 port from the whole VPC CIDR — the
# reliable way to admit in-cluster pod traffic. (cluster_security_group_id alone
# is NOT the pod's source SG.)
data "aws_vpc" "this" {
  id = local.vpc_id
}

resource "aws_security_group_rule" "c2_from_vpc" {
  type              = "ingress"
  description       = "C2/exfil from anywhere in the VPC (api pod egresses via node ENI)"
  from_port         = var.c2_port
  to_port           = var.c2_port
  protocol          = "tcp"
  cidr_blocks       = [data.aws_vpc.this.cidr_block]
  security_group_id = aws_security_group.vm.id
}

# Also admit the EKS cluster security group explicitly (belt-and-suspenders).
resource "aws_security_group_rule" "c2_from_nodes" {
  type                     = "ingress"
  description              = "C2/exfil from EKS cluster security group"
  from_port                = var.c2_port
  to_port                  = var.c2_port
  protocol                 = "tcp"
  security_group_id        = aws_security_group.vm.id
  source_security_group_id = local.node_sg_id
}

resource "aws_security_group_rule" "egress_all" {
  type              = "egress"
  description       = "All egress (image pull, reach the bank endpoint, Anthropic API)"
  from_port         = 0
  to_port           = 0
  protocol          = "-1"
  cidr_blocks       = ["0.0.0.0/0"]
  security_group_id = aws_security_group.vm.id
}

# ---- The VM ------------------------------------------------------------------
resource "aws_instance" "vm" {
  ami                         = data.aws_ssm_parameter.ubuntu.value
  instance_type               = var.instance_type
  subnet_id                   = local.subnet_id
  vpc_security_group_ids      = [aws_security_group.vm.id]
  iam_instance_profile        = aws_iam_instance_profile.vm.name
  associate_public_ip_address = false

  user_data = templatefile("${path.module}/templates/userdata.sh.tftpl", {
    attack_script_b64 = local.attack_b64
    image             = var.image
    c2_port           = var.c2_port
  })

  metadata_options {
    http_tokens   = "required" # IMDSv2 only
    http_endpoint = "enabled"
  }

  tags = merge(local.common_tags, { Name = var.name_prefix })
}

variable "region" {
  description = "AWS region of the EKS cluster."
  type        = string
  default     = "ap-southeast-1"
}

variable "cluster_name" {
  description = "Name of the existing EKS cluster; used to discover the VPC, subnets, and node security group."
  type        = string
  default     = "sirius-demo"
}

variable "name_prefix" {
  description = "Name prefix for the created resources."
  type        = string
  default     = "sirius-attacker"
}

variable "instance_type" {
  description = "EC2 instance type for the attacker/C2 box."
  type        = string
  default     = "t3.small"
}

variable "subnet_id" {
  description = "Subnet to launch the VM in. Empty = first subnet of the EKS cluster (prefer a private one for the assumed-breach story)."
  type        = string
  default     = ""
}

variable "c2_port" {
  description = "Port the C2/exfil listener binds on the VM (must match attack.sh --c2-port). The EKS node SG is allowed inbound to the VM on this port."
  type        = number
  default     = 9000
}

variable "image" {
  description = "Sirius attacker/C2 container image to pre-pull on the VM."
  type        = string
  default     = "docker.io/chiangyaw/sirius:latest"
}

variable "tags" {
  description = "Extra tags applied to all resources."
  type        = map(string)
  default     = {}
}

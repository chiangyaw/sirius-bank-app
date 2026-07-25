variable "region" {
  description = "AWS region to create the self-contained lab in."
  type        = string
  default     = "ap-southeast-1"
}

variable "name_prefix" {
  description = "Name prefix for all created resources."
  type        = string
  default     = "sirius-lab"
}

variable "vpc_cidr" {
  description = "CIDR for the lab VPC (self-contained; nothing else lives here)."
  type        = string
  default     = "10.30.0.0/16"
}

variable "repo_url" {
  description = "Git repo the VMs pull the lab from (must be reachable/public)."
  type        = string
  default     = "https://github.com/chiangyaw/sirius-bank-app.git"
}

variable "repo_branch" {
  description = "Branch to check out on the VMs."
  type        = string
  default     = "feat/vm-native-deploy"
}

# --- instance sizing ---------------------------------------------------------
variable "attacker_instance_type" {
  description = "Attacker/C2 box (Ubuntu). Small is plenty."
  type        = string
  default     = "t3.small"
}

variable "linux_bank_instance_type" {
  description = "Linux bank box (Ubuntu). Builds the WAR (Maven) + runs PG/Tomcat."
  type        = string
  default     = "t3.medium"
}

variable "windows_bank_instance_type" {
  description = "Windows bank box. Windows + JDK build + PG + Tomcat + nginx."
  type        = string
  default     = "t3.large"
}

variable "windows_root_volume_gb" {
  description = "Root EBS size for the Windows box (base AMI ~30G; leave room for installers/build)."
  type        = number
  default     = 60
}

variable "provision_linux_bank" {
  description = "Create the Linux bank box (Linux regression). Set false to only test Windows."
  type        = bool
  default     = true
}

variable "provision_windows_bank" {
  description = "Create the Windows bank box (Windows E2E). Set false to only test Linux."
  type        = bool
  default     = true
}

variable "c2_port" {
  description = "C2/exfil listener port on the attacker box (must match run.sh --c2-port)."
  type        = number
  default     = 9000
}

variable "tags" {
  description = "Extra tags applied to all resources."
  type        = map(string)
  default     = {}
}

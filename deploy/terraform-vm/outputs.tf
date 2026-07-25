output "attacker_instance_id" {
  description = "Attacker/C2 box instance id."
  value       = aws_instance.attacker.id
}

output "attacker_private_ip" {
  description = "Attacker private IP (the C2 address the banks exfil to)."
  value       = aws_instance.attacker.private_ip
}

output "linux_bank_private_ip" {
  description = "Linux bank private IP (attack target). Null if not provisioned."
  value       = one(aws_instance.linux_bank[*].private_ip)
}

output "windows_bank_private_ip" {
  description = "Windows bank private IP (attack target). Null if not provisioned."
  value       = one(aws_instance.windows_bank[*].private_ip)
}

output "ssm_attacker" {
  description = "Open a shell on the attacker box."
  value       = "aws ssm start-session --region ${var.region} --target ${aws_instance.attacker.id}"
}

output "ssm_linux_bank" {
  description = "Open a shell on the Linux bank box."
  value       = try("aws ssm start-session --region ${var.region} --target ${aws_instance.linux_bank[0].id}", "(linux bank not provisioned)")
}

output "ssm_windows_bank" {
  description = "Open a shell on the Windows bank box."
  value       = try("aws ssm start-session --region ${var.region} --target ${aws_instance.windows_bank[0].id}", "(windows bank not provisioned)")
}

output "attack_linux" {
  description = "On the attacker box: fire the Linux kill chain (scripted)."
  value       = try("sudo deploy/vm/attacker/run.sh --target http://${aws_instance.linux_bank[0].private_ip} --scripted", "(linux bank not provisioned)")
}

output "attack_windows" {
  description = "On the attacker box: fire the Windows kill chain (scripted)."
  value       = try("sudo deploy/vm/attacker/run.sh --target http://${aws_instance.windows_bank[0].private_ip} --windows --scripted", "(windows bank not provisioned)")
}

output "notes" {
  description = "Where the bootstrap logs live while the boxes provision."
  value = join("\n", [
    "Attacker/Linux bank bootstrap log: /var/log/cloud-init-output.log (marker: /opt/sirius-src/.bootstrap-done)",
    "Windows bank bootstrap log:        C:\\sirius-install.log (marker: C:\\sirius-bootstrap-done)",
    "The Windows box takes ~10-20 min (downloads JDK/PG/Tomcat/nginx + builds the WAR).",
    "Attacker run.sh auto-detects its own private IP for the C2 callback.",
  ])
}

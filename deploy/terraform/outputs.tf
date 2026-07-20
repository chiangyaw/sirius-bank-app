output "instance_id" {
  description = "EC2 instance id of the attacker/C2 box."
  value       = aws_instance.vm.id
}

output "private_ip" {
  description = "Private IP of the attacker/C2 box (the address the api pod exfils to)."
  value       = aws_instance.vm.private_ip
}

output "c2_url" {
  description = "C2 URL to expect the exfil on."
  value       = "http://${aws_instance.vm.private_ip}:${var.c2_port}"
}

output "ssm_start_session" {
  description = "Open an interactive shell on the box (no SSH needed)."
  value       = "aws ssm start-session --region ${var.region} --target ${aws_instance.vm.id}"
}

output "launch_hint" {
  description = "How to fire the kill chain once you know the bank endpoint."
  value       = "On the box: sudo /opt/sirius/attack.sh --target http://<bank-web-endpoint>"
}

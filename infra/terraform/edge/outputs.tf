output "ipv4" {
  description = "Public IPv4. Point your app hostnames' A records here."
  value       = hcloud_server.edge.ipv4_address
}

output "ipv6" {
  description = "Public IPv6. Add AAAA records only if you want IPv6 clients (the edge listens dual-stack)."
  value       = hcloud_server.edge.ipv6_address
}

output "ssh" {
  value = "ssh ${var.admin_user}@${hcloud_server.edge.ipv4_address}"
}

output "next_steps" {
  value = <<-EOT
    1. DNS:    <your-hostname>  A  ${hcloud_server.edge.ipv4_address}
    2. Wait ~2 min for cloud-init, then:  ssh ${var.admin_user}@${hcloud_server.edge.ipv4_address} 'cloud-init status --wait'
    3. Deploy: scripts/deploy.sh ${hcloud_server.edge.ipv4_address}
    4. Follow docs/deploy-hetzner.md from "Initialise the database".
  EOT
}

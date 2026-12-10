locals {
  labels         = { project = "zt-edge", role = "edge", managed-by = "terraform" }
  ssh_public_key = trimspace(file(pathexpand(var.ssh_public_key_path)))
}

resource "hcloud_ssh_key" "admin" {
  name       = "${var.name}-admin"
  public_key = local.ssh_public_key
  labels     = local.labels
}

# Network-level firewall, applied at server creation so there is no exposed window.
# Nothing else listens publicly: Postgres is on a unix socket and the control plane on loopback.
resource "hcloud_firewall" "edge" {
  name   = "${var.name}-fw"
  labels = local.labels

  rule {
    description = "SSH from admin networks only"
    direction   = "in"
    protocol    = "tcp"
    port        = "22"
    source_ips  = var.admin_cidrs
  }

  rule {
    description = "HTTP (ACME HTTP-01 challenges and redirect to HTTPS)"
    direction   = "in"
    protocol    = "tcp"
    port        = "80"
    source_ips  = ["0.0.0.0/0", "::/0"]
  }

  rule {
    description = "HTTPS"
    direction   = "in"
    protocol    = "tcp"
    port        = "443"
    source_ips  = ["0.0.0.0/0", "::/0"]
  }

  dynamic "rule" {
    for_each = var.tunnel_port_open ? [1] : []
    content {
      description = "Agent tunnels (mutual TLS, client certificate required)"
      direction   = "in"
      protocol    = "tcp"
      port        = "7443"
      source_ips  = ["0.0.0.0/0", "::/0"]
    }
  }

  dynamic "rule" {
    for_each = var.allow_icmp ? [1] : []
    content {
      description = "ICMP"
      direction   = "in"
      protocol    = "icmp"
      source_ips  = ["0.0.0.0/0", "::/0"]
    }
  }

  # Outbound is left open on purpose. Adding ANY outbound rule flips Hetzner to default-deny,
  # and the edge then needs explicit allows for DNS, NTP, apt, ACME (443) and every origin port.
  # Egress filtering is a worthwhile Phase 5 hardening step.
}

resource "hcloud_server" "edge" {
  name         = var.name
  server_type  = var.server_type
  image        = var.image
  location     = var.location
  ssh_keys     = [hcloud_ssh_key.admin.id]
  firewall_ids = [hcloud_firewall.edge.id]
  labels       = local.labels

  backups            = var.backups
  delete_protection  = var.protect
  rebuild_protection = var.protect

  # No secrets here: user_data is readable from the Hetzner metadata service and stored in state.
  # Signing keys and tokens are created on the box by ztadmin and live in root-readable env files.
  user_data = templatefile("${path.module}/cloud-init.yaml.tftpl", {
    hostname       = var.name
    admin_user     = var.admin_user
    ssh_public_key = local.ssh_public_key
  })

  lifecycle {
    # cloud-init runs once. Without this, editing the template would REPLACE a server that
    # holds Postgres data and issued certificates.
    ignore_changes = [user_data, image, ssh_keys]
  }
}

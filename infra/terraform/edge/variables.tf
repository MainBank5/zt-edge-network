variable "name" {
  description = "Server name; also the hostname and the prefix for related resources."
  type        = string
  default     = "zt-edge-1"
}

variable "admin_cidrs" {
  description = "Networks allowed to SSH in (e.g. [\"203.0.113.7/32\"]). Open-to-the-world is rejected on purpose."
  type        = list(string)

  validation {
    condition = (
      length(var.admin_cidrs) > 0 &&
      alltrue([for c in var.admin_cidrs : can(cidrhost(c, 0)) && !contains(["0.0.0.0/0", "::/0"], c)])
    )
    error_message = "admin_cidrs must be a non-empty list of valid CIDRs and must not include 0.0.0.0/0 or ::/0."
  }
}

variable "ssh_public_key_path" {
  description = "Path to the SSH PUBLIC key authorised for the admin user."
  type        = string
  default     = "~/.ssh/id_ed25519.pub"
}

variable "admin_user" {
  description = "Login user created on the server (root login is disabled)."
  type        = string
  default     = "deploy"
}

variable "server_type" {
  description = "Hetzner server type. Check what is orderable with: hcloud server-type list. cax* types are ARM (build with GOARCH=arm64)."
  type        = string
  default     = "cx23"
}

variable "location" {
  description = "Hetzner location (fsn1, nbg1, hel1, ash, hil, sin, ...). Pick one close to your users."
  type        = string
  default     = "fsn1"
}

variable "image" {
  description = "OS image."
  type        = string
  default     = "ubuntu-24.04"
}

variable "allow_icmp" {
  description = "Allow inbound ping (handy for debugging, harmless)."
  type        = bool
  default     = true
}

variable "backups" {
  description = "Enable Hetzner automatic backups (adds cost). Postgres and issued certificates live on this disk."
  type        = bool
  default     = false
}

variable "protect" {
  description = "Enable delete + rebuild protection. Turn on once the box holds state you care about."
  type        = bool
  default     = false
}

variable "tunnel_port_open" {
  description = "Open TCP 7443 to the world for agent tunnels (mutual TLS: a client certificate is required). Leave false until you have deployed tunnel certificates."
  type        = bool
  default     = false
}

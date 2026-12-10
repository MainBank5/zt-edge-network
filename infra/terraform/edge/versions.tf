terraform {
  required_version = ">= 1.6"

  required_providers {
    hcloud = {
      source  = "hetznercloud/hcloud"
      version = ">= 1.49, < 2.0"
    }
  }

  # State holds server ids and your SSH PUBLIC key, never secrets (see README in docs/).
  # For anything beyond a lab, use an encrypted remote backend (e.g. S3 + KMS) instead of local state.
}

# The API token is read from the HCLOUD_TOKEN environment variable. Never put it in a .tf or .tfvars file.
provider "hcloud" {}

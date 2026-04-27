terraform {
  required_version = ">= 1.11.0"

  required_providers {
    tls = {
      source  = "local/tls"
      version = "4.2.1"
    }
  }
}

ephemeral "tls_private_key" "ca" {
  algorithm = "RSA"
  rsa_bits  = 2048
}

resource "tls_self_signed_cert" "ca" {
  private_key_pem_wo         = ephemeral.tls_private_key.ca.private_key_pem
  private_key_pem_wo_version = 1

  subject {
    common_name  = "ca.example.test"
    organization = "Example Corp"
  }

  validity_period_hours = 8760
  is_ca_certificate     = true
  allowed_uses = [
    "cert_signing",
    "crl_signing",
  ]
}

ephemeral "tls_private_key" "leaf" {
  algorithm = "RSA"
  rsa_bits  = 2048
}

resource "tls_cert_request" "leaf" {
  private_key_pem_wo         = ephemeral.tls_private_key.leaf.private_key_pem
  private_key_pem_wo_version = 1

  subject {
    common_name  = "leaf.example.test"
    organization = "Example Corp"
  }

  dns_names = ["leaf.example.test"]
}

resource "tls_locally_signed_cert" "leaf" {
  cert_request_pem             = tls_cert_request.leaf.cert_request_pem
  ca_cert_pem                  = tls_self_signed_cert.ca.cert_pem
  ca_private_key_pem_wo        = ephemeral.tls_private_key.ca.private_key_pem
  ca_private_key_pem_wo_version = 1

  validity_period_hours = 8760
  allowed_uses = [
    "key_encipherment",
    "digital_signature",
    "server_auth",
  ]
}

output "self_signed_cert_id" {
  value = tls_self_signed_cert.ca.id
}

output "self_signed_cert_pem" {
  value     = tls_self_signed_cert.ca.cert_pem
  sensitive = true
}

output "csr_id" {
  value = tls_cert_request.leaf.id
}

output "csr_pem" {
  value     = tls_cert_request.leaf.cert_request_pem
  sensitive = true
}

output "locally_signed_cert_id" {
  value = tls_locally_signed_cert.leaf.id
}

output "locally_signed_cert_pem" {
  value     = tls_locally_signed_cert.leaf.cert_pem
  sensitive = true
}

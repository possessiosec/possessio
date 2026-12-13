# Copyright 2026 Under Protection
# SPDX-License-Identifier: AGPL-3.0-only
#
# Vault Agent no host do perfil Compose (BK-H41): autentica pelo método do host (AppRole com secret-id entregue
# pelo provisionamento, ou cert/aws), escreve os arquivos que compose.production.yaml monta como secrets em
# /run/possessio-secrets (tmpfs do host, modo 0400) e os renova. Nenhum segredo em variável de ambiente.
#   vault agent -config=deploy/hardening/secrets/vault-agent.hcl
pid_file = "/run/possessio-vault-agent.pid"

vault {
  address = "https://vault.example.com:8200"
  ca_cert = "/etc/possessio/pki/vault-ca.crt"
}

auto_auth {
  method "approle" {
    config = {
      role_id_file_path   = "/etc/possessio/vault/role-id"
      secret_id_file_path = "/run/possessio-bootstrap/secret-id"
      remove_secret_id_file_after_reading = true
    }
  }
  # Token de vida curta para o gate usar o Transit (token-file= em POSSESSIO_GATE_ASSERTION_KEY).
  sink "file" {
    config = { path = "/run/possessio-secrets/vault-token", mode = 0444 }
  }
}

template_config {
  exit_on_retry_failure = true
}

template {
  destination = "/run/possessio-secrets/redis-gate-password"
  perms       = "0444"
  contents    = "{{ with secret \"kv/data/possessio/gate/redis\" }}{{ .Data.data.password }}{{ end }}"
}

template {
  destination = "/run/possessio-secrets/postgres-gate-password"
  perms       = "0444"
  contents    = "{{ with secret \"kv/data/possessio/gate/postgres\" }}{{ .Data.data.password }}{{ end }}"
}

# Segredo do Turnstile ou do reCAPTCHA (BK-CH41); com o desafio nativo, grave secret vazio nesse caminho do kv.
template {
  destination = "/run/possessio-secrets/challenge-secret"
  perms       = "0444"
  contents    = "{{ with secret \"kv/data/possessio/gate/challenge\" }}{{ .Data.data.secret }}{{ end }}"
}

# Certificado interno do gate pela PKI do Vault (alternativa ao SPIRE): vida de 24 h, renovado antes de vencer.
template {
  destination = "/run/possessio-secrets/gate-tls.key"
  perms       = "0444"
  contents    = "{{ with pkiCert \"pki-infra/issue/possessio-gate\" \"common_name=gate\" \"uri_sans=spiffe://example.org/possessio/gate\" \"ttl=24h\" }}{{ .Key }}{{ .Cert | writeToFile \"/etc/possessio/pki/gate/gate.crt\" \"\" \"\" \"0444\" }}{{ end }}"
}

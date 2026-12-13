<!-- Copyright 2026 Under Protection · SPDX-License-Identifier: AGPL-3.0-only -->
# Segredos (BK-H40, BK-H41)

[English](README.md) · **Português (Brasil)**

- A chave da asserção do gate fica no KMS. `POSSESSIO_GATE_ASSERTION_KEY` guarda uma **referência**
  (`vault-transit:addr=...;key=...;token-file=...` ou `awskms:key-id=...;region=...;credentials-file=...`), nunca a
  chave; `generate` e `file:` são recusados fora do laboratório, e `pkcs11:` é recusado pelo binário estático (cgo).
  Veja `go/keys`. `vault-policy-gate.hcl` e `aws-kms-key-policy.json` dão ao gate só assinar e ler a pública.
- Os outros segredos (senhas do Redis e do PostgreSQL, chaves TLS, keystore do Keycloak) são **arquivos**: Secrets do
  Kubernetes escritos pelo External Secrets (`externalsecret.yaml`) e montados com modo 0400, ou arquivos escritos no
  host pelo Vault Agent (`vault-agent.hcl`) no perfil Compose. O gate só lê variáveis `*_FILE`; senha dentro de URL é
  recusada em produção.
- Vida curta: o External Secrets renova a cada hora; o token do Vault é renovado pelo agente e relido pelo gate a cada
  chamada ao Transit; os SVIDs do SPIRE vivem uma hora e são recarregados quando o arquivo muda.

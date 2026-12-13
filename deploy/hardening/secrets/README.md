<!-- Copyright 2026 Under Protection · SPDX-License-Identifier: AGPL-3.0-only -->
# Secrets (BK-H40, BK-H41)

**English** · [Português (Brasil)](README.pt-BR.md)

- The gate assertion key stays in the KMS. `POSSESSIO_GATE_ASSERTION_KEY` holds a **reference**
  (`vault-transit:addr=...;key=...;token-file=...` or `awskms:key-id=...;region=...;credentials-file=...`), never key
  material; `generate` and `file:` are refused outside the lab, and `pkcs11:` is refused by the static binary (cgo).
  See `go/keys`. `vault-policy-gate.hcl` and `aws-kms-key-policy.json` give the gate sign and get-public-key only.
- Other secrets (Redis and PostgreSQL passwords, TLS keys, Keycloak keystore) are **files**: Kubernetes Secrets written
  by External Secrets (`externalsecret.yaml`) and mounted with mode 0400, or files written on the host by Vault Agent
  (`vault-agent.hcl`) for the Compose profile. The gate reads `*_FILE` variables only; a password inside a URL is
  refused in production.
- Short-lived: External Secrets refreshes hourly; the Vault token is renewed by the agent and re-read by the gate on
  every Transit call; SPIRE SVIDs live one hour and are reloaded when the file changes.

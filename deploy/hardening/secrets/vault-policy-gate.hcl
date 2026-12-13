# Copyright 2026 Under Protection
# SPDX-License-Identifier: AGPL-3.0-only
# Política do Vault para o gate (BK-H40, BK-H41): assinar com a chave da asserção e ler a pública; nunca exportar,
# rotacionar nem ler segredos de outro serviço.
path "transit/sign/possessio-gate-assertion/sha2-256" { capabilities = ["update"] }
path "transit/keys/possessio-gate-assertion"           { capabilities = ["read"] }
path "transit/export/*"                                { capabilities = ["deny"] }
path "transit/keys/possessio-gate-assertion/config"    { capabilities = ["deny"] }
path "kv/data/possessio/gate/*"                        { capabilities = ["read"] }

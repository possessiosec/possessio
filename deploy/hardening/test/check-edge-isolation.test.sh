#!/usr/bin/env bash
# Copyright 2026 Under Protection
# SPDX-License-Identifier: AGPL-3.0-only
# BK-EX34..EX37: a borda (Envoy, possessio-waf) não alcança CA, KMS/Vault, PostgreSQL nem Redis, no Compose e nas
# NetworkPolicies. Cada fixture ruim abre um caminho proibido só.
. "$(dirname "$0")/lib.sh"
h_sandbox
S="$H_DIR/check-edge-isolation.sh"
F="$H_TEST/fixtures/edge-isolation"

h_run "$S" "$F/compose-good.yaml"; h_expect "Compose com edge e core interna separadas passa" 0
h_run "$S" "$F/compose-envoy-core.yaml"; h_expect "envoy na core é recusado" 1 "core"
h_run "$S" "$F/compose-waf-redis.yaml"; h_expect "waf em rede compartilhada com o redis é recusado" 1 "redis"
h_run "$S" "$F/compose-waf-kms.yaml"; h_expect "waf na rede do KMS é recusado" 1 "kms"
h_run "$S" "$F/compose-host.yaml"; h_expect "network_mode host na borda é recusado" 1 "network_mode"
h_run "$S" "$F/compose-core-external.yaml"; h_expect "core sem internal: true é recusada" 1 "internal"
h_run "$S" "$F/compose-vault.yaml"; h_expect "vault na rede da borda é recusado" 1 "vault"
h_run "$S" "$F/compose-default.yaml"; h_expect "borda e redis juntos na rede default são recusados" 1 "default"
h_run "$S" "$F/compose-noedge.yaml"; h_expect "Compose sem serviço de borda é recusado" 1 "borda"
h_run "$S" "$F/netpol-good.yaml"; h_expect "NetworkPolicies com borda contida passam" 0
h_run "$S" "$F/netpol-good-internet.yaml"; h_expect "0.0.0.0/0 com toda a RFC 1918 na exceção passa" 0
h_run "$S" "$F/netpol-envoy-redis.yaml"; h_expect "egress envoy -> redis é recusado" 1 "redis"
h_run "$S" "$F/netpol-waf-postgres-ns.yaml"; h_expect "egress waf -> namespace de dados é recusado" 1 "possessio-data"
h_run "$S" "$F/netpol-envoy-pki.yaml"; h_expect "egress envoy -> CA é recusado" 1 "pki"
h_run "$S" "$F/netpol-envoy-vault.yaml"; h_expect "egress envoy -> vault é recusado" 1 "vault"
h_run "$S" "$F/netpol-waf-anywhere.yaml"; h_expect "egress sem to é recusado" 1 "sem destino"
h_run "$S" "$F/netpol-envoy-empty-to.yaml"; h_expect "egress com to: [] é recusado" 1 "sem destino"
h_run "$S" "$F/netpol-envoy-allpods.yaml"; h_expect "egress para todos os pods é recusado" 1 "todos os pods"
h_run "$S" "$F/netpol-envoy-world.yaml"; h_expect "egress 0.0.0.0/0 sem exceção é recusado" 1 "0.0.0.0/0"
h_run "$S" "$F/netpol-envoy-world-partial.yaml"; h_expect "0.0.0.0/0 com exceção incompleta é recusado" 1 "0.0.0.0/0"
h_run "$S" "$F/netpol-envoy-kms-cidr.yaml"; h_expect "ipBlock que cobre o KMS é recusado" 1 "10.30.0.10/32"
h_run "$S" "$F/netpol-all-egress-redis.yaml"; h_expect "política de todos os pods com egress ao redis é recusada" 1 "redis"
h_run "$S" "$F/netpol-redis-from-envoy.yaml"; h_expect "ingress do redis a partir do envoy é recusado" 1 "envoy"
h_run "$S" "$F/netpol-postgres-from-any.yaml"; h_expect "ingress do postgres de qualquer origem é recusado" 1 "qualquer origem"
h_run "$S" "$F/netpol-pki-from-ns.yaml"; h_expect "ingress da CA do namespace inteiro é recusado" 1 "pki"
h_run "$S" "$F/netpol-selector.yaml"; h_expect "seletor não reconhecido é recusado" 1 "não reconhecido"
h_run "$S" "$F/netpol-nodeny.yaml"; h_expect "sem default-deny de egress é recusado" 1 "default-deny"
h_run "$S" "$F/nao-existe.yaml"; h_expect "arquivo ausente é recusado" 1 "não encontrado"
h_run "$S" "$H_DIR/compose/compose.production.yaml"; h_expect "Compose de produção isola a borda" 0
h_run "$S" "$H_DIR/k8s/base/networkpolicies.yaml" "$H_DIR/k8s/base/networkpolicies-data.yaml"
h_expect "NetworkPolicies de referência isolam a borda" 0
h_run "$S"; h_expect "o que o repositório entrega passa (padrão)" 0
h_done

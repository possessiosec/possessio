#!/usr/bin/env bash
# Copyright 2026 Under Protection
# SPDX-License-Identifier: AGPL-3.0-only
#
# Entradas do SPIRE para cada serviço da suíte: SPIFFE ID spiffe://<domínio>/ns/possessio/sa/<conta>, por namespace
# e conta de serviço (os mesmos IDs de POSSESSIO_GATE_TLS_CALLERS e das NetworkPolicies). Não executa nada sem
# confirmação: imprime os comandos; rode com APPLY=1 dentro do pod do spire-server.
#   deploy/hardening/spire/register.sh            # mostra
#   APPLY=1 deploy/hardening/spire/register.sh    # aplica
set -eu
domain=${POSSESSIO_TRUST_DOMAIN:-example.org}
parent="spiffe://$domain/spire/agent/k8s_psat/possessio"
for c in envoy gate keycloak enroll pki updater; do
  cmd="spire-server entry create -parentID $parent -spiffeID spiffe://$domain/ns/possessio/sa/possessio-$c \
-selector k8s:ns:possessio -selector k8s:sa:possessio-$c -dns possessio-$c.possessio.svc -x509SVIDTTL 3600"
  if [ "${APPLY:-0}" = 1 ]; then eval "$cmd"; else echo "$cmd"; fi
done
for c in redis postgres; do
  cmd="spire-server entry create -parentID $parent -spiffeID spiffe://$domain/ns/possessio-data/sa/$c \
-selector k8s:ns:possessio-data -selector k8s:sa:$c -dns $c.possessio-data.svc -x509SVIDTTL 3600"
  if [ "${APPLY:-0}" = 1 ]; then eval "$cmd"; else echo "$cmd"; fi
done

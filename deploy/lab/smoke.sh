#!/bin/sh
# Copyright 2026 Under Protection
# SPDX-License-Identifier: AGPL-3.0-only
# Verificação rápida do laboratório pelo Envoy (perfil A). Sai com erro na primeira falha.
set -eu
EDGE=${EDGE:-http://127.0.0.1:8080}
HEALTH=${HEALTH:-http://127.0.0.1:8081}
fail() { echo "FALHOU: $*" >&2; exit 1; }

code=$(curl -s -o /dev/null -w '%{http_code}' "$EDGE/v1/accounts/1")
[ "$code" = 401 ] || fail "rota enforce sem token deveria dar 401, deu $code"
curl -s -D - -o /dev/null "$EDGE/v1/accounts/1" | grep -qi '^www-authenticate: DPoP' || fail "falta WWW-Authenticate: DPoP"

code=$(curl -s -o /dev/null -w '%{http_code}' -H 'x-possessio-user: attacker' "$EDGE/qualquer")
[ "$code" = 401 ] || fail "caminho sem rota deveria cair em dpop/enforce (401), deu $code"

code=$(curl -s -o /dev/null -w '%{http_code}' "$HEALTH/healthz")
[ "$code" = 200 ] || fail "healthz deu $code"
code=$(curl -s -o /dev/null -w '%{http_code}' "$HEALTH/v1/accounts/1")
[ "$code" = 404 ] || fail "o listener de saúde não pode fazer proxy (deu $code)"

echo "ok: gate recusa sem prova, rota padrão é enforce, saúde separada e sem proxy"

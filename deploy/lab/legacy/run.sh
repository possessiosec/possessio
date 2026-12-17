#!/bin/sh
# Copyright 2026 Under Protection
# SPDX-License-Identifier: AGPL-3.0-only
#
# Laboratório de aplicações legadas, de ponta a ponta: compila, gera a PKI e a configuração, sobe tudo, roda o
# cliente (aplicativo legítimo e atacante), grava o resultado e derruba. Sai com erro se alguma verificação falhar.
#
#   deploy/lab/legacy/run.sh            roda e derruba
#   POSSESSIO_LAB_APP_SESSIONS=off deploy/lab/legacy/run.sh   sem o dono da sessão da aplicação (S-0070)
#   KEEP=1 deploy/lab/legacy/run.sh     deixa de pé para olhar (derrube com: docker compose -f ... down -v)
set -eu
here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../../.." && pwd)
state="$here/state"
# Tudo roda a partir da pasta do laboratório: o compose acha o compose.yaml sozinho e nenhum caminho entra em
# linha de comando (uma pasta com espaço no nome não quebra nada).
cd "$here"
compose="docker compose"
for tool in docker go curl git; do
  command -v "$tool" >/dev/null 2>&1 || { echo "FALHOU: falta $tool no PATH" >&2; exit 1; }
done
docker compose version >/dev/null 2>&1 || { echo "FALHOU: falta o plugin docker compose" >&2; exit 1; }
arch=$(docker version --format '{{.Server.Arch}}')

echo "== compilando (linux/$arch para os contêineres, nativo para o cliente)"
(cd "$root/go" && mkdir -p build &&
  CGO_ENABLED=0 GOOS=linux GOARCH="$arch" go build -trimpath -ldflags='-s -w' -o build/possessio-gate ./cmd/possessio-gate &&
  CGO_ENABLED=0 GOOS=linux GOARCH="$arch" go build -trimpath -ldflags='-s -w' -o build/possessio-enroll ./cmd/possessio-enroll &&
  go build -o build/possessio-legacylab ./cmd/possessio-legacylab)
lab="$root/go/build/possessio-legacylab"

rm -rf "$state" && mkdir -p "$state"
"$lab" pki -dir "$state"
"$lab" config -dir "$state"

# Na saída, derruba tudo e apaga o estado (as chaves descartáveis da PKI do laboratório não ficam no disco).
cleanup() {
  [ -z "${follow:-}" ] || kill "$follow" 2>/dev/null || true
  [ "${KEEP:-0}" = 1 ] && return 0
  $compose down -v --remove-orphans >/dev/null 2>&1 || true
  rm -rf "$state"
}
trap cleanup EXIT INT TERM

echo "== subindo"
$compose up -d --build --quiet-pull

wait_for() { # nome, comando
  i=0
  until sh -c "$2" >/dev/null 2>&1; do
    i=$((i + 1)); [ "$i" -lt 120 ] || { echo "FALHOU: $1 não respondeu" >&2; $compose logs --tail 30 >&2; exit 1; }
    sleep 2
  done
  echo "   $1 pronto"
}
wait_for keycloak "curl -fsS http://localhost:8180/realms/lab/.well-known/openid-configuration"
wait_for enroll "curl -sS --cacert $state/pki/tls-ca.pem -o /dev/null https://localhost:9443/"
wait_for borda "curl -sS --cacert $state/pki/tls-ca.pem -o /dev/null https://localhost:8443/"
wait_for dvwa "curl -sS --cacert $state/pki/tls-ca.pem -o /dev/null -w '%{http_code}' https://localhost:8443/dvwa/login.php | grep -q 401"
wait_for gitea "$compose exec -T gitea wget -q -O /dev/null http://127.0.0.1:3000/api/v1/version"

"$lab" idp
mkdir -p "$here/results"
stamp=$(date -u +%Y%m%dT%H%M%SZ)
out="$here/results/$stamp.json"
# O resultado descreve a si mesmo: commit, árvore suja ou não, versões e as imagens (com digest) que rodaram.
# POSSESSIO_LAB_COMMIT e POSSESSIO_LAB_DIRTY servem para quem roda de uma cópia sem o .git (uma VM que não monta a
# pasta do repositório): quem copia informa de qual commit copiou.
pacote=""
[ -f "$root/PACOTE-ID" ] && pacote="pacote-$(cat "$root/PACOTE-ID")"
commit=${POSSESSIO_LAB_COMMIT:-${pacote:-$(git -C "$root" rev-parse HEAD 2>/dev/null || echo desconhecido)}}
dirty=${POSSESSIO_LAB_DIRTY:-}
if [ -z "$dirty" ] && [ -n "$pacote" ] && [ -x "$root/tools/pacote/verificar.sh" ]; then
  dirty=false; "$root/tools/pacote/verificar.sh" >/dev/null 2>&1 || dirty=true
fi
if [ -z "$dirty" ]; then dirty=false; [ -z "$(git -C "$root" status --porcelain 2>/dev/null)" ] || dirty=true; fi
{
  printf '{"appSessions":"%s","commit":"%s","dirty":%s,"arch":"%s","go":"%s","docker":"%s","compose":"%s","images":[' \
    "${POSSESSIO_LAB_APP_SESSIONS:-on}" "$commit" "$dirty" "$arch" "$(cd "$root/go" && go env GOVERSION)" \
    "$(docker version --format '{{.Server.Version}}')" "$(docker compose version --short)"
  $compose config --images | sort -u | sed 's/.*/"&"/' | paste -sd, -
  printf ']}\n'
} > "$state/environment.json"
echo "== rodando"
# O listener do operador do possessio-enroll só escuta no loopback do contêiner: o cliente chega a ele pelo
# sidecar operator-door, publicado em 127.0.0.1:9444.
rc=0
# O cliente lê o log de decisão do gate de um arquivo no diretório de estado; quem o mantém é este seguidor.
$compose logs -f --no-log-prefix --no-color gate > "$state/gate.log" 2>/dev/null &
follow=$!
"$lab" run -dir "$state" -out "$out" || rc=$?
# O log de decisão do gate desta execução fica ao lado do resultado: é nele que estão os motivos conferidos.
$compose logs --no-log-prefix --no-color gate 2>/dev/null | grep '^{"v":1' > "$here/results/$stamp.gate.jsonl" || true
exit "$rc"

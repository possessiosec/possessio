#!/usr/bin/env bash
# Copyright 2026 Under Protection
# SPDX-License-Identifier: AGPL-3.0-only
# BK-CD84, BK-QC17; ST-1272, ST-1274: egress.sh põe toda aplicação em observação, só grava arquivo conferido, exige
# observação para bloquear, tem volta e não deixa os registros-isca legíveis por outros. Docker falso que roda o
# possessio-egress de verdade.
. "$(cd "$(dirname "$0")" && pwd)/../../hardening/test/lib.sh"
h_sandbox
E="$H_ROOT/deploy/container/egress.sh"
mode() { stat -c %a "$1" 2>/dev/null || stat -f %Lp "$1"; }
(cd "$H_ROOT/go" && CGO_ENABLED=0 go build -o "$H_TMP/possessio-egress" ./cmd/possessio-egress) || { echo "não compilou"; exit 1; }
T="$H_TMP/host"; mkdir -p "$T/etc" "$T/data/egress-log" "$H_TMP/bin"
cat >"$H_TMP/bin/docker" <<'EOS'
#!/bin/sh
echo "$*" >>"$STUB_LOG"
while [ $# -gt 0 ]; do case "$1" in registry.example.com/*) shift; break ;; *) shift ;; esac; done
c=$1; shift
case "$c" in status) shift 2; exec "$EGRESS_BIN" status -log-dir "$POSSESSIO_DATA_DIR/egress-log" "$@" ;; esac
# STUB_SWAP: depois de conferir, troca o arquivo que o operador passou (corrida contra o egress.sh, ST-1283)
if [ -n "${STUB_SWAP:-}" ]; then "$EGRESS_BIN" "$c" "$@"; rc=$?; cp "$STUB_SWAP" "$STUB_SWAP_TO"; exit "$rc"; fi
exec "$EGRESS_BIN" "$c" "$@"
EOS
printf '#!/bin/sh\necho "start egress=[$POSSESSIO_EGRESS]" >>"$STUB_LOG"; exit "${STUB_START_RC:-0}"\n' >"$H_TMP/bin/start"
chmod +x "$H_TMP/bin/docker" "$H_TMP/bin/start"
export PATH="$H_TMP/bin:$PATH" EGRESS_BIN="$H_TMP/possessio-egress" POSSESSIO_HOST_ROOT=1 POSSESSIO_EGRESS_START="$H_TMP/bin/start"
export POSSESSIO_CONFIG_DIR="$T/etc" POSSESSIO_DATA_DIR="$T/data" POSSESSIO_RELEASE_ENV="$T/release.env" POSSESSIO_TELEMETRY_OWNER="$(id -u):$(id -g)"
unset POSSESSIO_EGRESS POSSESSIO_TELEMETRY_IMAGE
printf 'POSSESSIO_APPS=2\nPOSSESSIO_APP_1_NAME=shop\nPOSSESSIO_APP_1_HOST=shop.example.com\nPOSSESSIO_APP_2_NAME=api\nPOSSESSIO_APP_2_HOST=x;id\n' >"$T/etc/apps.env"
printf 'POSSESSIO_RUNTIME=docker\nPOSSESSIO_LSM=apparmor\n' >"$T/etc/host.env"
D="$T/etc/egress/shop"
routes() { echo "{\"routes\":[{\"id\":\"conta\",\"prefix\":\"$1\",\"relations\":[\"cross_account\"]}]}"; }
routes /conta/ >"$T/r.json"; V=pcAAAAAAAAAAAAAAAAAAAAAAAAAA
echo "{\"canaries\":[{\"value\":\"$V\",\"owners\":[\"ana\"]}]}" >"$T/o.json"

h_run sh "$E"; h_expect "sem comando mostra o uso" 2 "egress.sh status"
h_run sh "$E" promote 'shop;id'; h_expect "nome fora do formato é recusado" 2
h_run sh "$E" promote shop tudo; h_expect "relação desconhecida é recusada" 2
h_run sh "$E" demote shop --force; h_expect "--force só no promote" 2
h_run sh "$E" promote shop --force; h_expect "aplicação sem guarda não é promovida" 2 "não tem guarda de saída"
h_run sh "$E" owners shop "$T/o.json" --yes; h_expect "donos antes das rotas" 2 "diga antes as rotas"
h_run sh "$E" apply shop "$T/r.json" --yes; h_expect "sem imagem por digest não roda nada" 1 "por digest"
echo "POSSESSIO_TELEMETRY_IMAGE=registry.example.com/possessio/telemetry@sha256:$(printf '%064d' 1)" >"$T/release.env"

# --- desligada: grava, não mexe na pilha
h_run sh "$E" status; h_expect "desligada por padrão" 0 "guarda de saída desligada"
h_run sh "$E" apply shop "$T/r.json" --yes; h_expect "apply em observação" 0 "registra e não bloqueia"
h_called "contêiner sem rede, sem root e sem capability" "--network none --read-only --cap-drop ALL --security-opt no-new-privileges --user"
h_not_called "desligada: a pilha não é tocada" "start egress"
grep -q '"origin": "https://shop.example.com"' "$D/egress.json" && [ ! -e "$D/mode.json" ] && h_pass "endereço do apps.env no arquivo, sem modo de bloqueio" || h_failed "arquivo" "$(cat "$D/egress.json")"
[ "$(mode "$D")" = 750 ] && [ "$(mode "$D/egress.json")" = 440 ] && h_pass "pasta 0750 e arquivo 0440" || h_failed "modos" "$(ls -la "$D")"
h_run sh "$E" apply outra "$T/r.json" --yes; h_expect "aplicação fora do apps.env é recusada" 2 "não está em"
h_run sh "$E" apply api "$T/r.json" --yes; h_expect "endereço fora do formato é recusado" 2 "não está em"
s0=$(cat "$D/egress.json"); echo '{"routes":[]}' >"$T/bad.json"
h_run sh "$E" apply shop "$T/bad.json" --yes; h_expect "arquivo inválido é recusado" 1 "nada mudou"
[ "$(cat "$D/egress.json")" = "$s0" ] && [ -z "$(find "$T/etc/egress" -name '.new*')" ] && h_pass "o que valia fica como estava" || h_failed "mudou"

# --- registros-isca
h_run sh "$E" owners shop "$T/o.json" --yes; h_expect "donos" 0 "10 segundos"
case "$H_OUT" in *"$V"*) h_failed "valor do registro-isca na tela" ;; *) h_pass "o valor não aparece na tela" ;; esac
[ "$(mode "$D/owners.json")" = 440 ] && h_pass "donos 0440" || h_failed "modo dos donos"
echo '{"canaries":[{"value":"curto","owners":["ana"]}]}' >"$T/ob.json"
h_run sh "$E" owners shop "$T/ob.json" --yes; h_expect "donos inválidos são recusados" 1 "nada mudou"; grep -q "$V" "$D/owners.json" && h_pass "os de antes ficam" || h_failed "donos trocados"
# ST-1283: o arquivo trocado depois da conferência não entra; entra o que foi conferido, e a cópia temporária sai.
cp "$T/o.json" "$T/oc.json"; STUB_SWAP="$T/ob.json" STUB_SWAP_TO="$T/oc.json" h_run sh "$E" owners shop "$T/oc.json" --yes; h_expect "donos lidos uma vez" 0
cmp -s "$T/o.json" "$D/owners.json" && grep -q curto "$T/oc.json" && h_pass "entra o que foi conferido, não o trocado" || h_failed "TOCTOU: entrou o arquivo trocado"
set -- "$D"/.owners.*; [ ! -e "$1" ] && h_pass "cópia temporária apagada" || h_failed "cópia temporária ficou" "$1"
h_run sh "$E" canary bia; h_expect "valor novo de registro-isca" 0 "pc"

# --- liga
h_run sh "$E" on; h_expect "on" 0; h_called "a pilha sobe com ela ligada" "start egress=[on]"
grep -qx 'POSSESSIO_EGRESS=on' "$T/etc/host.env" && grep -qx 'POSSESSIO_LSM=apparmor' "$T/etc/host.env" && h_pass "host.env: só a linha dela muda" || h_failed "host.env" "$(cat "$T/etc/host.env")"

# --- promote: mostra o que bloquearia, exige observação
st() { printf '{"at":"%s","apps":[{"app":"shop","host":"shop.example.com","canary":"monitor","owner_field":"monitor","routes":[],"canaries":1,"session":false,"since":"2026-01-01T00:00:00Z","counts":{"responses":%s,"verified":%s,"unverified":%s,"would_block":{"cross_account":3}}}]}\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$1" "$1" "$2" >"$T/data/egress-log/status.json"; }
h_run sh "$E" promote shop --yes; h_expect "sem situação não promove com --yes" 1 "observação curta demais"
st 40 0; h_run sh "$E" promote shop --yes; h_expect "poucas respostas: recusa" 1 "40 respostas lidas; o mínimo é 1000"
h_run sh "$E" status; h_expect "status diz o que seria bloqueado" 0 "cross_account: seria bloqueado 3 vezes"
h_run sh "$E" promote shop; h_expect "sem --yes também não promove abaixo do mínimo" 1 "use --force"
st 5000 0; sed -i.bak 's/"at":"[^"]*"/"at":"2026-01-01T00:00:00Z"/' "$T/data/egress-log/status.json"
h_run sh "$E" promote shop --yes; h_expect "situação velha (serviço parado) não conta" 1 "a situação é antiga"
[ ! -e "$D/mode.json" ] && h_pass "recusado: segue observando" || h_failed "modo mudou"
mkdir "$T/etc/egress.lock"; st 5000 0; h_run sh "$E" promote shop --yes; h_expect "outro egress.sh rodando: recusa" 1 "outro egress.sh"
[ ! -e "$D/mode.json" ] && [ -d "$T/etc/egress.lock" ] && h_pass "a trava de outro fica e nada muda" || h_failed "trava"
rmdir "$T/etc/egress.lock"
st 5000 7; h_run sh "$E" promote shop canary --yes; h_expect "com observação bastante promove só o pedido" 0 "egress.sh demote shop"
printf '%s' "$H_OUT" | grep -q 'não entrou pelo login' && h_pass "avisa das respostas sem identidade" || h_failed "sem aviso" "$H_OUT"
[ "$(cat "$D/mode.json")" = '{"canary":"enforce","owner_field":"monitor"}' ] && h_pass "só os registros-isca bloqueiam" || h_failed "modo" "$(cat "$D/mode.json")"
h_run "$EGRESS_BIN" check -dir "$T/etc/egress"; h_expect "o serviço lê o que o comando gravou" 0

# --- volta
[ ! -e "$T/etc/egress.lock" ] && h_pass "a trava sai no fim" || h_failed "trava ficou"
mkdir "$T/antes"; cp -p "$D"/*.json "$T/antes/"
routes /conta/v2/ >"$T/r2.json"; h_run sh "$E" apply shop "$T/r2.json" --yes; h_expect "rotas novas" 0
[ ! -e "$D/mode.json" ] && h_pass "rotas novas voltam a observar" || h_failed "seguiu em bloqueio"
h_run sh "$E" undo shop --yes; h_expect "undo" 0; grep -q '"/conta/"' "$D/egress.json" && grep -q enforce "$D/mode.json" && h_pass "undo devolve rotas e modo" || h_failed "undo"
for f in egress.json owners.json mode.json; do cmp -s "$T/antes/$f" "$D/$f" || h_failed "undo: $f não volta byte a byte"; done
[ "$(ls "$D")" = "$(ls "$T/antes")" ] && h_pass "undo byte a byte, sem arquivo a mais" || h_failed "undo deixou outros arquivos" "$(ls "$D")"
h_run sh "$E" undo shop --yes; h_expect "undo de novo" 0; grep -q '/conta/v2/' "$D/egress.json" && [ ! -e "$D/mode.json" ] && h_pass "o segundo undo refaz" || h_failed "refazer"
h_run sh "$E" promote shop --force; h_expect "--force" 0; grep -q '"owner_field":"enforce"' "$D/mode.json" && h_pass "sem o nome, os dois" || h_failed "modo"
h_run sh "$E" apply shop "$T/r.json" --keep-mode --yes; grep -q enforce "$D/mode.json" && h_pass "--keep-mode mantém o bloqueio" || h_failed "--keep-mode"
h_run sh "$E" demote shop --yes; h_expect "demote" 0; grep -q enforce "$D/mode.json" && h_failed "seguiu em bloqueio" || h_pass "demote volta a só registrar"
STUB_START_RC=1 h_run sh "$E" demote shop --yes; h_expect "pilha que não aplica é dita" 1 "rode start.sh de novo"
h_run sh "$E" remove shop --yes; h_expect "remove" 0; [ ! -e "$D" ] && h_pass "sem guarda nenhuma" || h_failed "sobrou" "$(ls -la "$D")"
h_run sh "$E" undo shop --yes; [ -f "$D/owners.json" ] && [ "$(mode "$D/owners.json")" = 440 ] && h_pass "undo do remove devolve tudo" || h_failed "undo do remove"
mkdir -p "$T/data/egress-state"; echo x >"$T/data/egress-state/shop.state"; echo x >"$T/data/egress-state/shop.state.recusado"
: >"$STUB_LOG"; h_run sh "$E" off --yes; h_expect "off" 0; h_called "a pilha sobe sem ela" "start egress=[off]"
[ -d "$T/data/egress-state" ] && [ ! -e "$T/data/egress-state/shop.state" ] && [ ! -e "$T/data/egress-state/shop.state.recusado" ] && h_pass "desligada, não guarda quem entrou (ST-1276)" || h_failed "logins guardados com a guarda desligada"
[ -f "$D/egress.json" ] && grep -qx 'POSSESSIO_EGRESS=off' "$T/etc/host.env" && h_pass "off guarda os arquivos" || h_failed "off"
h_done

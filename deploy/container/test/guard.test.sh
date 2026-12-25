#!/usr/bin/env bash
# Copyright 2026 Under Protection
# SPDX-License-Identifier: AGPL-3.0-only
# BK-G94, BK-CD83; ST-1260..1262, ST-1266, ST-1287: guard.sh cria a chave do operador uma vez e fora de contêiner, põe todo
# contrato em observação, só assina sobre um arquivo conferido, exige observação para bloquear, tem volta e não deixa a
# sequência andar para trás. Docker falso que roda o possessio-gate de verdade; openssl de verdade.
. "$(cd "$(dirname "$0")" && pwd)/../../hardening/test/lib.sh"
h_sandbox
E="$H_ROOT/deploy/container/guard.sh"
mode() { stat -c %a "$1" 2>/dev/null || stat -f %Lp "$1"; }
(cd "$H_ROOT/go" && CGO_ENABLED=0 go build -o "$H_TMP/possessio-gate" ./cmd/possessio-gate) || { echo "não compilou"; exit 1; }
T="$H_TMP/host"; mkdir -p "$T/etc" "$T/sec" "$T/data/gate-log" "$H_TMP/bin"
cat >"$H_TMP/bin/docker" <<'EOS'
#!/bin/sh
echo "$*" >>"$STUB_LOG"
while [ $# -gt 0 ]; do
  case "$1" in
    -v) host=${2%%:*}; shift 2 ;;
    guard) shift; break ;;
    *) shift ;;
  esac
done
c=$1; shift 3 # comando, -dir e a pasta do contêiner
exec "$GATE_BIN" guard "$c" -dir "$host" "$@"
EOS
chmod +x "$H_TMP/bin/docker"
export PATH="$H_TMP/bin:$PATH" GATE_BIN="$H_TMP/possessio-gate" POSSESSIO_HOST_ROOT=1
export POSSESSIO_CONFIG_DIR="$T/etc" POSSESSIO_SECRETS_DIR="$T/sec" POSSESSIO_DATA_DIR="$T/data" POSSESSIO_RELEASE_ENV="$T/release.env"
printf 'POSSESSIO_APPS=2\nPOSSESSIO_APP_1_NAME=shop\nPOSSESSIO_APP_1_MODE=enforce\nPOSSESSIO_APP_2_NAME=api\n' >"$T/etc/apps.env"
G="$T/etc/guard" L="$T/data/gate-log/decisions.log"
contract() { # contract <app> <máximo>
  cat <<EOS
{ "format": "possessio-guard/1", "application": "$1", "release": "1", "contract_set": "partial",
  "routes": [ { "method": "GET", "path": "/orders", "query": { "page": { "type": "integer", "minimum": 1, "maximum": $2 } } } ] }
EOS
}
contract shop 99 >"$T/shop.json"

h_run sh "$E"; h_expect "sem comando mostra o uso" 2 "guard.sh status"
h_run sh "$E" promote 'shop;id'; h_expect "nome fora do formato é recusado" 2
h_run sh "$E" apply; h_expect "apply sem arquivo" 2
h_run sh "$E" demote shop --force; h_expect "--force só no promote" 2

# --- chave do operador
POSSESSIO_SECRETS_DIR=/run/possessio-guard-test h_run sh "$E" ensure; h_expect "segredos em /run: não gera chave que some no reinício" 1 "somem no reinício"
h_run sh "$E" ensure; h_expect "ensure cria a chave" 0 "chave do operador criada"
K="$T/sec/guard-operator.key"
[ "$(mode "$K")" = 400 ] && [ "$(mode "$G")" = 755 ] && [ "$(mode "$G/operator.pub")" = 644 ] && h_pass "chave 0400, pública legível" || h_failed "modos" "$(ls -la "$T/sec" "$G")"
grep -rlq 'PRIVATE KEY' "$T/etc" && h_failed "chave privada fora dos segredos" || h_pass "nenhuma chave privada em $G"
[ -z "$(find "$T/sec" -name '.guard*')" ] && h_pass "sem temporário com chave" || h_failed "sobrou temporário"
k0=$(cat "$K"); h_run sh "$E" ensure; h_expect "ensure de novo" 0; [ "$(cat "$K")" = "$k0" ] && h_pass "a chave não é trocada" || h_failed "trocou a chave"
h_run sh "$E" apply "$T/shop.json" --yes; h_expect "sem imagem por digest não roda nada" 1 "por digest"
echo "POSSESSIO_GATE_IMAGE=registry.example.com/possessio/gate@sha256:$(printf '%064d' 1)" >"$T/release.env"

# --- apply: observação sempre
h_run sh "$E" status; h_expect "status sem contrato" 0 "nenhum contrato"
h_run sh "$E" apply "$T/shop.json" --yes; h_expect "primeiro contrato entra em observação" 0 "shop mode=monitor"
h_called "contêiner sem rede, sem root e sem capability" "run --rm -i --pull never --network none --read-only --cap-drop ALL --security-opt no-new-privileges --user 65532:65532"
h_not_called "a chave não vai para o contêiner" "$T/sec"
openssl base64 -d -A -in "$G/contracts.json.sig" -out "$T/sig" && openssl dgst -sha256 -verify "$G/operator.pub" -signature "$T/sig" "$G/contracts.json" >/dev/null && h_pass "assinatura confere pelo openssl" || h_failed "assinatura"
contract outra 9 >"$T/o.json"; h_run sh "$E" apply "$T/o.json" --yes; h_expect "aplicação fora do apps.env é recusada" 2 "não está em"
echo '{"format":"possessio-guard/1","application":"shop"}' >"$T/bad.json"; s0=$(cat "$G/contracts.json")
h_run sh "$E" apply "$T/bad.json" --yes; h_expect "contrato inválido é recusado" 1 "nada mudou"
[ "$(cat "$G/contracts.json")" = "$s0" ] && h_pass "o arquivo em vigor fica como estava" || h_failed "mudou"

# --- promote: conta o que recusaria, exige observação
h_run sh "$E" promote shop --yes; h_expect "sem log não promove com --yes" 1 "sem log de decisões"
line() { printf '{"route":"%s","decision":"allow"%s}\n' "$1" "$2"; }
lines() { awk -v n="$1" -v l="$(line "$2" "$3")" 'BEGIN { while (n-- > 0) print l }'; }
digest() { "$GATE_BIN" guard check -dir "$G" | sed -n '1s/.*digest=//p'; }
loaded() { printf '{"event":"guard-loaded","digest":"%s","version":"1","diff":"%s"}\n' "$1" "$2"; }
W=',"contract_action":"would_deny","contract_type":"additional_field","contract_field":"/page"'
# ST-1287: sem a carga do contrato em vigor no log, nada foi observado com ele, por mais pedidos que o log tenha
s0=$(cat "$G/contracts.json")
refused() { # <descrição>: recusa com --yes, sem contar, também com o mínimo desligado, e nada muda
  h_run sh "$E" promote shop --yes; h_expect "$1: recusa" 1 "o gate ainda não carregou este contrato"
  if printf '%s' "$H_OUT" | grep -q ' pedidos no log'; then h_failed "$1: não conta" "$H_OUT"; else h_pass "$1: não conta"; fi
  POSSESSIO_PROMOTE_MIN_REQUESTS=0 h_run sh "$E" promote shop --yes; h_expect "$1: recusa com mínimo 0" 1 "ainda não carregou"
  h_run sh "$E" status; h_expect "$1: status diz" 0 "shop: o gate ainda não carregou este contrato"
  if [ "$(cat "$G/contracts.json")" = "$s0" ]; then h_pass "$1: nada mudou"; else h_failed "$1: mudou"; fi
}
lines 1500 shop "" >"$L"; refused "sem carga"
{ loaded antigo "shop: added in monitor"; lines 1500 shop ""; } >"$L"; refused "carga antiga de outro contrato"
{ loaded "$(digest)" "api: added in monitor"; lines 1500 shop ""; } >"$L"; refused "arquivo carregado sem a entrada desta aplicação"
# carga forjada dentro de um campo de pedido: o gate escreve todo valor entre aspas, escapado, e isso não é uma carga
F=',"path":"/x\",\"event\":\"guard-loaded\",\"digest\":\"'"$(digest)"'\",\"diff\":\"shop: added in monitor"'
{ line shop "$F"; lines 1500 shop ""; } >"$L"; refused "carga forjada num campo do pedido"
{ lines 1500 shop "$W"; loaded antigo "shop: added in monitor"; line shop "$W"; loaded "$(digest)" "api: added in monitor; shop: contract changed"
  for _ in 1 2 3; do line shop ""; done; line shop "$W"; line api "$W"; } >"$L"
h_run sh "$E" promote shop --yes; h_expect "carga do contrato atual: conta só desde ela e recusa por pouco" 1 "1 de 4 pedidos"
printf '%s' "$H_OUT" | grep -q '1 additional_field /page' && h_pass "mostra o motivo, sem valor" || h_failed "motivo" "$H_OUT"
h_run sh "$E" status; h_expect "status conta igual" 0 "shop: 1 de 4 pedidos"
# o log gira a cada 24 h: a carga fica num arquivo girado, e a contagem segue dele até o atual
R="$L.20261220T000000.000000000Z"; mv "$L" "$R"; lines 1500 shop "" >"$L.20261219T000000.000000000Z"; { line shop "$W"; line shop ""; } >"$L"
h_run sh "$E" promote shop --yes; h_expect "carga num arquivo girado: conta de lá até agora" 1 "2 de 6 pedidos"
mv "$R" "$L"; rm -f "$L.20261219T000000.000000000Z"
POSSESSIO_PROMOTE_MIN_REQUESTS=4 h_run sh "$E" promote shop --yes; h_expect "com observação bastante promove" 0 "shop mode=enforce"
h_run sh "$E" status; h_expect "status" 0 "assinatura válida: sequence=2"
h_run sh "$E" promote shop --force; h_expect "--force promove sem carga, e avisa" 0 "o gate ainda não carregou este contrato"
printf '%s' "$H_OUT" | grep -q 'shop mode=enforce' && h_pass "promover de novo não quebra" || h_failed "promover de novo" "$H_OUT"
h_run sh "$E" undo --yes; h_expect "undo" 0; h_run sh "$E" demote shop --yes; h_expect "demote volta à observação" 0 "shop mode=monitor"
h_run sh "$E" promote api --force; h_expect "promote de aplicação sem contrato" 1 "nada mudou"
contract api 9 >"$T/api.json"; h_run sh "$E" apply "$T/api.json" --yes; h_expect "segunda aplicação" 0 "api mode=monitor"
h_run sh "$E" promote api --force; h_expect "aplicação em observação no gate: avisa" 0 "api está em monitor no gate"

# --- versão nova e volta
contract shop 999 >"$T/shop2.json"
h_run sh "$E" promote shop --force; cp "$G/contracts.json" "$T/before"
h_run sh "$E" apply "$T/shop2.json" --yes; h_expect "versão nova volta para observação" 0 "shop: enforce -> monitor"
cp "$G/contracts.json" "$T/undone"
h_run sh "$E" undo --yes; h_expect "undo devolve modo e contrato" 0 "shop mode=enforce"
grep -q '"maximum":99,' "$G/contracts.json" && h_pass "o contrato de antes" || h_failed "contrato do undo" "$(cat "$G/contracts.json")"
# undo byte a byte: tudo igual ao de antes menos a sequência, que só cresce (o gate recusa voltar)
noseq() { sed 's/"sequence":[0-9]*/"sequence":N/' "$1"; }
if [ "$(noseq "$G/contracts.json")" = "$(noseq "$T/before")" ] && ! cmp -s "$G/contracts.json" "$T/before"; then
  h_pass "undo devolve os bytes de antes, com sequência nova"
else h_failed "undo não devolve os bytes" "$(cat "$T/before" "$G/contracts.json")"; fi
if cmp -s "$G/contracts.json.prev" "$T/undone"; then h_pass "e guarda o desfeito para outro undo"; else h_failed "prev do undo"; fi
# modos: o gate e a console (65532) leem tudo da pasta; ninguém além do root escreve
bad=""; for f in contracts.json contracts.json.sig contracts.json.prev sequence operator.pub; do
  [ "$(mode "$G/$f")" = 644 ] || bad="$bad $f=$(mode "$G/$f")"
done
if [ -z "$bad" ]; then h_pass "arquivos da pasta 0644"; else h_failed "modos da pasta" "$bad"; fi
if [ -z "$(find "$G" -name '.new.*')" ] && [ ! -e "$G/.lock" ]; then h_pass "sem temporário nem trava depois da troca"; else h_failed "sobrou" "$(ls -la "$G")"; fi
# trava: uma mudança por vez; com outra em andamento nada muda
mkdir "$G/.lock"; s1=$(cat "$G/contracts.json")
h_run sh "$E" demote shop --yes; h_expect "com a trava de outro guard.sh, recusa" 1 "outro guard.sh"
if [ "$(cat "$G/contracts.json")" = "$s1" ] && [ -d "$G/.lock" ]; then h_pass "nada mudou e a trava do outro fica"; else h_failed "trava"; fi
rmdir "$G/.lock"
h_run sh "$E" promote nada --yes; h_expect "erro solta a trava" 1
if [ ! -e "$G/.lock" ]; then h_pass "sem trava depois do erro"; else h_failed "trava presa"; fi
POSSESSIO_SECRETS_DIR="$G/sec" h_run sh "$E" ensure; h_expect "segredos dentro da pasta montada: recusa" 1 "dentro de"
if [ ! -e "$G/sec" ]; then h_pass "nenhuma chave na pasta montada"; else h_failed "chave em $G"; fi
POSSESSIO_GUARD=off h_run sh "$E" status; h_expect "status diz que está desligado" 0 "contratos desligados"
h_run sh "$E" apply "$T/shop2.json" --keep-mode --yes; h_expect "--keep-mode mantém o bloqueio e diz que ficou mais largo" 0 "ATTENTION"

# --- arquivo mexido à mão
n=$(cat "$G/sequence"); sed 's/"maximum":999,/"maximum":7,/' "$G/contracts.json" >"$T/x" && cat "$T/x" >"$G/contracts.json"
h_run sh "$E" status; h_expect "adulterado: status diz recusado" 1 "RECUSADO"
h_run sh "$E" demote shop --yes; h_expect "adulterado: nada é construído em cima dele" 1 "nada mudou"
h_run sh "$E" sign --yes; h_expect "sign mostra e assina o que o operador reviu" 0 '"maximum":7,'
h_run sh "$E" status; h_expect "e ele passa a valer" 0 "sequence=$((n + 1)) "
h_run sh "$E" sign --yes; h_expect "sign com tudo assinado não faz nada" 0 "já está assinado"
# arquivo apagado: a sequência não recomeça, senão o gate em pé recusaria o contrato novo
rm -f "$G/contracts.json" "$G/contracts.json.sig"
h_run sh "$E" apply "$T/shop.json" --yes; h_expect "depois de apagado" 0 "sequence=$((n + 2)) "
h_run sh "$E" remove shop --yes; h_expect "remove" 0 "shop: removed"

# --- chave perdida ou trocada
mv "$K" "$T/k"; h_run sh "$E" ensure; h_expect "chave perdida: não cria outra por cima" 1 "traga a chave do backup"
h_run sh "$E" status; h_expect "status segue funcionando sem a chave" 0 "sem a chave do operador"
openssl ecparam -name prime256v1 -genkey -noout 2>/dev/null >"$K"; h_run sh "$E" demote shop --yes; h_expect "chave de outra pessoa não assina" 1 "não é a chave de"
h_done

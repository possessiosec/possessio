#!/usr/bin/env bash
# Copyright 2026 Under Protection
# SPDX-License-Identifier: AGPL-3.0-only
#
# BK-CD92: teto de 128 aplicações por borda nos scripts do instalador. apps.sh check e render com 10, 99 e 128
# aplicações, 129 recusada com o teto na mensagem, índices de dois e três dígitos (APP_1, APP_10 e APP_100 nunca se
# confundem no promote e no demote), o assistente (respostas, número de aplicações, relays) e o guard.sh. Sem rede,
# sem root, sem Docker.
. "$(dirname "$0")/../../hardening/test/lib.sh"
C="$H_ROOT/deploy/container"
T=$(mktemp -d "${TMPDIR:-/tmp}/possessio-apps-ceiling.XXXXXX")
trap 'rm -rf "$T"' EXIT

# gen N: apps.env com N aplicações; a de índice i se chama appI, em monitor com dono e prazo.
gen() {
  echo "POSSESSIO_APPS=$1"
  i=1
  while [ "$i" -le "$1" ]; do
    printf 'POSSESSIO_APP_%d_NAME=app%d\nPOSSESSIO_APP_%d_HOST=app%d.example.com\nPOSSESSIO_APP_%d_UPSTREAM=http://10.0.%d.%d:8080\nPOSSESSIO_APP_%d_PREFIX=/\n' \
      "$i" "$i" "$i" "$i" "$i" $((i / 200)) $((i % 200 + 1)) "$i"
    printf 'POSSESSIO_APP_%d_MODE=monitor\nPOSSESSIO_APP_%d_OWNER=sec@example.com\nPOSSESSIO_APP_%d_SET_AT=2026-12-01T00:00:00Z\nPOSSESSIO_APP_%d_EXPIRES=2026-12-15T00:00:00Z\n' \
      "$i" "$i" "$i" "$i"
    i=$((i + 1))
  done
}

echo "== apps.sh check com 10, 99 e 128 aplicações (BK-CD92)"
for n in 10 99 128; do
  gen "$n" >"$T/a$n.env"
  h_run sh "$C/apps.sh" check "$T/a$n.env"; h_expect "$n aplicações válidas" 0 "apps: $n aplicação(ões) válidas"
  # a lista sai na ordem do arquivo: app9, app10, app11 ... app99, app100
  order=$(printf '%s\n' "$H_OUT" | awk '$1 ~ /^app[0-9]+$/ { printf "%s ", $1 }')
  want=$(i=1; while [ "$i" -le "$n" ]; do printf 'app%d ' "$i"; i=$((i + 1)); done)
  [ "$order" = "$want" ] && h_pass "$n aplicações listadas na ordem do arquivo" || h_failed "ordem com $n" "$order"
done

echo "== 129 aplicações e índices fora do teto"
gen 129 >"$T/a129.env"
h_run sh "$C/apps.sh" check "$T/a129.env"; h_expect "129 aplicações recusadas pelo índice" 2 "índice acima do teto de 128 aplicações"
sed 's/^POSSESSIO_APPS=128$/POSSESSIO_APPS=129/' "$T/a128.env" >"$T/c129.env"
h_run sh "$C/apps.sh" check "$T/c129.env"; h_expect "POSSESSIO_APPS=129 recusado com o teto" 2 "POSSESSIO_APPS deve ser de 1 a 128 (veio 129)"
for bad in 0 0128 1000 x; do
  sed "s/^POSSESSIO_APPS=128\$/POSSESSIO_APPS=$bad/" "$T/a128.env" >"$T/bad.env"
  h_run sh "$C/apps.sh" check "$T/bad.env"; h_expect "POSSESSIO_APPS=$bad recusado" 2 "POSSESSIO_APPS deve ser de 1 a 128"
done
for k in POSSESSIO_APP_010_NAME POSSESSIO_APP_0_NAME POSSESSIO_APP_1000_NAME; do
  { cat "$T/a10.env"; echo "$k=x"; } >"$T/bad.env"
  h_run sh "$C/apps.sh" check "$T/bad.env"; h_expect "chave $k recusada" 2 "chave desconhecida: $k"
done
{ cat "$T/a10.env"; echo "=x"; } >"$T/bad.env"
h_run sh "$C/apps.sh" check "$T/bad.env"; h_expect "linha sem chave recusada" 2 "chave desconhecida"
{ cat "$T/a10.env"; echo 'POSSESSIO_APP_10_HOST=a.example.com;id'; } >"$T/bad.env"
h_run sh "$C/apps.sh" check "$T/bad.env"; h_expect "valor com caractere proibido na aplicação 10" 2 "valor com caractere não permitido em POSSESSIO_APP_10_HOST"
# uma chave de índice acima de POSSESSIO_APPS (e dentro do teto) é ignorada, como sempre foi
{ cat "$T/a10.env"; echo 'POSSESSIO_APP_11_NAME=sobra'; } >"$T/extra.env"
h_run sh "$C/apps.sh" check "$T/extra.env"; h_expect "chave além de POSSESSIO_APPS ignorada" 0 "apps: 10 aplicação(ões) válidas"

echo "== render de 128 aplicações"
h_run sh "$C/apps.sh" render "$T/a128.env" "$T/gate.json" "$T/envoy.yaml" "" "$T/relay.yaml"; h_expect "render de 128" 0
[ "$(grep -c '"id":"app' "$T/gate.json")" = 128 ] && h_pass "128 rotas no gate" || h_failed "rotas no gate" "$(grep -c '"id":"app' "$T/gate.json")"
[ "$(grep -c '^                    - name: app' "$T/envoy.yaml")" = 128 ] && [ "$(grep -c '^    - name: app_app' "$T/envoy.yaml")" = 128 ] \
  && h_pass "128 hosts virtuais e 128 destinos na borda" || h_failed "borda de 128"
[ "$(grep -c '^  relay-app' "$T/relay.yaml")" = 128 ] && h_pass "128 relays" || h_failed "relays" "$(grep -c '^  relay-app' "$T/relay.yaml")"
[ "$(wc -c <"$T/envoy.yaml")" -gt 131072 ] && h_pass "a borda de 128 passa de 128 KiB (vai ao awk por arquivo, não pelo ambiente)" || h_failed "borda pequena demais para o teste"
ls "$T"/envoy.yaml.* >/dev/null 2>&1 && h_failed "render deixou arquivos de trabalho" || h_pass "render não deixa arquivos de trabalho"

echo "== keep-gate: rotas geradas de aplicações 10 em diante não são tratadas como postas à mão"
K="$T/keep"; mkdir -p "$K"
gen 12 >"$K/apps.env"
sh "$C/apps.sh" render "$K/apps.env" "$K/possessio-gate.json" "$K/e.yaml" >/dev/null 2>&1 || h_failed "render de 12 para o keep-gate"
cp "$K/possessio-gate.json" "$T/g12.json"
H_OUT=$(POSSESSIO_CONFIG_DIR="$K" sh "$C/apps.sh" keep-gate "$K/apps.env" "$T/g12.json" 2>&1); H_RC=$?
h_expect "keep-gate com 12 aplicações" 0
printf '%s' "$H_OUT" | grep -q 'posta à mão' && h_failed "rota gerada de aplicação 10+ dada como posta à mão" "$H_OUT" || h_pass "sem aviso de rota posta à mão para app10..app12"
[ "$(grep -o '"id":"app[0-9]*"' "$T/g12.json" | tr '\n' ' ')" = "$(i=1; while [ $i -le 12 ]; do printf '"id":"app%d" ' $i; i=$((i + 1)); done)" ] \
  && h_pass "keep-gate mantém as 12 rotas, uma vez cada, na ordem" || h_failed "rotas depois do keep-gate" "$(grep -o '"id":"[^"]*"' "$T/g12.json" | tr '\n' ' ')"

echo "== promote e demote com índices de um, dois e três dígitos"
P="$T/mode"; mkdir -p "$P"
gen 100 >"$P/apps.env"
pm() { H_OUT=$(POSSESSIO_CONFIG_DIR="$P" POSSESSIO_DATA_DIR="$P" sh "$C/apps.sh" "$@" 2>&1); H_RC=$?; }
for a in app1 app10 app100; do
  pm promote "$a" --print; h_expect "promote $a --print" 0 "POSSESSIO_APP_"
  i=${a#app}
  modes=$(printf '%s\n' "$H_OUT" | grep -E '^POSSESSIO_APP_(1|10|100)_MODE=' | tr '\n' ' ')
  want=""
  for j in 1 10 100; do if [ "$j" = "$i" ]; then want="${want}POSSESSIO_APP_${j}_MODE=enforce "; else want="${want}POSSESSIO_APP_${j}_MODE=monitor "; fi; done
  [ "$modes" = "$want" ] && h_pass "promote $a muda só POSSESSIO_APP_${i}_MODE" || h_failed "promote $a" "$modes"
done
awk '/^POSSESSIO_APP_(1|10|100)_MODE=/ { sub(/monitor$/, "enforce") } { print }' "$P/apps.env" >"$P/x" && mv "$P/x" "$P/apps.env"
pm demote app10 --owner ops@example.com --print; h_expect "demote app10 --print" 0 "POSSESSIO_APP_10_MODE=monitor"
printf '%s\n' "$H_OUT" | grep -qx 'POSSESSIO_APP_10_OWNER=ops@example.com' && printf '%s\n' "$H_OUT" | grep -qx 'POSSESSIO_APP_1_MODE=enforce' \
  && printf '%s\n' "$H_OUT" | grep -qx 'POSSESSIO_APP_100_MODE=enforce' && h_pass "demote app10 não toca app1 nem app100" || h_failed "demote app10" "$(printf '%s\n' "$H_OUT" | grep -E 'APP_(1|10|100)_')"

echo "== assistente (wizard.sh)"
ans=$(sed -n "s/^ANS_KEYS='\(.*\)'$/\1/p" "$C/wizard.sh")
for k in POSSESSIO_APP_1_NAME POSSESSIO_APP_10_HOST POSSESSIO_APP_128_UPSTREAM POSSESSIO_APP_999_PREFIX; do
  printf '%s\n' "$k" | grep -Eqx "$ans" && h_pass "respostas aceitam $k" || h_failed "respostas recusam $k"
done
for k in POSSESSIO_APP_0_NAME POSSESSIO_APP_010_NAME POSSESSIO_APP_1000_NAME; do
  printf '%s\n' "$k" | grep -Eqx "$ans" && h_failed "respostas aceitam $k" || h_pass "respostas recusam $k"
done
. "$C/lib/apps-max.sh"
grep -q 'ui_ask POSSESSIO_APPS "quantas aplicações passam por esta borda (1 a $POSSESSIO_APPS_MAX)" 1 "$APPS_COUNT_RE"' "$C/wizard.sh" \
  && h_pass "a pergunta usa o teto de lib/apps-max.sh" || h_failed "pergunta do número de aplicações"
grep -q 'grep -Eqx "$APPS_COUNT_RE" || die "POSSESSIO_APPS deve ser de 1 a $POSSESSIO_APPS_MAX' "$C/wizard.sh" \
  && h_pass "número vindo do arquivo de respostas conferido" || h_failed "número do arquivo de respostas sem conferência"
# a lista de relays depois da pilha: a mesma linha do assistente, sobre 12 aplicações
rl=$(sed -n 's/^relays=\$(sed -n \(.*\) \/etc\/possessio\/apps.env | tr .*$/\1/p' "$C/wizard.sh")
[ -n "$rl" ] || h_failed "linha dos relays não achada no assistente"
gen 12 >"$T/a12.env"
got=$(eval "sed -n $rl \"\$T/a12.env\"" | tr '\n' ' ')
[ "$got" = "relay-app1 relay-app2 relay-app3 relay-app4 relay-app5 relay-app6 relay-app7 relay-app8 relay-app9 relay-app10 relay-app11 relay-app12 " ] \
  && h_pass "o assistente sobe o relay das 12 aplicações" || h_failed "relays do assistente" "$got"

echo "== guard.sh: modo da aplicação de dois e três dígitos"
G="$T/guard"; mkdir -p "$G"
gen 100 >"$G/apps.env"
awk '/^POSSESSIO_APP_100_MODE=/ { sub(/monitor$/, "enforce") } { print }' "$G/apps.env" >"$G/x" && mv "$G/x" "$G/apps.env"
fn=$(awk '/^kv\(\)/ { print } /^gate_mode\(\)/ { f = 1 } f { print } f && /^}/ { exit }' "$C/guard.sh")
for tc in app1:monitor app10:monitor app100:enforce app101:; do
  got=$(CONF="$G" sh -c "$fn"'
gate_mode "$1"' sh "${tc%%:*}")
  [ "$got" = "${tc#*:}" ] && h_pass "gate_mode ${tc%%:*} = '${tc#*:}'" || h_failed "gate_mode ${tc%%:*}" "'$got'"
done

h_done

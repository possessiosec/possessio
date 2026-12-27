#!/usr/bin/env bash
# Copyright 2026 Under Protection
# SPDX-License-Identifier: AGPL-3.0-only
#
# BK-PM29..PM33, ST-1350..ST-1352: positive-promote.sh de ponta a ponta com o possessio-waf positive-learn e
# positive-evaluate de verdade (go build), a chave do service-setup.sh e logs sintéticos no lugar do journal. O docker e o
# journalctl são stubs: o docker run troca cada pasta montada pela do host e roda o binário local, o journalctl entrega o
# log de cada etiqueta. Sem rede, sem root, sem Docker.
. "$(dirname "$0")/../../hardening/test/lib.sh"
C="$H_ROOT/deploy/container"
H_TMP=$(mktemp -d "${TMPDIR:-/tmp}/possessio-positive.XXXXXX")
trap 'rm -rf "$H_TMP"' EXIT
export STUB_LOG="$H_TMP/calls.log"
WAF="$H_TMP/possessio-waf"
(cd "$H_ROOT/go" && go build -o "$WAF" ./cmd/possessio-waf) || { echo "go build falhou" >&2; exit 1; }
export WAF

B="$H_TMP/bin"; mkdir -p "$B"
cat >"$B/journalctl" <<'EOF'
#!/bin/sh
echo "journalctl $*" >>"$STUB_LOG"
for a in "$@"; do case "$a" in CONTAINER_TAG=*) cat "$LOGS/${a#CONTAINER_TAG=}.log" 2>/dev/null ;; esac; done
exit 0
EOF
# docker run: cada -v HOST:ALVO[:modo] vira troca de prefixo nos argumentos depois da imagem.
cat >"$B/docker" <<'EOF'
#!/bin/sh
echo "docker $*" >>"$STUB_LOG"
case "$1" in
  ps) [ -n "${STUB_NO_WAF:-}" ] || echo c0ffee ;;
  inspect) echo sha256:feedface ;;
  run)
    maps=""; while [ $# -gt 0 ]; do
      case "$1" in -v) maps="$maps $2"; shift ;; sha256:*) shift; break ;; esac; shift
    done
    args=""; for a in "$@"; do
      for m in $maps; do h=${m%%:*}; r=${m#*:}; t=${r%%:*}
        case "$a" in "$t") a=$h ;; "$t"/*) a="$h${a#"$t"}" ;; esac
      done
      args="$args $a"
    done
    # shellcheck disable=SC2086
    exec "$WAF" $args ;;
esac
EOF
chmod +x "$B/journalctl" "$B/docker"

R="$H_TMP/root"; P="$R/srv/possessio/positive"; K="$R/etc/possessio/secrets/positive-key"; E="$R/var/lib/possessio-positive-eval"
export POSSESSIO_HOST_ROOT="$R" LOGS="$H_TMP/logs"
ago() { date -u -d "-$1 hours" +%Y-%m-%dT%H:%M:%SZ 2>/dev/null || date -u -v-"$1"H +%Y-%m-%dT%H:%M:%SZ; }
sw() { printf '%s\n' "POSSESSIO_SECRETS_DIR=/etc/possessio/secrets" "POSSESSIO_DATA_DIR=/srv/possessio" "POSSESSIO_POSITIVE=$1" >"$R/etc/possessio/host.env"; }
# Instalação: a chave e a pasta pelo service-setup.sh, como o start.sh faz com o modelo ligado.
setup() {
  rm -rf "$R" "$LOGS"; mkdir -p "$R/etc/possessio" "$LOGS"; sw "$1"
  POSSESSIO_CONFIG_DIR="$R/etc/possessio" POSSESSIO_SECRETS_DIR="$R/etc/possessio/secrets" POSSESSIO_DATA_DIR="$R/srv/possessio" \
    POSSESSIO_TELEMETRY_OWNER="$(id -u):$(id -g)" POSSESSIO_HOST_ENV="$R/etc/possessio/host.env" sh "$C/service-setup.sh" ensure positive >/dev/null
  : >"$STUB_LOG"
}

# traffic <pedidos> <origens> <recusas hipotéticas>: linhas da borda (JSON) e do WAF (formas da rota / e, com o modelo,
# would-refuse) como o journal as entrega; mais 3000 recusas do gate, que nem ensinam nem contam.
traffic() {
  awk -v n="$1" -v s="$2" -v fr="$3" -v logs="$LOGS" 'BEGIN {
    e = logs "/possessio-edge.log"; w = logs "/possessio-waf.log"
    print "2026/12/23 00:00:00 possessio-waf: mode=monitor rule_set=x" > w
    for (i = 0; i < n; i++) {
      printf "{\"request_id\":\"r%d\",\"code\":200,\"flags\":\"-\",\"upstream\":\"10.0.0.5:8000\",\"source\":\"198.51.100.%d\"}\n", i, i % s > e
      printf "2026/12/23 00:00:00 possessio-waf positive-shape tx=\"r%d\" {\"site\":\"app.example.com\",\"route\":\"GET 0 \\\"\\\"\",\"media\":\"-\",\"enc\":\"\",\"chunked\":false,\"fields\":0,\"parts\":0,\"part_headers\":0,\"lists\":{},\"headers\":null,\"values\":{},\"invalid\":\"\",\"limit\":\"\"}\n", i > w
    }
    for (i = 0; i < fr; i++) printf "2026/12/23 00:00:00 possessio-waf positive=would-refuse tx=\"r%d\" reason=unknown_route name=\"\" reasons=1\n", i * 7 > w
    for (i = 0; i < 3000; i++) {
      printf "{\"request_id\":\"a%d\",\"code\":403,\"flags\":\"-\",\"upstream\":null,\"source\":\"203.0.113.9\"}\n", i > e
      printf "2026/12/23 00:00:00 possessio-waf positive=would-refuse tx=\"a%d\" reason=unknown_route name=\"\" reasons=1\n", i > w
    }
  }'
}

state() { cat "$P/state.json"; }
fpm() { openssl dgst -sha256 -r "$P/model.json" | cut -c1-16; }
put_state() { printf '{"mode":"%s","model":"%s","observe_since":"%s","hold_until":"%s"}\n' "$1" "$2" "$3" "${4:-}" >"$P/state.json"; }
run() { H_OUT=$(env PATH="$B:$PATH" sh "$C/positive-promote.sh" "$@" 2>&1); H_RC=$?; }

echo "== positive-promote.sh"

# 1. A chave nasce com o modelo ligado e não muda numa nova subida (reinício).
setup learn
[ "$(wc -c <"$K" | tr -d ' ')" = 64 ] && grep -Eqx '[0-9a-f]{64}' "$K" && h_pass "chave de 32 bytes aleatórios (64 hex)" || h_failed "chave" "$(ls -l "$K" 2>&1)"
[ "$(stat -c %a "$K" 2>/dev/null || stat -f %Lp "$K")" = 400 ] && h_pass "chave 0400" || h_failed "modo da chave"
k1=$(openssl dgst -sha256 -r "$K")
POSSESSIO_CONFIG_DIR="$R/etc/possessio" POSSESSIO_SECRETS_DIR="$R/etc/possessio/secrets" POSSESSIO_DATA_DIR="$R/srv/possessio" \
  POSSESSIO_TELEMETRY_OWNER="$(id -u):$(id -g)" sh "$C/service-setup.sh" ensure positive >/dev/null
[ "$(openssl dgst -sha256 -r "$K")" = "$k1" ] && h_pass "nova subida não troca a chave" || h_failed "chave regenerada"

# 2. Desligado não faz nada.
sw off; run run; h_expect "off não faz nada" 0 "desligado"
[ ! -e "$P/state.json" ] && h_pass "off não cria estado" || h_failed "off criou estado"

# 3. Aprendizado com pouco (BK-PM5): sem modelo, sem erro.
sw learn; traffic 900 60 0; run run
h_expect "learn com 900 pedidos fica sem modelo" 0 "no model yet"
[ ! -e "$P/model.json" ] && h_pass "nenhum modelo escrito abaixo do piso" || h_failed "modelo abaixo do piso"
grep -q 'docker run --rm -i --network none --read-only --cap-drop ALL --security-opt no-new-privileges:true --user 65532:65532' "$STUB_LOG" \
  && grep -q "sha256:feedface positive-learn .* -item-sources 3" "$STUB_LOG" && grep -q -- "-v $K:/key:ro" "$STUB_LOG" \
  && h_pass "positive-learn na imagem do WAF, sem rede, chave só leitura, corroborado" || h_failed "docker run do learn" "$(cat "$STUB_LOG")"

# 4. Aprendizado com volume: modelo, e o relógio começa com ele.
traffic 12000 60 0; run run
h_expect "learn com 12000 pedidos de 60 origens aprende" 0 "model learned"
fp=$(fpm)
grep -q "\"mode\":\"observe\",\"model\":\"$fp\",\"observe_since\":\"20" <<<"$(state)" && h_pass "relógio começa com o modelo novo" || h_failed "estado depois do aprendizado" "$(state)"
printf '%s' "$H_OUT" | grep -q "clock restarted model=$fp" && h_pass "histórico do reinício" || h_failed "reinício" "$H_OUT"
run run; h_expect "mesmo tráfego, mesmo modelo" 0 "learned the same model"
printf '%s' "$H_OUT" | grep -q '"reason":"too_early"' && h_pass "logo depois é cedo demais" || h_failed "too_early" "$H_OUT"
ls "$E" | grep -q '^run\.' && h_failed "temporário ficou" || h_pass "temporários removidos"

# 5. learn nunca promove, mesmo pronto.
put_state observe "$fp" "$(ago 73)"; run run
h_expect "learn pronto não promove" 0 "promotion only from observe"
grep -q '"mode":"observe"' <<<"$(state)" && h_pass "learn fica em observe" || h_failed "learn promoveu" "$(state)"

# 6. observe pronto promove sozinho; o now não pula os pisos.
sw observe; put_state observe "$fp" "$(ago 73)"; run run
h_expect "observe pronto promove" 0 "PROMOTED observe -> enforce"
grep -q "\"mode\":\"enforce\",\"model\":\"$fp\"" <<<"$(state)" && h_pass "estado em enforce com o mesmo modelo e relógio" || h_failed "promoção" "$(state)"
run run; h_expect "enforce não rebaixa sozinho" 0 '"reason":"enforcing"'

# 7. Menos de 50 origens: nem o timer nem o now promovem (BK-PM9 e o piso da política).
put_state observe "$fp" "$(ago 73)"; cp "$P/state.json" "$H_TMP/st"; traffic 12000 40 0
run run; h_expect "40 origens não promovem" 0 '"reason":"too_few_sources"'
run now --reason "teste" --yes; h_expect "now recusa com 40 origens" 1 "too_few_sources"
run now --reason "teste" --force; h_expect "--force não pula o piso de origens" 1 "recusado"
cmp -s "$P/state.json" "$H_TMP/st" && h_pass "estado intocado abaixo do piso" || h_failed "mexeu no estado" "$(state)"

# 8. Modelo novo reinicia o relógio.
traffic 12000 60 0; put_state observe 0123456789abcdef "$(ago 100)"; run run
h_expect "modelo diferente do estado reinicia o relógio" 0 "clock restarted model=$fp"
grep -q "\"model\":\"$fp\"" <<<"$(state)" && ! grep -q "$(ago 100 | cut -c1-13)" <<<"$(state)" && h_pass "estado com o modelo novo e relógio de agora" || h_failed "reinício" "$(state)"

# 9. Promoção à mão acima do teto de recusas indevidas: só com --force, e registra quem e por quê.
traffic 12000 60 120; put_state observe "$fp" "$(ago 80)"; cp "$P/state.json" "$H_TMP/before"
run run; h_expect "1 % de recusas indevidas não promove" 0 '"reason":"false_refusals"'
run now --reason "teste" --yes; h_expect "now --yes recusa acima do teto" 1 "use --force"
h_env SUDO_USER=operadora run now --reason "cliente aprovou o risco" --force
h_expect "now --force promove" 0 "PROMOTED observe -> enforce: promotion by hand by=operadora reason=\"cliente aprovou o risco\" --force"
grep -q 'promotion by hand by=operadora reason="cliente aprovou o risco"' "$E/history.log" && h_pass "linha da promoção à mão no histórico" || h_failed "histórico" "$(cat "$E/history.log")"
grep -q '"mode":"enforce"' <<<"$(state)" && h_pass "estado em enforce" || h_failed "now" "$(state)"
run undo; h_expect "undo volta" 0 "UNDO enforce -> observe"
cmp -s "$P/state.json" "$H_TMP/before" && h_pass "undo: estado byte a byte" || h_failed "undo" "$(state)"
run undo; h_expect "segundo undo não faz nada" 0 "nada a desfazer"
# Mudança depois do now (à mão ou pelo timer): o undo recusa.
run now --reason "teste" --force; printf '{"mode":"enforce","model":"%s","observe_since":"%s","hold_until":""}\n' "$fp" "$(ago 90)" >"$P/state.json"
cp "$P/state.json" "$H_TMP/manual"
run undo; h_expect "undo recusa depois de mudança no estado" 1 "mudou depois"
cmp -s "$P/state.json" "$H_TMP/manual" && h_pass "a recusa não mexe no estado" || h_failed "a recusa mexeu"

# 10. demote e a volta dele.
put_state enforce "$fp" "$(ago 90)"; cp "$P/state.json" "$H_TMP/before"
h_env SUDO_USER=operadora run demote --reason "release nova"
h_expect "demote volta a observe" 0 "demotion by hand by=operadora reason=\"release nova\""
grep -Eq '"mode":"observe".*"hold_until":"20[0-9-]+T' <<<"$(state)" && h_pass "demote segura a promoção" || h_failed "demote" "$(state)"
traffic 12000 60 0; run run; h_expect "segura depois do demote" 0 '"reason":"held_after_demotion"'
run undo; cmp -s "$P/state.json" "$H_TMP/before" && h_pass "undo do demote devolve o enforce exato" || h_failed "undo do demote" "$(state)"

# 11. Chave diferente da do aprendizado: nunca promove, alarme (BK-PM13).
put_state observe "$fp" "$(ago 80)"; cp "$P/state.json" "$H_TMP/st"
chmod 0600 "$K"; printf '%064d' 7 >"$K"; chmod 0400 "$K"
run run; h_expect "key mismatch não promove" 0 "ALARM stay"
printf '%s' "$H_OUT" | grep -q '"reason":"key_mismatch"' && h_pass "motivo key_mismatch" || h_failed "key mismatch" "$H_OUT"
run now --reason "teste" --force; h_expect "now recusa com outra chave" 1 "key_mismatch"
cmp -s "$P/state.json" "$H_TMP/st" && h_pass "estado intocado com outra chave" || h_failed "mexeu com outra chave" "$(state)"
grep -q "$(cut -c1-16 "$K")" "$E/history.log" && h_failed "chave no histórico" || h_pass "a chave não vai para o histórico"

# 12. Falhas e uso.
h_env STUB_NO_WAF=1 run run; h_expect "sem contêiner do WAF é erro" 1 "nothing changed"
sw learn; run now --reason x --yes; h_expect "now só parte de observe" 1 "só parte de observe"
sw observe
run now --yes; h_expect "now sem motivo é erro de uso" 2 "use"
run now --reason "   " --yes; h_expect "motivo em branco é erro de uso" 2 "reason"
run demote; h_expect "demote sem motivo é erro de uso" 2 "use"
run run --force; h_expect "run sem opção" 2 "use"
run undo --reason x; h_expect "undo sem opção" 2 "use"
run bogus; h_expect "comando desconhecido" 2 "use"
printf '{"mode":"learn"}\n' >"$P/state.json"; run run; h_expect "estado ilegível é erro" 1 "unreadable"
grep -q '/busca\|198\.51\.100' "$E/history.log" && h_failed "valor de pedido no histórico" || h_pass "histórico sem caminho nem endereço"

echo "positive-promote.test.sh: $((H_COUNT - H_FAILS))/$H_COUNT"
[ "$H_FAILS" -eq 0 ]

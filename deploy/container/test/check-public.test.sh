#!/usr/bin/env bash
# Copyright 2026 Under Protection
# SPDX-License-Identifier: AGPL-3.0-only
#
# check-public.sh com um curl falso: registro que dá token anônimo e manifesto 200 passa; imagem privada, manifesto
# negado e imagem do build.sh fora do release.env reprovam. Sem rede.
. "$(dirname "$0")/../../hardening/test/lib.sh"
C="$H_ROOT/deploy/container"
H_TMP=$(mktemp -d "${TMPDIR:-/tmp}/possessio-checkpublic.XXXXXX")
trap 'rm -rf "$H_TMP"' EXIT
export STUB_LOG="$H_TMP/calls.log" PRIVATE="" DENIED=""
B="$H_TMP/bin"; mkdir -p "$B"
# curl falso: /token devolve token salvo se o repositório não estiver em $PRIVATE; manifesto 200 salvo em $DENIED.
cat >"$B/curl" <<'EOF'
#!/bin/sh
echo "curl $*" >>"$STUB_LOG"
for a in "$@"; do url=$a; done
case "$url" in
  *"/token?scope=repository:"*)
    r=${url#*repository:}; r=${r%:pull}
    case " $PRIVATE " in *" $r "*) echo '{"errors":[{"code":"DENIED"}]}'; exit 22 ;; esac
    echo '{"token":"anon-'"$r"'"}' ;;
  *"/manifests/"*)
    r=${url#https://*/v2/}; r=${r%/manifests/*}
    case " $DENIED " in *" $r "*) printf 401 ;; *) printf 200 ;; esac ;;
esac
EOF
chmod +x "$B/curl"
export PATH="$B:$PATH"

D=sha256:$(printf '%064d' 0)
REL="$H_TMP/release.env"
for n in GATE:gate WAF:waf TELEMETRY:telemetry TRAP:trap CONSOLE:console COLLECTOR:collector KEYCLOAK:keycloak CLI:cli ENROLL:enroll; do
  echo "POSSESSIO_${n%%:*}_IMAGE=ghcr.io/dono/repo/${n#*:}@$D"
done >"$REL"

h_run sh "$C/check-public.sh" "$REL"
h_expect "todas públicas: passa" 0
[ "$(printf '%s\n' "$H_OUT" | grep -c 'baixa sem login')" = 9 ] && h_pass "as 9 imagens conferidas" || h_failed "as 9 imagens conferidas" "$H_OUT"
grep -q -- "-H Authorization: Bearer anon-dono/repo/gate" "$STUB_LOG" && h_pass "manifesto lido com o token anônimo" || h_failed "manifesto lido com o token anônimo" "$(cat "$STUB_LOG")"
grep -q "manifests/$D" "$STUB_LOG" && h_pass "manifesto pedido pelo digest do release.env" || h_failed "manifesto pedido pelo digest" "$(cat "$STUB_LOG")"

PRIVATE="dono/repo/console" h_run sh "$C/check-public.sh" "$REL"
h_expect "imagem privada reprova" 1
printf '%s' "$H_OUT" | grep -q "ghcr.io/dono/repo/console privada" && h_pass "diz qual imagem está privada" || h_failed "diz qual imagem está privada" "$H_OUT"

DENIED="dono/repo/cli" h_run sh "$C/check-public.sh" "$REL"
h_expect "manifesto negado reprova" 1
printf '%s' "$H_OUT" | grep -q "cli@$D sem download anônimo (HTTP 401)" && h_pass "diz o código do manifesto negado" || h_failed "diz o código do manifesto negado" "$H_OUT"

grep -v "/waf@" "$REL" >"$H_TMP/sem-waf.env"
h_run sh "$C/check-public.sh" "$H_TMP/sem-waf.env"
h_expect "imagem do build.sh fora do release.env reprova" 1
printf '%s' "$H_OUT" | grep -q "waf fora do" && h_pass "diz qual imagem falta" || h_failed "diz qual imagem falta" "$H_OUT"

h_run sh "$C/check-public.sh" "$H_TMP/nao-existe.env"
h_expect "sem release.env para com código 2" 2

echo "check-public.test.sh: $((H_COUNT - H_FAILS))/$H_COUNT"
[ "$H_FAILS" -eq 0 ]

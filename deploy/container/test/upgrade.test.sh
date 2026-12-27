#!/usr/bin/env bash
# Copyright 2026 Under Protection
# SPDX-License-Identifier: AGPL-3.0-only
#
# BK-CD87, BK-CD88, ST-1294: o instalador rodado sobre uma instalação que já existe mantém a configuração, não derruba a pilha,
# e volta para a versão de antes quando a nova não sobe. systemctl por stub.
. "$(cd "$(dirname "$0")" && pwd)/../../hardening/test/lib.sh"
h_sandbox
# date -d e ls --time-style (stale do apply, BK-CD90) são do GNU: fora do Linux, gdate e gls fazem o mesmo papel no teste.
if [ "$(uname -s)" != Linux ]; then
  mkdir -p "$H_TMP/gnu"; for g in date ls stat; do command -v "g$g" >/dev/null && ln -sf "$(command -v "g$g")" "$H_TMP/gnu/$g"; done; PATH="$H_TMP/gnu:$PATH"
  # find -newerct @SEGUNDOS: o find do BSD só lê a data por extenso (hora local).
  if command -v gdate >/dev/null && ! command -v gfind >/dev/null; then
    printf '%s\n' '#!/bin/sh' 'for a in "$@"; do shift; case "$a" in @[0-9]*) a=$(gdate -d "$a" "+%Y-%m-%d %H:%M:%S") ;; esac; set -- "$@" "$a"; done' 'exec /usr/bin/find "$@"' >"$H_TMP/gnu/find"
    chmod +x "$H_TMP/gnu/find"
  fi
fi
C="$H_ROOT/deploy/container" UP_ROOT="$H_TMP/raiz"
. "$C/lib/upgrade.sh"
mkdir -p "$H_TMP/bin" "$UP_CONF" "$UP_INST" "$UP_ROOT/etc/systemd/system"
printf '#!/bin/sh\necho "systemctl $*" >>"$STUB_LOG"\n' >"$H_TMP/bin/systemctl"; chmod +x "$H_TMP/bin/systemctl"; PATH="$H_TMP/bin:$PATH"
yes() { local d=$1; shift; "$@" && h_pass "$d" || h_failed "$d"; }
no() { local d=$1; shift; "$@" && h_failed "$d" || h_pass "$d"; }

echo "== instalação que já existe"
no "host novo: instalação do zero" up_installed
for f in apps.env possessio-gate.json; do echo x >"$UP_CONF/$f"; done
no "instalação que parou no meio: continua do zero" up_installed
echo x >"$UP_CONF/envoy.yaml"; yes "configuração inteira: é atualização" up_installed

echo "== unidade da pilha"
u="$UP_ROOT/etc/systemd/system/possessio-stack.service"
up_wants; h_not_called "sem unidade: nada" "daemon-reload"
printf '[Unit]\nRequires=docker.service\nAfter=docker.service\n' >"$u"; up_wants
grep -qx 'Wants=docker.service' "$u" && ! grep -q Requires "$u" && h_pass "deixa de exigir o Docker" || h_failed "unidade" "$(cat "$u")"
h_called "e o systemd relê" "systemctl daemon-reload"
: >"$STUB_LOG"; up_wants; h_not_called "já certa: nada" "daemon-reload"

echo "== certificado público"
crt() { openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days "$2" -subj "/CN=$3" -addext "subjectAltName=DNS:app.example.com" -keyout "$H_TMP/$1.key" -out "$H_TMP/$1.crt" 2>/dev/null; }
crt real 60 app.example.com; crt old 30 app.example.com; crt new 90 app.example.com; crt test 60 "possessio-edge (teste)"
stays() { up_edge_stays "$H_TMP/$1.crt" "$H_TMP/$1.key" "$2" "$H_TMP/${3:-nada}.crt" "${4:-}"; }
no "sem certificado instalado: instala" stays nada selfsigned
yes "certificado de verdade não é trocado pelo de teste" stays real selfsigned
yes "arquivo respondido que vence antes: fica o instalado" stays real files old
yes "o mesmo arquivo: fica" stays real files real
no "arquivo renovado: entra" stays real files new
yes "o de teste fica" stays test selfsigned
no "o de teste sem o nome da matrícula é refeito" stays test selfsigned "" enroll.example.com
yes "com o nome, fica" stays test selfsigned "" app.example.com
yes "o de verdade nunca é refeito pela matrícula" stays real selfsigned "" enroll.example.com

echo "== subida e volta"
ver() { mkdir -p "$UP_INST/$1/deploy/hardening/compose"; printf '#!/bin/sh\necho "start %s [$*]" >>"$STUB_LOG"\nexit %s\n' "$1" "$2" >"$UP_INST/$1/deploy/hardening/compose/start.sh"; chmod +x "$UP_INST/$1/deploy/hardening/compose/start.sh"; }
go_up() { : >"$STUB_LOG"; ln -sfn "$1" "$UP_INST/current"; up_start "$2"; RC=$?; GOT="$RC $(up_version) $(tr '\n' ';' <"$STUB_LOG")"; }
is() { [ "$GOT" = "$2" ] && h_pass "$1" || h_failed "$1" "$GOT"; }
ver 0.1.0 0; ver 0.2.0 0
go_up 0.2.0 0.1.0; is "sobe a pilha inteira, sem lista de serviços" "0 0.2.0 start 0.2.0 [];"
ver 0.2.0 1; go_up 0.2.0 0.1.0; is "a nova não sobe: a de antes volta, e é erro" "1 0.1.0 start 0.2.0 [];start 0.1.0 [];"
go_up 0.2.0 0.2.0; is "mesma versão: não há para onde voltar" "1 0.2.0 start 0.2.0 [];"
ver 0.1.0 1; go_up 0.2.0 0.1.0; is "nem a de antes: saída própria" "2 0.1.0 start 0.2.0 [];start 0.1.0 [];"

echo "== borda"
mkdir -p "$UP_INST/0.2.0/deploy/container"; ln -sfn 0.2.0 "$UP_INST/current"
printf '#!/bin/sh\necho "apps $* $POSSESSIO_EDGE_RESTART" >>"$STUB_LOG"\n[ -z "${NOVA:-}" ] || echo nova >"%s"\n' "$UP_CONF/envoy.yaml" >"$UP_INST/0.2.0/deploy/container/apps.sh"
: >"$STUB_LOG"; up_edge; h_called "refeita do apps.env, sem recriar o Envoy na hora" "apps refresh $UP_CONF/apps.env true"
[ ! -e "$UP_CONF/envoy-recreate.pending" ] && h_pass "igual: o Envoy fica" || h_failed "pendência sem mudança"
NOVA=1 up_edge; [ -e "$UP_CONF/envoy-recreate.pending" ] && h_pass "mudou: o Envoy é trocado na subida" || h_failed "mudança sem pendência"

echo "== volta com a borda de antes"
# start.sh de mentira que anota a borda que encontrou e consome a marca de recriar o Envoy, como o de verdade: a
# versão de antes tem de subir com a borda dela, e com o Envoy marcado de novo para ser recriado.
vb() { mkdir -p "$UP_INST/$1/deploy/hardening/compose"; printf '#!/bin/sh\necho "start %s borda=$(cat "%s") marca=$([ -e "%s" ] && echo sim || echo nao)" >>"$STUB_LOG"\nrm -f "%s"\nexit %s\n' "$1" "$UP_CONF/envoy.yaml" "$UP_CONF/envoy-recreate.pending" "$UP_CONF/envoy-recreate.pending" "$2" >"$UP_INST/$1/deploy/hardening/compose/start.sh"; chmod +x "$UP_INST/$1/deploy/hardening/compose/start.sh"; }
antes() { echo antes >"$UP_CONF/envoy.yaml"; rm -f "$UP_CONF/envoy-recreate.pending" "$UP_CONF/envoy.yaml.antes-da-troca"; ln -sfn 0.2.0 "$UP_INST/current"; NOVA=1 up_edge; }
vb 0.1.0 0; vb 0.2.0 1; antes; go_up 0.2.0 0.1.0
is "a nova não sobe: a de antes sobe com a borda de antes e o Envoy marcado" "1 0.1.0 start 0.2.0 borda=nova marca=sim;start 0.1.0 borda=antes marca=sim;"
[ "$(cat "$UP_CONF/envoy.yaml")" = antes ] && h_pass "envoy.yaml de volta ao original" || h_failed "envoy.yaml ficou com a borda nova"
[ ! -e "$UP_CONF/envoy.yaml.antes-da-troca" ] && h_pass "cópia da borda de antes some depois da volta" || h_failed "cópia ficou depois da volta"
vb 0.2.0 0; antes; go_up 0.2.0 0.1.0
is "a nova sobe: fica a borda nova" "0 0.2.0 start 0.2.0 borda=nova marca=sim;"
[ ! -e "$UP_CONF/envoy.yaml.antes-da-troca" ] && h_pass "cópia some quando a nova sobe" || h_failed "cópia ficou depois da subida"
vb 0.2.0 1; vb 0.1.0 1; antes; go_up 0.2.0 0.1.0
is "nem a de antes: tentou com a borda de antes" "2 0.1.0 start 0.2.0 borda=nova marca=sim;start 0.1.0 borda=antes marca=sim;"
vb 0.2.0 1; vb 0.1.0 0; echo antes >"$UP_CONF/envoy.yaml"; rm -f "$UP_CONF/envoy-recreate.pending"; NOVA='' up_edge; go_up 0.2.0 0.1.0  # NOVA vazio à vista: no sh o NOVA=1 de antes fica
is "borda igual: a volta não marca o Envoy" "1 0.1.0 start 0.2.0 borda=antes marca=nao;start 0.1.0 borda=antes marca=nao;"

echo "== ordem no assistente"
W="$C/wizard.sh"; n() { grep -nF "$1" "$W" | head -1 | cut -d: -f1; }
before() { local a b; a=$(n "$2") b=$(n "$3"); [ -n "$a" ] && [ -n "$b" ] && [ "$a" -lt "$b" ] && h_pass "$1" || h_failed "$1" "${a:-ausente} ${b:-ausente}"; }
before "unidade corrigida antes de atualizar o sistema" 'up_wants' 'ui_step 2 '
before "e a versão de antes lida antes de o link mudar" 'prev_ver=$(up_version)' 'install.sh" apply'
before "gate.json só é gerado quando não há instalação" 'if [ "$over" = 1 ]; then up_edge' 'apps.sh" render'
before "parou antes da troca: volta a apontar para a de antes" '[ "$over" = 0 ] || back=$prev_ver' 'install.sh" apply'
awk '/^back=""$/{b=NR} /then up_start/{u=NR} END{exit !(b && u == b + 1)}' "$W" && h_pass "e só até a troca começar" || h_failed "back na troca"
grep -q 'up_start "$prev_ver"' "$W" && h_pass "sobe com volta" || h_failed "assistente sem up_start"
grep -q '\[ -f "$SEC/redis-users.acl" \] ||' "$W" && h_pass "usuários do Redis ficam" || h_failed "redis-users.acl regravado"

grep 'gate_txt=' "$W" | grep -q 'apps.env' && h_failed "resumo tira os modos do gate do apps.env" || h_pass "o resumo não conta modos que o gate.json pode ter mudado"

echo "== possessio-gate.json no apps.sh apply"
P="$H_TMP/conf"; mkdir -p "$P"; G="$P/possessio-gate.json"
printf 'POSSESSIO_APPS=1\nPOSSESSIO_APP_1_NAME=loja\nPOSSESSIO_APP_1_HOST=loja.example.com\nPOSSESSIO_APP_1_UPSTREAM=http://10.0.0.10:80\nPOSSESSIO_APP_1_PREFIX=/\nPOSSESSIO_APP_1_MODE=enforce\n' >"$P/apps.env"
keep() { sh "$C/apps.sh" render "$P/apps.env" "$H_TMP/g.json" "$H_TMP/e.yaml" >/dev/null 2>&1 || return 9; H_OUT=$(POSSESSIO_CONFIG_DIR="$P" sh "$C/apps.sh" keep-gate "$P/apps.env" "$H_TMP/g.json" 2>&1); H_RC=$?; }
q() { python3 -I -c 'import json,sys; d=json.load(open(sys.argv[1])); print(eval(sys.argv[2]))' "$H_TMP/g.json" "$1" 2>&1; }
keep; [ "$H_RC" = 0 ] && [ "$(q 'd["token"]["jwks"]["keys"]')" = "[]" ] && h_pass "primeira vez: o gerado" || h_failed "sem arquivo" "$H_RC $H_OUT"
cat >"$G" <<'J'
{"token": {"issuer":"https://idp.example.com/a\"b{", "audience":"api",
   "jwks": { "keys": [ {"kty":"EC","kid":"k}1"} ] } },
 "routes": [ {"id":"velha","mode":"monitor"} ], "defaultOrigin":"https://velha.example.com",
 "reonboard" : { "store": { "file": "/x" } }, "maxTokens": 3 }
J
keep; [ "$H_RC" = 0 ] && [ "$(q 'd["token"]["jwks"]["keys"][0]["kid"], d["token"]["issuer"]')" = "('k}1', 'https://idp.example.com/a\"b{')" ] && h_pass "chaves do provedor de identidade ficam" || h_failed "token" "$H_RC $H_OUT $(q 'd["token"]')"
[ "$(q '[r["id"] for r in d["routes"]], d["defaultOrigin"]')" = "(['loja', 'velha'], 'https://loja.example.com')" ] && h_pass "rotas e origem vêm do apps.env" || h_failed "rotas" "$(q 'd["routes"]')"
[ "$(q 'd["reonboard"]["store"]["file"], d["maxTokens"], "gate" in d')" = "('/x', 3, True)" ] && h_pass "o que só o operador pôs fica, e o que faltava entra" || h_failed "extras" "$(cat "$H_TMP/g.json")"
# Rotas postas à mão (ST-1294): ficam enquanto a aplicação existe.
printf '%s' "$H_OUT" | grep -q 'rota "velha", posta à mão' && h_failed "aviso sem aplicação trocada" "$H_OUT" || h_pass "rota sem aplicação própria não é dada por perdida"
cp "$P/apps.env" "$H_TMP/apps.bak"; awk '/MODE=enforce$/ { sub(/MODE=enforce$/, "MODE=monitor"); print; print "POSSESSIO_APP_1_OWNER=a@example.com"; print "POSSESSIO_APP_1_SET_AT=2026-12-01T00:00:00Z"; print "POSSESSIO_APP_1_EXPIRES=2026-12-20T00:00:00Z"; next } { print }' "$H_TMP/apps.bak" >"$P/apps.env"
printf '%s\n' '{"routes":[{"id":"loja","match":"/**","mode":"enforce","backend":"loja"},{"id":"conta","match":"/conta/**","backend":"loja","require":"dpop","x":[1,{"y":"]"}]},{"id":"orfa","match":"/o/**","backend":"outra"}]}' >"$G"; keep
[ "$(q '[r["id"] for r in d["routes"]]')" = "['loja', 'conta']" ] && [ "$(q 'd["routes"][1]["x"][1]["y"], d["routes"][1].get("mode")')" = "(']', None)" ] && h_pass "rota posta à mão fica em bloqueio" || h_failed "rota à mão" "$H_OUT $(cat "$H_TMP/g.json")"
printf '%s' "$H_OUT" | grep -q 'rota "orfa", posta à mão, saiu' && h_pass "rota de aplicação que não existe sai, com aviso" || h_failed "rota órfã" "$H_OUT"
printf '%s' "$H_OUT" | grep -q 'rota "loja", posta à mão' && h_failed "rota gerada dada como posta à mão" "$H_OUT" || h_pass "rota gerada pelo apps.env em uso não é tratada como posta à mão"
cp "$H_TMP/g.json" "$G"; cp "$G" "$H_TMP/antes"; keep; cmp -s "$H_TMP/g.json" "$H_TMP/antes" && h_pass "de novo: igual" || h_failed "não estável" "$(diff "$H_TMP/antes" "$H_TMP/g.json")"
for bad in '{"token": {"issuer": "x"' '[1]' '{"a":1}{' '{"a" 1}' '{"a":1,"a":2}' 'lixo'; do
  printf '%s\n' "$bad" >"$G"; keep; [ "$H_RC" != 0 ] && h_pass "recusado: $bad" || h_failed "aceito: $bad" "$(cat "$H_TMP/g.json")"
done
ap=$(awk '/^  apply\)/,/;;$/' "$C/apps.sh")
printf '%s\n' "$ap" | awk '/keep_gate "\$tmp\/possessio-gate.json"/{k=NR} /install -m 0644 "\$tmp\/\$f"/{i=NR} END{exit !(k && i && k<i)}' && h_pass "o apply usa" || h_failed "apply sem keep_gate"
printf '%s\n' "$ap" | awk '/cp -p "\$CONF\/\$f" "\$CONF\/\$f.prev"/{c=NR} /: >"\$CONF\/envoy-recreate.pending"/{m=NR} /install -m 0644 "\$tmp\/\$f"/{i=NR} END{exit !(c && m && i && c<m && m<i)}' && h_pass "a borda nova é marcada antes de gravada: a troca sabe o que o Envoy leu" || h_failed "apply sem a marca do Envoy"
printf '%s\n' "$ap" | grep -qF 'cmp -s "$tmp/$f" "$CONF/$f" || install -m 0644 "$tmp/$f" "$CONF/$f"' && printf '%s\n' "$ap" | grep -q '^    for f in apps.env possessio-gate.json envoy.yaml; do$' \
  && h_pass "gate.json igual não é regravado: a troca vê que o gate no ar lê o mesmo (BK-OP125)" || h_failed "apply regrava gate.json igual"

echo "== assistente executado por cima (etapa 7 de verdade)"
# Roda o trecho do wizard.sh que trata apps.env, gate.json e WAF, com /etc/possessio e /srv/possessio numa raiz de teste,
# o apps.sh e o check-edge-tls reais (refresh sem recriar o Envoy). Uma rota posta em bloqueio à mão no gate.json, as
# chaves do provedor de identidade, o cadastro de passkeys e o WAF promovido têm de ficar byte a byte.
R="$H_TMP/wiz"; E="$R/etc/possessio"; mkdir -p "$E" "$R/srv/possessio" "$R/opt/possessio" "$H_TMP/wbin"
ln -sfn "$H_ROOT" "$R/opt/possessio/current"
printf '#!/bin/sh\n[ "$1" = -u ] && { echo 0; exit 0; }\nexec /usr/bin/id "$@"\n' >"$H_TMP/wbin/id"; chmod +x "$H_TMP/wbin/id"
printf 'POSSESSIO_APPS=1\nPOSSESSIO_APP_1_NAME=loja\nPOSSESSIO_APP_1_HOST=loja.example.com\nPOSSESSIO_APP_1_UPSTREAM=http://10.0.0.10:80\nPOSSESSIO_APP_1_PREFIX=/\nPOSSESSIO_APP_1_MODE=monitor\nPOSSESSIO_APP_1_OWNER=ops@example.com\nPOSSESSIO_APP_1_SET_AT=%s\nPOSSESSIO_APP_1_EXPIRES=%s\n' "$(python3 -I -c 'import datetime as d; print(d.datetime.now(d.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"))')" "$(python3 -I -c 'import datetime as d; print((d.datetime.now(d.timezone.utc)+d.timedelta(days=20)).strftime("%Y-%m-%dT%H:%M:%SZ"))')" >"$E/apps.env"
sh "$C/apps.sh" render "$E/apps.env" "$E/possessio-gate.json" "$E/envoy.yaml" "$H_ROOT/deploy/hardening/mtls/envoy-production.yaml" >/dev/null 2>&1 \
  || h_failed "render inicial da raiz de teste"
python3 -I - "$E/possessio-gate.json" <<'PY'
import json, sys
p = sys.argv[1]; d = json.load(open(p))
for r in d["routes"]: r["mode"] = "enforce"  # o bloqueio posto à mão
d.setdefault("token", {})["jwks"] = {"keys": [{"kty": "EC", "kid": "idp-1", "crv": "P-256", "x": "AA", "y": "BB"}]}
d["token"]["issuer"] = "https://idp.example.com/realm"
d["passkeys"] = {"store": {"file": "/var/lib/possessio/passkeys.json"}}
json.dump(d, open(p, "w"), indent=1)
PY
printf '{"mode":"enforce"}\n' >"$E/possessio-waf.json"
for f in possessio-gate.json possessio-waf.json apps.env; do cp -p "$E/$f" "$H_TMP/antes.$f"; done
step=$(sed -n '/^if \[ -s \/etc\/possessio\/apps.env \]; then$/,/check-edge-tls.sh" - <\/etc\/possessio\/envoy.yaml/p' "$C/wizard.sh" \
  | sed -e "s#/etc/possessio#$E#g" -e "s#/srv/possessio#$R/srv/possessio#g" -e 's/ -o 65532 -g 65532//')
[ -n "$step" ] && printf '%s\n' "$step" | grep -q 'up_edge' && h_pass "trecho da etapa 7 achado no assistente" || h_failed "trecho da etapa 7 não achado"
cat >"$H_TMP/etapa7.sh" <<EOF
over=1 HERE="$C" CUR="$H_ROOT" UI_LOG="${ETAPA7_LOG:-$H_TMP/etapa7.log}" UP_ROOT="$R"; export POSSESSIO_CONFIG_DIR="$E" POSSESSIO_PKI_DIR="$E/pki"
ui_info() { :; }; die() { echo "die: \$1" >&2; exit 1; }
. "$C/lib/upgrade.sh"
$step
EOF
H_OUT=$(env PATH="$H_TMP/wbin:$PATH" sh "$H_TMP/etapa7.sh" 2>&1); H_RC=$?
h_expect "etapa 7 por cima termina" 0 ""
for f in possessio-gate.json possessio-waf.json apps.env; do
  cmp -s "$E/$f" "$H_TMP/antes.$f" && h_pass "por cima: $f igual, byte a byte" || h_failed "por cima: $f mudou" "$(diff "$H_TMP/antes.$f" "$E/$f" | head -20)"
done
grep -q '"mode": "enforce"' "$E/possessio-gate.json" && grep -q 'idp-1' "$E/possessio-gate.json" && grep -q passkeys "$E/possessio-gate.json" \
  && h_pass "a rota segue em bloqueio, com as chaves do provedor e as passkeys" || h_failed "gate.json perdeu bloqueio, chaves ou passkeys"

echo "== apply não afrouxa sem pedir (BK-CD89)"
# Gate em uso com a rota loja em enforce (sem "mode"); o apps.env que diz monitor para antes de qualquer pergunta, com o
# nome da rota e o comando de demote. Com --allow-demote, ou apertando, passa da trava e chega à confirmação.
A="$H_TMP/ap"; mkdir -p "$A"; cp "$E/apps.env" "$A/apps.env.mon"
sed 's/^POSSESSIO_APP_1_MODE=monitor$/POSSESSIO_APP_1_MODE=enforce/' "$E/apps.env" >"$A/apps.env.enf"
sh "$C/apps.sh" render "$A/apps.env.enf" "$A/gate.enf" "$A/e.yaml" >/dev/null 2>&1; sh "$C/apps.sh" render "$A/apps.env.mon" "$A/gate.mon" "$A/e.yaml" >/dev/null 2>&1
ap() { # ap <gate em uso> <apps.env> [opções]: o apply até a confirmação (sem terminal ele para em "nada mudou")
  mkdir -p "$A/conf"; cp "$1" "$A/conf/possessio-gate.json"; cp "$E/envoy.yaml" "$A/conf/envoy.yaml"; local f=$2; shift 2
  H_OUT=$(env PATH="$H_TMP/wbin:$PATH" POSSESSIO_CONFIG_DIR="$A/conf" POSSESSIO_PKI_DIR="$A/conf/pki" sh "$C/apps.sh" apply "$f" "$@" </dev/null 2>&1); H_RC=$?
}
ap "$A/gate.enf" "$A/apps.env.mon"
h_expect "enforce → monitor: para" 1 "a rota loja está em bloqueio (enforce)"
printf '%s\n' "$H_OUT" | grep -q "apps.sh demote loja --owner" && ! printf '%s\n' "$H_OUT" | grep -q '== o que muda' && h_pass "e mostra o demote, antes de qualquer pergunta" || h_failed "mensagem do demote" "$H_OUT"
cmp -s "$A/conf/possessio-gate.json" "$A/gate.enf" && h_pass "e o gate em uso fica" || h_failed "gate mudou na recusa"
ap "$A/gate.enf" "$A/apps.env.mon" --allow-demote
printf '%s\n' "$H_OUT" | grep -q '== o que muda' && ! printf '%s\n' "$H_OUT" | grep -q 'está em bloqueio' && h_pass "com --allow-demote: segue" || h_failed "--allow-demote não passou" "$H_OUT"
ap "$A/gate.mon" "$A/apps.env.enf"
printf '%s\n' "$H_OUT" | grep -q '== o que muda' && ! printf '%s\n' "$H_OUT" | grep -q 'está em bloqueio' && h_pass "monitor → enforce: apertar segue sem trava" || h_failed "apertar travou" "$H_OUT"
ap "$A/gate.mon" "$A/apps.env.mon"
printf '%s\n' "$H_OUT" | grep -q '== o que muda' && h_pass "monitor → monitor: segue" || h_failed "monitor travou" "$H_OUT"
tr -d '\n' <"$A/gate.enf" | sed 's/"id":"loja"/ "id" : "loja" ,\n "mode" : "enforce"/' >"$A/gate.pretty"
ap "$A/gate.pretty" "$A/apps.env.mon"
h_expect "enforce escrito por extenso e com espaços: também para" 1 "a rota loja está em bloqueio"
# Rota à mão com lista e objeto dentro, antes da gerada: não esconde a gerada da trava.
printf '%s' '{"routes":[{"id":"conta","match":"/c/**","backend":"loja","x":["]}",{"y":[1]}]},{"id":"loja","match":"/**","backend":"loja"}]}' >"$A/gate.nest"
ap "$A/gate.nest" "$A/apps.env.mon"; h_expect "rota com aninhamento não esconde a seguinte" 1 "a rota loja está em bloqueio"
ap "$A/gate.enf" "$A/apps.env.mon" --bogus; h_expect "opção desconhecida é erro de uso" 2 ""
grep -q 'run_apply "$tmp/apps.env" $mc_yes --allow-demote' "$C/apps.sh" && grep -q 'run_apply "$tmp/apps.env" $u_yes --allow-demote' "$C/apps.sh" \
  && h_pass "demote e undo afrouxam de propósito" || h_failed "demote ou undo sem --allow-demote"

echo "== apply só troca o que mudou (BK-CD90)"
# Pacote de mentira com o start.sh que anota os argumentos; o contêiner no ar começou em $UP_AT.
B="$H_TMP/pac"; mkdir -p "$B" "$A/data"; cp -R "$H_ROOT/deploy" "$B/deploy"
printf '#!/bin/sh\n[ "$1" = --gate-jwks ] && { echo "{\\"keys\\":[{\\"kty\\":\\"EC\\"}]}"; exit 0; }\necho "$*" >>"$START_LOG"\nexit "${START_RC:-0}"\n' >"$B/deploy/hardening/compose/start.sh"
printf '#!/bin/sh\ncase "$1" in ps) echo "${UP_ID-abc}" ;; inspect) echo "$UP_AT" ;; esac\n' >"$H_TMP/wbin/docker"
printf '#!/bin/sh\nexit 1\n' >"$H_TMP/wbin/ufw"; cp "$H_TMP/wbin/ufw" "$H_TMP/wbin/firewall-cmd"
printf '#!/bin/sh\nfor a in "$@"; do shift; case "$a" in -o|-g) skip=1; continue ;; esac; [ -n "$skip" ] && { skip=""; continue; }; set -- "$@" "$a"; done\nexec /usr/bin/install "$@"\n' >"$H_TMP/wbin/install"
chmod +x "$H_TMP/wbin"/* "$B/deploy/hardening/compose/start.sh"
D="$A/conf2"; mkdir -p "$D"
swap() { # swap <apps.env>: apply --yes na pasta $D; o que o start.sh recebeu fica em $GOT
  : >"$A/start.log"
  H_OUT=$(env PATH="$H_TMP/wbin:$PATH" START_LOG="$A/start.log" POSSESSIO_CONFIG_DIR="$D" POSSESSIO_PKI_DIR="$D/pki" POSSESSIO_DATA_DIR="$A/data" \
    sh "$B/deploy/container/apps.sh" apply "$1" --yes --allow-demote </dev/null 2>&1); H_RC=$?
  GOT=$(tr '\n' ';' <"$A/start.log")
}
swant() { [ "$H_RC" = 0 ] && [ "$GOT" = "$2" ] && h_pass "$1" || h_failed "$1" "rc=$H_RC, foi: $GOT | $H_OUT"; }
soon=$(date -u -d '+1 hour' +%Y-%m-%dT%H:%M:%SZ) old=2020-01-01T00:00:00Z
export UP_AT=$soon
swap "$A/apps.env.mon"; swant "primeira vez: a borda nova, marcada, recria o Envoy; o resto só se o Compose vê diferença" "--force-recreate envoy console;gate;relay-loja envoy;"
rm -f "$D/envoy-recreate.pending"; ls -l --time-style=full-iso "$D"/*.json "$D"/*.yaml "$D/apps.env" >"$A/ls1"; cp "$D/envoy.yaml" "$D/envoy.yaml.prev"; echo antes >"$D/apps.env.prev"
swap "$A/apps.env.mon"; swant "nada mudou: gate, Envoy e relay não são forçados" "--force-recreate console;envoy gate;relay-loja envoy;"
[ ! -e "$D/envoy-recreate.pending" ] && ls -l --time-style=full-iso "$D/possessio-gate.json" "$D/envoy.yaml" "$D/apps.env" | while read -r l; do grep -qF -- "$l" "$A/ls1" || exit 1; done \
  && [ "$(cat "$D/apps.env.prev")" = antes ] && h_pass "e nenhum arquivo igual é regravado, nem a .prev" || h_failed "arquivo regravado"
UP_AT=$old; swap "$A/apps.env.mon"; swant "gate e Envoy mais velhos que o arquivo (mudança à mão, apply que parou): são trocados" "--force-recreate envoy gate console;--force-recreate relay-loja;relay-loja envoy;"
UP_AT=$soon; export UP_ID=""; swap "$A/apps.env.mon"; swant "contêiner que não está no ar: recriado" "--force-recreate envoy gate console;--force-recreate relay-loja;relay-loja envoy;"; unset UP_ID
export START_RC=1; swap "$A/apps.env.mon"; [ "$H_RC" != 0 ] && h_pass "start.sh que falha: o apply falha" || h_failed "falha engolida"; unset START_RC UP_AT

h_cleanup
h_done

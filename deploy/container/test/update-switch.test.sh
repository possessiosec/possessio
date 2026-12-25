#!/usr/bin/env bash
# Copyright 2026 Under Protection
# SPDX-License-Identifier: AGPL-3.0-only
# BK-OP60, BK-RSUP20, ST-1191, ST-1193: a troca de versão do update.sh não deixa contêiner da versão nova no ar depois da
# volta, não toca em contêiner de mais ninguém, e atualiza a ponte do suporte remoto já instalada. Docker por stub.
. "$(cd "$(dirname "$0")" && pwd)/../../hardening/test/lib.sh"
h_sandbox
U="$H_ROOT/deploy/container/update.sh"
D=sha256:$(printf '%064d' 0)
mkdir -p "$H_TMP/bin"
# docker de mentira: a lista de contêineres vem de $PS (id|serviço|arquivos do compose).
cat >"$H_TMP/bin/docker" <<'S'
#!/bin/sh
echo "docker $*" >>"$STUB_LOG"
case "$1" in
  ps) cut -d'|' -f1 "$PS" ;;
  inspect) for id; do :; done; awk -F'|' -v i="$id" '$1 == i {print $2 " " $3}' "$PS" ;;
esac
S
cat >"$H_TMP/bin/runner" <<'S'
#!/bin/sh
echo "runner $1 ${2##*/}" >>"$STUB_LOG"
[ "${2##*/}" != "${BROKEN:-}" ]
S
chmod +x "$H_TMP/bin/docker" "$H_TMP/bin/runner"
export PATH="$H_TMP/bin:$PATH" PS="$H_TMP/ps" POSSESSIO_UPDATE_RUNNER="$H_TMP/bin/runner" POSSESSIO_UPDATE_ENV=/dev/null POSSESSIO_UPDATE_SETTLE=0

fresh() { # duas versões guardadas: a 0.1.0 sem history, a 0.2.0 com
  T="$H_TMP/$1"; I="$T/opt"; mkdir -p "$T/etc" "$T/upd/switch" "$T/sbin"
  export POSSESSIO_INSTALL_ROOT="$I" POSSESSIO_UPDATE_DIR="$T/upd" POSSESSIO_CONFIG_DIR="$T/etc" POSSESSIO_HOST_ENV="$T/etc/host.env" POSSESSIO_SUPPORT_SBIN="$T/sbin"
  echo POSSESSIO_SIGNER_IDENTITY=^https://ci.example.com/rel >"$T/etc/host.env"
  printf 'services:\n  relay-loja:\n    image: x\n' >"$T/etc/compose.relay.yaml"
  for v in 0.1.0 0.2.0; do
    c="$I/$v/deploy/hardening/compose"; mkdir -p "$c" "$I/$v/remote-support"; echo "$D" >"$I/$v/.release-digest"
    printf 'services:\n  gate:\n    image: x\n  envoy:\n    image: x\nnetworks:\n  history:\n    internal: true\n' >"$c/compose.production.yaml"
    printf 'services:\n  trap:\n    image: x\n' >"$c/compose.trap.yaml"
    # instalador de mentira da ponte
    # shellcheck disable=SC2016 # expandido pelo instalador, não aqui
    printf '#!/bin/sh\n# --upgrade)\necho "bridge %s $*" >>"$STUB_LOG"\n[ -z "${BRIDGE_BAD:-}" ] || { echo "ASSINATURA DO PACOTE INVÁLIDA"; exit 1; }\necho "ponte atualizada"\n' "$v" >"$I/$v/remote-support/possessio-remote-support-install.sh"
  done
  printf 'services:\n  history:\n    image: x\n' >"$I/0.2.0/deploy/hardening/compose/compose.novo.yaml"
  n="$I/0.2.0/deploy/hardening/compose/compose.production.yaml"
  cat >"$PS" <<E
aaa1|gate|$n
aaa2|history|$n
aaa3|trap|$n,$I/0.2.0/deploy/hardening/compose/compose.trap.yaml
aaa4|relay-loja|$n,$T/etc/compose.relay.yaml
bbb1|history|/srv/outra/compose/compose.yaml
bbb2|antigo|$I/0.1.0/deploy/hardening/compose/compose.production.yaml
E
  : >"$STUB_LOG"
}
ask() { printf '{\n  "seq": 1,\n  "action": "%s",\n  "version": "%s",\n  "digest": "%s"\n}\n' "$1" "$2" "$D" >"$T/upd/switch/request-1.json"; }
only_history() {
  h_called "$1: o contêiner só da versão nova para" "docker stop -t 30 aaa2"; h_called "$1: e sai" "docker rm -f aaa2"
  [ "$(grep -c 'docker rm' "$STUB_LOG")" = 1 ] && h_pass "$1: serviço comum, trap, relay e outra pilha ficam" || h_failed "$1: removeu demais" "$(grep 'docker rm' "$STUB_LOG")"
  h_not_called "$1: nunca --remove-orphans" "remove-orphans"
}

fresh a; ln -s 0.2.0 "$I/current"; ask rollback 0.1.0
h_run sh "$U" exec; h_expect "volta pedida pela guarda" 0 "history parado e removido: a versão 0.1.0 não tem esse serviço"
[ "$(readlink "$I/current")" = 0.1.0 ] && h_pass "current -> 0.1.0" || h_failed "current"
only_history "volta pedida"
fresh b; ln -s 0.1.0 "$I/current"; ask canary 0.2.0
BROKEN=0.2.0 h_run sh "$U" exec; h_expect "versão nova que não sobe volta sozinha" 0 "não subiu"
only_history "volta sozinha"
# A versão conferida que ficou sem oferta (BK-OP122) é oferecida de novo; a ruim, a pendente e a de guarda ocupada não.
printf '#!/bin/sh\nprintf "HTTP/2 302\\r\\nlocation: https://github.com/x/y/releases/tag/v0.2.0\\r\\n"\n' >"$H_TMP/bin/curl"; chmod +x "$H_TMP/bin/curl"
export POSSESSIO_HOST_ROOT="$H_TMP/raiz" # como root, o update.sh poria o curl do sistema na frente
fresh again; ln -s 0.1.0 "$I/current"; O="$T/upd/offer.json"
printf '{\n  "phase": "observing"\n}\n' >"$T/upd/state.json"; h_run sh "$U" fetch; [ ! -e "$O" ] && h_pass "guarda ocupada: espera" || h_failed "oferta com a guarda ocupada"
printf '{\n  "phase": "idle"\n}\n' >"$T/upd/state.json"; printf '[\n  {\n    "version": "0.2.0"\n  }\n]\n' >"$T/upd/bad.json"; h_run sh "$U" fetch; [ ! -e "$O" ] && h_pass "versão ruim: não" || h_failed "oferta de versão ruim"
rm "$T/upd/bad.json"; h_run sh "$U" fetch; h_expect "versão esquecida: oferecida de novo" 0 "oferecida de novo"
grep -q "\"version\":\"0.2.0\",\"digest\":\"$D\"" "$O" && h_pass "com o digest conferido" || h_failed "oferta" "$(cat "$O" 2>&1)"
echo intacta >"$O"; h_run sh "$U" fetch; grep -qx intacta "$O" && h_pass "oferta pendente: fica" || h_failed "oferta pendente trocada"
# A versão instalada à mão (BK-OP123) é oferecida à guarda, que ainda responde pela de antes.
fresh hand; ln -s 0.2.0 "$I/current"; O="$T/upd/offer.json"
st() { printf '{\n  "current": {\n    "version": "%s",\n    "digest": "x"\n  },\n%s  "phase": "%s"\n}\n' "$1" "${3:-}" "$2" >"$T/upd/state.json"; }
st 0.1.0 observing; h_run sh "$U" fetch; [ ! -e "$O" ] && h_pass "instalada à mão, guarda ocupada: espera" || h_failed "oferta com a guarda ocupada"
st 0.1.0 idle '  "asked": {
    "version": "0.2.0"
  },
'; h_run sh "$U" fetch; [ ! -e "$O" ] && h_pass "guarda retomando uma troca: espera" || h_failed "oferta com troca pedida"
st 0.2.0 idle; h_run sh "$U" fetch; [ ! -e "$O" ] && h_pass "a guarda já responde por ela: nada" || h_failed "oferta à toa"
st 0.1.0 idle; h_run sh "$U" fetch; grep -qs "\"version\":\"0.2.0\",\"digest\":\"$D\"" "$O" && h_pass "instalada à mão: a guarda assume" || h_failed "sem oferta" "$H_OUT"
fresh c; ln -s 0.1.0 "$I/current"; ask canary 0.2.0
h_run sh "$U" exec; h_expect "troca para a frente" 0 "canary 0.2.0: ok"; h_not_called "troca para a frente não remove nada" "docker rm"
h_not_called "servidor sem a ponte: nada é instalado" "bridge"
# Nome que só começa como um serviço da anterior, ou é o começo de um, sai; rótulo que não é nome de serviço não chega a comando nenhum.
fresh f; ln -s 0.2.0 "$I/current"; ask rollback 0.1.0
printf '%s\n' "aaa5|gate-extra|$n" "aaa6|x;id|$n" "aaa7|envoy|$n" "aaa8|relay|$n" >>"$PS"
h_run sh "$U" exec; h_called "gate-extra não é gate" "docker rm -f aaa5"; h_called "relay não é relay-loja" "docker rm -f aaa8"
h_not_called "rótulo inválido fica" "docker stop -t 30 aaa6"; h_not_called "envoy da anterior fica" "docker rm -f aaa7"
[ "$(grep -c 'docker rm' "$STUB_LOG")" = 3 ] && h_pass "só history, gate-extra e relay saem" || h_failed "remoção" "$(grep 'docker rm' "$STUB_LOG")"
fresh d; ln -s 0.2.0 "$I/current"; ask rollback 0.1.0; rm -rf "$I/0.1.0/deploy"
h_run sh "$U" exec; h_not_called "sem ler o compose da anterior, nada é removido" "docker rm"

# ponte
fresh e; ln -s 0.1.0 "$I/current"; ask canary 0.2.0; : >"$T/sbin/possessio-support-bridge"; chmod +x "$T/sbin/possessio-support-bridge"
h_run sh "$U" exec; h_expect "ponte instalada: atualizada com a pilha" 0 "suporte remoto: ponte atualizada"
h_called "pelo instalador da versão nova, com a identidade do servidor" "bridge 0.2.0 --upgrade --identity ^https://ci.example.com/rel --issuer https://token.actions.githubusercontent.com"
ask rollback 0.1.0; : >"$STUB_LOG"; h_run sh "$U" exec; h_called "na volta, a ponte volta junto" "bridge 0.1.0 --upgrade"
ask canary 0.2.0; : >"$STUB_LOG"; POSSESSIO_UPDATE_KEY=/etc/chave.pub h_run sh "$U" exec; h_called "chave fixada: a mesma do pacote da pilha" "bridge 0.2.0 --upgrade --key /etc/chave.pub"
ask canary 0.2.0; BRIDGE_BAD=1 h_run sh "$U" exec; h_expect "assinatura da ponte inválida: avisa e a pilha fica" 0 "a ponte do suporte remoto não foi atualizada para 0.2.0: ASSINATURA DO PACOTE INVÁLIDA"
grep -q '"ok":true' "$T/upd/switch/result-1.json" && h_pass "a troca da pilha vale" || h_failed "resultado" "$(cat "$T/upd/switch/result-1.json")"
rm -rf "$I/0.2.0/remote-support"; ask canary 0.2.0; h_run sh "$U" exec; h_expect "versão sem o pacote da ponte: avisa" 0 "não traz como atualizar a ponte"

# BK-OP113: o executor só termina depois que a guarda lê a resposta; então, e só então, a guarda da versão nova entra.
printf '#!/bin/sh\necho "systemctl $*" >>"$STUB_LOG"\n' >"$H_TMP/bin/systemctl"; chmod +x "$H_TMP/bin/systemctl"
wait_exec() { # wait_exec <pasta>: pede a 0.2.0 com uma guarda nova à espera de reinício
  fresh "$1"; ln -s 0.1.0 "$I/current"; ask canary 0.2.0; export POSSESSIO_OPS_DIR="$T/ops"; mkdir -p "$T/ops"; : >"$T/ops/.restart"; }
wait_exec q; (until [ -e "$T/upd/switch/result-1.json" ]; do sleep 0.1; done; sleep 1; date +%s%N >"$T/lida"; rm "$T/upd/switch/result-1.json") &
POSSESSIO_UPDATE_SETTLE=20 h_run sh "$U" exec; [ -s "$T/lida" ] && [ "$(date +%s%N)" -gt "$(cat "$T/lida")" ] && h_pass "espera a guarda ler a resposta" || h_failed "saiu antes" "$H_OUT"; wait
h_called "e só então a guarda nova entra" "systemctl restart --no-block possessio-ops.service"; [ ! -e "$T/ops/.restart" ] && h_pass "uma vez" || h_failed "marca ficou"
wait_exec r; POSSESSIO_UPDATE_SETTLE=2 h_run sh "$U" exec; h_not_called "resposta não lida: a guarda não é reiniciada" "systemctl restart"
[ -e "$T/ops/.restart" ] && [ -e "$T/upd/switch/result-1.json" ] && [ ! -e "$T/upd/.update.lock" ] && h_pass "termina, com a resposta no lugar e sem a trava" || h_failed "estado" "$(ls -a "$T/upd" "$T/upd/switch")"
wait_exec s; (until [ -e "$T/upd/switch/result-1.json" ]; do sleep 0.1; done; mkdir "$T/upd/.update.lock"; sed 's/"seq": 1/"seq": 2/' <<<'{"seq": 1}' >"$T/upd/switch/request-2.json") &
POSSESSIO_UPDATE_SETTLE=60 h_run timeout 15 sh "$U" exec; wait; [ "$H_RC" = 0 ] && [ -e "$T/upd/switch/request-2.json" ] && [ -d "$T/upd/.update.lock" ] && h_pass "pedido novo encerra a espera, sem soltar a trava de outro" || h_failed "pedido novo" "$H_RC $H_OUT"
h_not_called "nem reiniciar a guarda com pedido à espera" "systemctl restart"

h_cleanup
printf 'update-switch.test.sh: %d checagens, %d falhas\n' "$H_COUNT" "$H_FAILS"
[ "$H_FAILS" -eq 0 ]

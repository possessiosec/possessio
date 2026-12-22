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
export PATH="$H_TMP/bin:$PATH" PS="$H_TMP/ps" POSSESSIO_UPDATE_RUNNER="$H_TMP/bin/runner" POSSESSIO_UPDATE_ENV=/dev/null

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

h_cleanup
printf 'update-switch.test.sh: %d checagens, %d falhas\n' "$H_COUNT" "$H_FAILS"
[ "$H_FAILS" -eq 0 ]

#!/usr/bin/env bash
# Copyright 2026 Under Protection
# SPDX-License-Identifier: AGPL-3.0-only
#
# Asserções mínimas para os testes shell do hardening (bash 3.2, sem bats).

# Estes testes são bash. Rodados com sh (no macOS, bash em modo POSIX; no Linux, dash), `VAR=x funcao` deixa VAR posta
# depois da função e outras regras mudam, e o resultado passaria a depender do shell de quem rodou: recomeça em bash.
if [ -z "${BASH_VERSION:-}" ] || case ":${SHELLOPTS:-}:" in *:posix:*) true ;; *) false ;; esac; then
  if [ -n "${H_REEXEC:-}" ]; then echo "lib.sh: o bash continua em modo POSIX (POSIXLY_CORRECT?); rode com bash" >&2; exit 2; fi
  H_REEXEC=1 exec bash "$0" "$@"
fi
unset H_REEXEC

H_ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)
H_DIR="$H_ROOT/deploy/hardening"
H_TEST="$H_DIR/test"
H_FAILS=0
H_COUNT=0

# Sandbox por teste: stubs no PATH, ferramentas da CI apontando para os stubs, log de chamadas.
h_sandbox() {
  H_TMP=$(mktemp -d "${TMPDIR:-/tmp}/possessio-hardening.XXXXXX")
  export STUB_LOG="$H_TMP/calls.log"
  : >"$STUB_LOG"
  export POSSESSIO_CI_TOOLS="$H_TEST/stubs"
  export PATH="$H_TEST/stubs:$PATH"
}

h_cleanup() { [ -n "${H_TMP:-}" ] && rm -rf "$H_TMP"; }

# h_run <comando...>: guarda saída (stdout+stderr) em H_OUT e código em H_RC.
h_run() {
  H_OUT=$("$@" 2>&1)
  H_RC=$?
}

# h_env VAR=valor... comando...: as variáveis valem só durante o comando, também quando ele é uma função do teste
# (local -x: vistas pela função e exportadas aos processos dela, desfeitas na volta). Use no lugar de `VAR=x funcao`.
h_env() {
  while [ $# -gt 0 ]; do
    case $1 in [A-Za-z_]*=*) local -x "$1"; shift ;; *) break ;; esac
  done
  "$@"
}

h_pass() { H_COUNT=$((H_COUNT + 1)); printf '  ok    %s\n' "$1"; }

h_failed() {
  H_COUNT=$((H_COUNT + 1))
  H_FAILS=$((H_FAILS + 1))
  printf '  FALHA %s\n' "$1"
  [ -n "${2:-}" ] && printf '%s\n' "$2" | sed 's/^/        /'
}

# h_expect <descrição> <código esperado> [trecho esperado na saída]
h_expect() {
  if [ "$H_RC" != "$2" ]; then
    h_failed "$1" "código $H_RC, esperado $2
$H_OUT"
    return
  fi
  if [ -n "${3:-}" ] && ! printf '%s' "$H_OUT" | grep -F -q -- "$3"; then
    h_failed "$1" "saída sem '$3':
$H_OUT"
    return
  fi
  h_pass "$1"
}

# h_called <descrição> <trecho>: o log dos stubs tem a chamada.
h_called() {
  if grep -F -q -- "$2" "$STUB_LOG"; then h_pass "$1"; else h_failed "$1" "chamada '$2' ausente:
$(cat "$STUB_LOG")"; fi
}

h_not_called() {
  if grep -F -q -- "$2" "$STUB_LOG"; then h_failed "$1" "chamada '$2' não deveria existir"; else h_pass "$1"; fi
}

h_done() {
  h_cleanup
  printf '%s: %d/%d\n' "$(basename "$0")" $((H_COUNT - H_FAILS)) "$H_COUNT"
  [ "$H_FAILS" -eq 0 ]
}

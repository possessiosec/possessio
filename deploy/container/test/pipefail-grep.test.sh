#!/usr/bin/env bash
# Copyright 2026 Under Protection
# SPDX-License-Identifier: AGPL-3.0-only
# pipefail-grep.sh: `algo | grep -q/-m/-L` em script com pipefail é recusado; o resto passa. E o repositório está limpo.
# shellcheck disable=SC2015  # cond && h_pass || h_failed: h_pass só imprime
. "$(cd "$(dirname "$0")" && pwd)/../../hardening/test/lib.sh"
h_sandbox
C="$(cd "$(dirname "$0")" && pwd)/pipefail-grep.sh"
chk() { # chk <conteúdo>: roda o checador numa pasta só com esse script
  rm -rf "$H_TMP/s"; mkdir -p "$H_TMP/s"; printf '%s\n' "$1" >"$H_TMP/s/x.sh"
  H_OUT=$(sh "$C" "$H_TMP/s" 2>&1); H_RC=$?
}
bad() { chk "$2"; [ "$H_RC" = 1 ] && printf '%s' "$H_OUT" | grep -q 'x.sh:' && h_pass "recusado: $1" || h_failed "aceito: $1" "$H_OUT"; }
good() { chk "$2"; [ "$H_RC" = 0 ] && h_pass "aceito: $1" || h_failed "recusado: $1" "$H_OUT"; }
# Montado em uma linha: um `set -o pipefail` no começo de linha deste arquivo faria o checador recusar o próprio teste.
P=$'#!/usr/bin/env bash\nset -euo pipefail'
bad "echo | grep -q" "$P
echo \"\$out\" | grep -q 'nada novo'"
bad "grep -m 1" "$P
docker logs x 2>&1 | grep -m 1 pronto"
bad "grep -L" "$P
find . | grep -L x"
bad "opções juntas (-Eqx)" "$P
tar -tf p | grep -Eqx 'a/b'"
bad "set -o pipefail sozinho" $'#!/usr/bin/env bash\n  set -o pipefail\na |grep -q b'
good "here-string" "$P
grep -q 'nada novo' <<<\"\$out\""
good "|| grep -q não é pipe" "$P
a || grep -q b f"
good "grep -c no fim do pipe" "$P
a | grep -c b"
good "comentário" "$P
# echo x | grep -q x"
good "sem pipefail no arquivo" "#!/bin/sh
echo x | grep -q x"
good "pipefail só dentro de \$( )" "#!/usr/bin/env bash
v=\$(set -o pipefail; a | b)
echo x | grep -q x"
sh "$C" "$H_ROOT" >"$H_TMP/repo.log" 2>&1 && h_pass "o repositório não tem o padrão" || h_failed "padrão no repositório" "$(cat "$H_TMP/repo.log")"
h_cleanup
h_done

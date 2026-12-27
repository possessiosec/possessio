#!/usr/bin/env bash
# Copyright 2026 Under Protection
# SPDX-License-Identifier: AGPL-3.0-only
#
# func-prefix-assign.sh acha `VAR=x funcao` seguida de outra chamada da função sem VAR, e lib.sh deixa os testes
# iguais em bash e em sh (recomeça em bash; h_env no lugar da atribuição antes da função).
. "$(dirname "$0")/../../hardening/test/lib.sh"
h_sandbox
trap h_cleanup EXIT
C="$H_ROOT/deploy/container/test/func-prefix-assign.sh"
D="$H_TMP/caso"

caso() { # caso NOME RC TEXTO: escreve stdin em $D/NOME.sh e confere o check
  mkdir -p "$D"; cat >"$D/$1.sh"
  h_run sh "$C" "$D/$1.sh"; h_expect "$1" "$2" "${3:-}"
}

echo "== func-prefix-assign.sh"
caso vaza 1 "X=... f; a linha 3 chama f sem repor X" <<'EOF'
f() { echo "${X:-}"; }
X=1 f
f
EOF
caso repoe 0 <<'EOF'
f() { :; }
X=1 f
X=2 f
EOF
caso desfaz 0 <<'EOF'
f() { :; }
X=1 f
unset X
f
EOF
caso subshell 0 <<'EOF'
f() { :; }
a=$(X=1 f)
( X=1 f )
f
EOF
caso heredoc 0 <<'EOF'
f() { :; }
cat <<FIM
X=1 f
FIM
f
EOF
caso comentario 0 <<'EOF'
f() { :; }
# uso: g; X=1 f
f
EOF
caso h_env 0 <<'EOF'
f() { :; }
h_env X=1 f
f
EOF
caso comando 0 <<'EOF'
X=1 grep -q a /dev/null
grep -q a /dev/null
EOF
caso dentro-de-funcao 1 "Y=... f" <<'EOF'
f() { :; }
g() { Y=1 f; }
f
EOF
caso if-e-aspas 1 "Z=... f" <<'EOF'
f() { :; }
if Z="a b" f; then :; fi
f
EOF
h_run sh "$C" "$H_ROOT"; h_expect "o repositório não tem nenhum caso" 0

echo "== lib.sh: mesmo resultado em sh e em bash"
cat >"$H_TMP/t.sh" <<EOF
. "$H_ROOT/deploy/hardening/test/lib.sh"
f() { :; }
X=1 f
echo "X=\${X:-vazio} posix=\$(case ":\${SHELLOPTS:-}:" in *:posix:*) echo sim;; *) echo nao;; esac)"
EOF
h_run sh "$H_TMP/t.sh"; h_expect "rodado com sh, recomeça em bash" 0 "X=vazio posix=nao"
h_run bash "$H_TMP/t.sh"; h_expect "rodado com bash, segue" 0 "X=vazio posix=nao"
h_run env POSIXLY_CORRECT=1 bash "$H_TMP/t.sh"; h_expect "bash preso em POSIX não entra em laço" 2 "rode com bash"

echo "== h_env"
f() { echo "função:${V:-} filho:$(sh -c 'echo "${V:-}"')"; }
out=$(h_env V=um f); [ "$out" = "função:um filho:um" ] && h_pass "a variável vale na função e no filho" || h_failed "h_env" "$out"
[ -z "${V:-}" ] && h_pass "e some depois" || h_failed "V ficou: $V"
V=antes; h_env V=durante f >/dev/null; [ "$V" = antes ] && h_pass "valor de antes volta" || h_failed "V=$V"
unset V
g() { G=1; }; h_env W=1 g; [ "${G:-}" = 1 ] && h_pass "o que a função põe fora das variáveis do h_env fica" || h_failed "G sumiu"
h_env true && h_pass "sem variável, só roda" || h_failed "h_env sem variável"

h_done

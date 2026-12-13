#!/usr/bin/env bash
# Copyright 2026 Under Protection
# SPDX-License-Identifier: AGPL-3.0-only
#
# Teste da identidade única do policy.ts: autor e todo Signed-off-by iguais à identidade configurada fora do
# repositório (.git/info/possessio-identity ou POSSESSIO_IDENTITY); sem identidade, reprova. Repositório
# temporário, offline.
#   bash tools/ci/test/identidade.test.sh
set -u
here=$(cd "$(dirname "$0")" && pwd)
fails=0; passes=0
ok()  { passes=$((passes+1)); echo "  ok: $1"; }
bad() { fails=$((fails+1)); echo "  FALHOU: $1"; }
command -v bun >/dev/null 2>&1 || { echo "identidade.test.sh: sem bun"; exit 1; }

work=$(mktemp -d); trap 'rm -rf "$work"' EXIT
r="$work/r"
git init -q -b main "$r"
git -C "$r" config commit.gpgsign false
printf '# x\n' > "$r/README.md"
git -C "$r" add -A && git -C "$r" -c user.name=Base -c user.email=base@example.invalid commit -q -m "docs: base" -m "Signed-off-by: Base <base@example.invalid>"
base=$(git -C "$r" rev-parse HEAD)

commit() { # nome e-mail mensagem...
  local n=$1 e=$2; shift 2
  printf '%s\n' "$RANDOM" >> "$r/README.md"
  git -C "$r" add -A && git -C "$r" -c user.name="$n" -c user.email="$e" commit -q "$@"
}
policy() { # roda o policy.ts na faixa base..HEAD; ecoa o rc
  (cd "$r" && bun "$here/../policy.ts" --base "$base" --range "$base..HEAD" >"$work/out" 2>&1); echo $?
}
reset() { git -C "$r" reset -q --hard "$base"; }
has() { grep -q -- "$1" "$work/out"; }

ID='Projeto <123+proj@users.noreply.github.com>'

# 1. sem identidade configurada: reprova
commit Projeto 123+proj@users.noreply.github.com -m "docs: um" -m "Signed-off-by: $ID"
rc=$(env -u POSSESSIO_IDENTITY bash -c "$(declare -f policy); r='$r' work='$work' here='$here' base='$base' policy")
[ "$rc" != 0 ] && has "identidade não configurada" && ok "sem identidade: reprova" || bad "sem identidade passou (rc=$rc)"

# 2. identidade no arquivo .git/info, autor e Signed-off-by certos: passa
printf '%s\n' "$ID" > "$r/.git/info/possessio-identity"
rc=$(env -u POSSESSIO_IDENTITY bash -c "$(declare -f policy); r='$r' work='$work' here='$here' base='$base' policy")
[ "$rc" = 0 ] && ok "identidade do arquivo: passa" || { bad "identidade certa reprovou (rc=$rc)"; cat "$work/out"; }

# 3. maiúsculas no e-mail do autor não mudam a identidade
reset; commit Projeto 123+PROJ@users.noreply.github.com -m "docs: dois" -m "Signed-off-by: $ID"
[ "$(POSSESSIO_IDENTITY= policy)" = 0 ] && ok "e-mail com outra caixa: passa" || bad "caixa diferente reprovou"

# 4. autor com o e-mail antigo: reprova
reset; commit Projeto antigo@example.com -m "docs: tres" -m "Signed-off-by: $ID"
[ "$(policy)" != 0 ] && has "não é a identidade do projeto" && ok "autor com outro e-mail: reprova" || bad "autor diferente passou"

# 5. Signed-off-by de outra identidade (mesmo com o certo junto): reprova
reset; commit Projeto 123+proj@users.noreply.github.com -m "docs: quatro" -m "Signed-off-by: $ID
Signed-off-by: Projeto <antigo@example.com>"
[ "$(policy)" != 0 ] && has "Signed-off-by de outra identidade" && ok "Signed-off-by antigo: reprova" || bad "Signed-off-by antigo passou"

# 6. a variável POSSESSIO_IDENTITY vale sobre o arquivo
reset; commit Outro 9+outro@users.noreply.github.com -m "docs: cinco" -m "Signed-off-by: Outro <9+outro@users.noreply.github.com>"
rc=$(POSSESSIO_IDENTITY='Outro <9+outro@users.noreply.github.com>' bash -c "$(declare -f policy); r='$r' work='$work' here='$here' base='$base' policy")
[ "$rc" = 0 ] && ok "POSSESSIO_IDENTITY: passa" || bad "POSSESSIO_IDENTITY ignorada (rc=$rc)"
[ "$(policy)" != 0 ] && ok "o mesmo commit contra o arquivo: reprova" || bad "arquivo aceitou outra identidade"

# 7. identidade malformada não vale como identidade
printf 'sem-email\n' > "$r/.git/info/possessio-identity"
reset; commit Projeto 123+proj@users.noreply.github.com -m "docs: seis" -m "Signed-off-by: $ID"
rc=$(env -u POSSESSIO_IDENTITY bash -c "$(declare -f policy); r='$r' work='$work' here='$here' base='$base' policy")
[ "$rc" != 0 ] && has "identidade não configurada" && ok "identidade malformada: reprova" || bad "identidade malformada passou"

echo "identidade.test.sh: $passes/$((passes+fails))"
[ "$fails" = 0 ]

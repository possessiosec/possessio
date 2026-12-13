#!/usr/bin/env bash
# Copyright 2026 Under Protection
# SPDX-License-Identifier: AGPL-3.0-only
#
# Teste da regra caminho → licença do policy.ts (S-0049, LICENSING.md): arquivo novo de SDK de cliente e do build
# Gradle da raiz leva SPDX Apache-2.0; o resto leva AGPL-3.0-only; o identificador trocado é bloqueio. Roda o
# policy.ts de verdade num repositório temporário, com --staged; offline.
#   bash tools/ci/test/licenca.test.sh
set -u
here=$(cd "$(dirname "$0")" && pwd)
fails=0; passes=0
ok()  { passes=$((passes+1)); echo "  ok: $1"; }
bad() { fails=$((fails+1)); echo "  FALHOU: $1"; }

work=$(mktemp -d); trap 'rm -rf "$work"' EXIT
git -C "$work" init -q -b feat/teste
git -C "$work" config user.email teste@example.invalid
git -C "$work" config user.name teste

put() { # caminho licença
  mkdir -p "$work/$(dirname "$1")"
  printf '// Copyright 2026 Under Protection\n// SPDX-License-Identifier: %s\n' "$2" > "$work/$1"
}
# certos
put go/gate/certo.go AGPL-3.0-only
put tools/ci/certo.ts AGPL-3.0-only
put deploy/x/certo.sh AGPL-3.0-only
put swift/Sources/Possessio/Certo.swift Apache-2.0
put Package.swift Apache-2.0
put kotlin/core/src/Certo.kt Apache-2.0
put web/src/certo.ts Apache-2.0
put bindings/flutter/lib/certo.dart Apache-2.0
put build.gradle.kts Apache-2.0
put gradle/libs.versions.toml Apache-2.0
put go/bsig/assets/certo.js AGPL-3.0-only
put java/context/Certo.java AGPL-3.0-only
# errados
put go/bsig/assets/errado.js Apache-2.0
put go/gate/errado.go Apache-2.0
put java/server/Errado.java Apache-2.0
put swift/Sources/Possessio/Errado.swift AGPL-3.0-only
put kotlin/core/src/Errado.kt AGPL-3.0-only
put web/src/errado.ts AGPL-3.0-only
put bindings/react-native/src/errado.ts AGPL-3.0-only
put go/gate/sem.go ""
git -C "$work" add -A

out=$(cd "$work" && bun "$here/../policy.ts" --staged 2>&1); rc=$?
[ $rc -ne 0 ] && ok "policy recusa com arquivo de licença trocada" || bad "policy aceitou licença trocada"

has()  { case $out in *"$1"*) return 0 ;; esac; return 1; }
for f in go/gate/errado.go java/server/Errado.java go/bsig/assets/errado.js go/gate/sem.go; do
  has "$f: falta o cabeçalho SPDX-License-Identifier: AGPL-3.0-only" && ok "$f exige AGPL-3.0-only" || bad "$f sem bloqueio AGPL"
done
for f in swift/Sources/Possessio/Errado.swift kotlin/core/src/Errado.kt web/src/errado.ts bindings/react-native/src/errado.ts; do
  has "$f: falta o cabeçalho SPDX-License-Identifier: Apache-2.0" && ok "$f exige Apache-2.0" || bad "$f sem bloqueio Apache"
done
for f in go/gate/certo.go go/bsig/assets/certo.js java/context/Certo.java tools/ci/certo.ts deploy/x/certo.sh swift/Sources/Possessio/Certo.swift Package.swift \
  kotlin/core/src/Certo.kt web/src/certo.ts bindings/flutter/lib/certo.dart build.gradle.kts gradle/libs.versions.toml; do
  has "$f: falta" && bad "$f bloqueado com a licença certa" || ok "$f aceito"
done

echo "licenca.test.sh: $passes/$((passes+fails))"
[ $fails -eq 0 ]

#!/usr/bin/env bash
# Copyright 2026 Under Protection
# SPDX-License-Identifier: AGPL-3.0-only
# Ausência não é sucesso (quarta revisão independente):
#   1. arquivo movido para fora da área de uma lane ainda aciona a lane (git diff sem detecção de renomeação);
#   2. fuzz roda com qualquer mudança em go/ e hardening com a CLI que gera o Envoy;
#   3. rerun da lane jvm sem mudança ainda produz relatórios desta execução (Gradle não fica UP-TO-DATE);
#   4. scanner que quebra sem relatório deixa a lane vermelha (secrets, sast), e o mesmo com scanners sãos passa;
#   5. caminho com acento aciona a lane (git sem core.quotePath);
#   6. relatório de scanner que diz "não analisei" (staticcheck compile, gosec "Golang errors", semgrep errors) bloqueia;
#   7. lane swift conta Swift Testing e os pulos dele;
#   9. nome de arquivo com aspas, barra invertida, espaço ou controle aciona todas as lanes;
#  10. lanes de SDK acionadas pelas specs compartilhadas e a android pelo núcleo Kotlin e pelo Gradle da raiz;
#  11. osv-scanner que não achou pacote nenhum (128) deixa a lane deps vermelha;
#  12. gosec -tests analisa pacote externo _test (sem export_test) e o portão passa; com export_test o
#      carregador do gosec não compila o _test e o portão reprova (pacote não analisado);
#   8. a tabela de rastreabilidade é conferida na lane policy (sempre) e a jvm roda sem o build cache do Gradle.
#   bash tools/ci/test/ausencias.test.sh
set -u
here=$(cd "$(dirname "$0")" && pwd)
ci="$here/.."
fails=0
fail() { echo "ausencias: $*"; fails=1; }
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

# 1. renomeação
r="$tmp/rename"
mkdir -p "$r/go/gate" "$r/tools" && cp -R "$ci" "$r/tools/ci"
printf 'package gate\n' > "$r/go/gate/gate.go"
printf "module x\n" > "$r/go/go.mod"
( cd "$r" && git init -q && git add -A && git -c user.email=t@t -c user.name=t commit -q -m base \
  && mkdir -p docs && git mv go/gate/gate.go docs/gate.go.txt && git -c user.email=t@t -c user.name=t commit -q -m move )
lanes=$(cd "$r" && bash tools/ci/ci.sh _lanes HEAD~1 HEAD 2>/dev/null | tr '\n' ' ')
case " $lanes " in *" go "*) ;; *) fail "mover go/gate/gate.go para fora não acionou go (lanes: $lanes)" ;; esac

# 2. gatilhos
eval "$(sed -n '/^lanes_for() (/,/^)$/p' "$ci/ci.sh")"
expect() {
  printf '%s\n' "$1" | CI_DIR="$ci" ALL_LANES="" ALWAYS_LANES=policy lanes_for | grep -qx "$2" || fail "$1 não aciona $2"
}
for f in go/audit/audit.go go/telemetry/ingest/waf.go go/telemetry/syslog/syslog.go go/reonboard/webauthn/webauthn.go go/go.sum; do
  expect "$f" fuzz
done
expect java/cli/src/main/java/dev/possessio/cli/Init.java hardening

# 3. rerun da jvm: um gradlew falso que, como o Gradle, só reescreve os relatórios quando eles não existem
j="$tmp/jvm"
mkdir -p "$j/java/server/src/test" "$tmp/jvm-lane"
cat > "$j/gradlew" <<'S'
#!/usr/bin/env bash
d=java/server/build/test-results/test
[ -d "$d" ] && { echo ":possessio-server:test UP-TO-DATE"; exit 0; }
mkdir -p "$d"
printf '<?xml version="1.0"?>\n<testsuite name="A" tests="12" skipped="0" failures="0" errors="0">\n</testsuite>\n' > "$d/TEST-A.xml"
S
chmod +x "$j/gradlew"
(
  say() { printf '%s\n' "$*" >&2; }
  have() { return 0; }
  need() { return 0; }
  java_homes() { :; }
  eval "$(sed -n -e '/^gradle_run() {/,/^}/p' -e '/^lane_jvm() {/,/^}/p' -e '/^junit_strict() {/,/^}/p' "$ci/ci.sh")"
  ROOT=$j LANE_DIR="$tmp/jvm-lane"
  lane_jvm >/dev/null 2>&1 || exit 1
  sleep 1
  lane_jvm >/dev/null 2>&1 || exit 2
) || fail "lane jvm vermelha num rerun sem mudança (rc=$?)"

# 4. scanners
stubs() { # $1 = dir, $2 = quebra (sim/nao)
  mkdir -p "$1"
  if [ "$2" = sim ]; then
    printf '#!/usr/bin/env bash\ncase "$1" in dir) prev=; for a in "$@"; do [ "$prev" = -r ] && echo "[]" > "$a"; prev=$a; done; exit 0 ;; git) echo "fatal: ambiguous argument" >&2; exit 1 ;; esac\n' > "$1/gitleaks"
    printf '#!/bin/sh\necho "semgrep: crash" >&2\nexit 2\n' > "$1/semgrep"
  else
    printf '#!/usr/bin/env bash\nprev=; for a in "$@"; do [ "$prev" = -r ] && echo "[]" > "$a"; prev=$a; done; exit 0\n' > "$1/gitleaks"
    printf '#!/usr/bin/env bash\nprev=; for a in "$@"; do [ "$prev" = -o ] && echo "{\\"results\\":[],\\"errors\\":[]}" > "$a"; prev=$a; done; exit 0\n' > "$1/semgrep"
  fi
  printf '#!/usr/bin/env bash\nprev=; for a in "$@"; do [ "$prev" = -out ] && echo "{\\"Issues\\":[]}" > "$a"; prev=$a; done; exit 0\n' > "$1/gosec"
  chmod +x "$1"/*
}
if command -v bun >/dev/null 2>&1; then
  # repositório mínimo: o teste só depende de tools/ci (no merge-check a CI vem de uma cópia fora da árvore)
  root="$tmp/scan"
  mkdir -p "$root/go" "$root/tools" && cp -R "$ci" "$root/tools/ci"
  printf 'module x\n' > "$root/go/go.mod"
  ( cd "$root" && git init -q && git add -A && git -c user.email=t@t -c user.name=t commit -q -m base )
  for c in sim nao; do
    stubs "$tmp/stub-$c" $c
    out="$tmp/out-$c"; mkdir -p "$out"
    (cd "$root" && BASE=HEAD STRICT=1 CI_OUT="$out" POSSESSIO_CI_TOOLS="$tmp/stub-$c" bash tools/ci/ci.sh lane secrets sast >/dev/null 2>&1)
    for l in secrets sast; do
      got=$(awk -F'\t' -v l=$l '$1 == l { print $2 }' "$out/summary.tsv" 2>/dev/null)
      if [ $c = sim ] && [ "$got" = pass ]; then fail "lane $l verde com o scanner quebrado sem relatório"; fi
      if [ $c = nao ] && [ "$got" != pass ]; then fail "lane $l vermelha com scanners sãos e sem achados ($got)"; fi
    done
  done
else
  fail "sem bun: a parte dos scanners não rodou"
fi
# 5. acento no caminho
r="$tmp/acento"
mkdir -p "$r/go" "$r/web/src" "$r/tools" && cp -R "$ci" "$r/tools/ci"
printf "module x\n" > "$r/go/go.mod"
( cd "$r" && git init -q && git add -A && git -c user.email=t@t -c user.name=t commit -q -m base \
  && printf 'x\n' > "web/src/ação.test.ts" && git add -A && git -c user.email=t@t -c user.name=t commit -q -m acento )
lanes=$(cd "$r" && bash tools/ci/ci.sh _lanes HEAD~1 HEAD 2>/dev/null | tr '\n' ' ')
case " $lanes " in *" web "*) ;; *) fail "web/src/ação.test.ts não acionou web (lanes: $lanes)" ;; esac

# 6. relatório que diz "não analisei"
if command -v bun >/dev/null 2>&1; then
  f="$tmp/findings"; mkdir -p "$f"
  printf '{"code":"compile","severity":"error","location":{"file":"%s/x.go","line":1,"column":1},"message":"could not load export data"}\n' "$f" > "$f/staticcheck.json"
  printf '{"Golang errors":{"%s/x.go":[{"line":1,"column":1,"error":"could not import y"}]},"Issues":[]}\n' "$f" > "$f/gosec.json"
  printf '{"results":[],"errors":[{"type":"Syntax error","message":"x","path":"%s/x.go"}]}\n' "$f" > "$f/semgrep.json"
  printf 'package x\n' > "$f/x.go"
  for t in staticcheck gosec semgrep; do
    if (cd "$f" && bun "$ci/findings.ts" gate --tool $t "$f/$t.json") >/dev/null 2>&1; then
      fail "$t: relatório de pacote não analisado passou no portão"
    fi
  done
fi

# 12. pacote externo _test com o gosec de verdade
if command -v gosec >/dev/null 2>&1 && command -v go >/dev/null 2>&1 && command -v bun >/dev/null 2>&1; then
  xt() { # $1 = diretório, $2 = com export_test (1) ou sem (0); imprime pass/fail do portão
    local d="$1"; mkdir -p "$d/p"
    printf 'module x\n\ngo 1.24\n' > "$d/go.mod"
    printf 'package p\n\n// Dobro devolve 2n.\nfunc Dobro(n int) int { return 2 * n }\n\nfunc metade(n int) int { return n / 2 }\n' > "$d/p/p.go"
    if [ "$2" = 1 ]; then
      printf 'package p\n\n// MetadeForTest expõe metade ao pacote externo.\nvar MetadeForTest = metade\n' > "$d/p/export_test.go"
      printf 'package p_test\n\nimport (\n\t"testing"\n\n\t"x/p"\n)\n\nfunc TestMetade(t *testing.T) {\n\tif p.MetadeForTest(4) != 2 {\n\t\tt.Fatal("metade")\n\t}\n}\n' > "$d/p/p_test.go"
    else
      printf 'package p_test\n\nimport (\n\t"testing"\n\n\t"x/p"\n)\n\nfunc TestDobro(t *testing.T) {\n\tif p.Dobro(2) != 4 {\n\t\tt.Fatal("dobro")\n\t}\n}\n' > "$d/p/p_test.go"
    fi
    (cd "$d" && go test ./... >/dev/null 2>&1) || { echo "go-test-falhou"; return; }
    (cd "$d" && gosec -no-fail -tests -log "$d/gosec.log" -fmt json -out "$d/gosec.json" ./... >/dev/null 2>&1)
    [ -s "$d/gosec.json" ] || { echo "sem-relatorio"; return; }
    if (cd "$d" && bun "$ci/findings.ts" gate --tool gosec "$d/gosec.json") >/dev/null 2>&1; then echo pass; else echo fail; fi
  }
  r=$(xt "$tmp/xtest" 0); [ "$r" = pass ] || fail "gosec: pacote externo _test sem export_test deveria passar no portão ($r)"
  r=$(xt "$tmp/xtest-export" 1); [ "$r" = fail ] || fail "gosec: _test externo que usa export_test não é analisado e deveria reprovar ($r)"
else
  echo "ausencias: gosec, go ou bun ausente; caso 12 não rodou" >&2; fails=1
fi

# 7. Swift Testing
swift_case() { # $1 = nome, $2 = saída simulada; imprime pass/fail
  local bin="$tmp/sw-$1"; mkdir -p "$bin" "$tmp/swl-$1"
  printf '#!/bin/sh\necho Darwin\n' > "$bin/uname"
  printf '%s\n' "$2" > "$tmp/swout-$1"
  printf '#!/bin/sh\n[ "$1" = test ] && cat "%s"\nexit 0\n' "$tmp/swout-$1" > "$bin/swift"
  printf '#!/bin/sh\nexit 0\n' > "$bin/xcodebuild"
  chmod +x "$bin"/*
  (
    PATH="$bin:$PATH"
    say() { :; }
    have() { command -v "$1" >/dev/null 2>&1; }
    skip() { echo skip > "$LANE_DIR/skip"; }
    need() { for t in "$@"; do have "$t" || { skip; return 1; }; done; }
    eval "$(sed -n '/^lane_swift() {/,/^}/p' "$ci/ci.sh")"
    ROOT=$tmp LANE_DIR="$tmp/swl-$1"
    lane_swift >/dev/null 2>&1 && echo pass || echo fail
  )
}
[ "$(swift_case st '	 Executed 0 tests, with 0 failures (0 unexpected) in 0.000 (0.001) seconds
✔ Test run with 42 tests in 9 suites passed after 0.210 seconds.')" = pass ] || fail "swift: 42 testes Swift Testing e a lane vermelha"
[ "$(swift_case sk '	 Executed 1 test, with 0 failures (0 unexpected) in 0.000 (0.001) seconds
➜ Test pinning() skipped: "rede"
✔ Test run with 42 tests in 9 suites passed after 0.210 seconds.')" = fail ] || fail "swift: teste Swift Testing pulado e a lane verde"
[ "$(swift_case tres "Test Suite 'All tests' passed at 2026-12-07 10:00:00.001.
	 Executed 0 tests, with 0 failures (0 unexpected) in 0.000 (0.001) seconds
✔ Test run with 77 tests in 10 suites passed after 0.2 seconds.
Test Suite 'All tests' passed at 2026-12-07 10:00:00.001.
	 Executed 0 tests, with 0 failures (0 unexpected) in 0.000 (0.001) seconds
✔ Test run with 10 tests in 1 suite passed after 0.1 seconds.
Test Suite 'All tests' passed at 2026-12-07 10:00:00.001.
	 Executed 0 tests, with 0 failures (0 unexpected) in 0.000 (0.001) seconds
✔ Test run with 9 tests in 1 suite passed after 0.006 seconds.")" = pass ] && grep -q 'swift: 96 testes' "$tmp/swl-tres/notes" \
  || fail "swift: três produtos (77+10+9) não somam 96"
[ "$(swift_case xsk "Test Suite 'All tests' passed at 2026-12-07 10:00:00.001.
	 Executed 3 tests, with 1 test skipped and 0 failures (0 unexpected) in 0.000 (0.001) seconds")" = fail ] || fail "swift: XCTSkip e a lane verde"
[ "$(swift_case none '	 Executed 0 tests, with 0 failures (0 unexpected) in 0.000 (0.001) seconds')" = fail ] || fail "swift: nenhum teste e a lane verde"

# 8. rastreabilidade sempre; jvm sem build cache
sed -n '/^lane_policy() {/,/^}/p' "$ci/ci.sh" | grep -q 'traceability.ts" --check' || fail "lane policy não confere a rastreabilidade"
sed -n '/^lane_jvm() {/,/^}/p' "$ci/ci.sh" | grep -q -- '--no-build-cache' || fail "lane jvm usa o build cache do Gradle (rerun FROM-CACHE sem teste)"

# 9. nomes estranhos
r="$tmp/estranho"
mkdir -p "$r/go" "$r/java/server" "$r/tools" && cp -R "$ci" "$r/tools/ci"
printf "module x\n" > "$r/go/go.mod"
( cd "$r" && git init -q && git add -A && git -c user.email=t@t -c user.name=t commit -q -m base \
  && printf 'x\n' > 'java/server/a"b.java' && git add -A && git -c user.email=t@t -c user.name=t commit -q -m aspas )
lanes=$(cd "$r" && bash tools/ci/ci.sh _lanes HEAD~1 HEAD 2>/dev/null | tr '\n' ' ')
case " $lanes " in *" jvm "*) ;; *) fail "java/server/a\"b.java não acionou jvm (lanes: $lanes)" ;; esac

# 10. specs compartilhadas e núcleo Kotlin
expect spec/vectors/vectors.json web
expect spec/contract/bridge-cases.json rn
expect spec/contract/bridge-cases.json flutter
expect kotlin/core/src/main/kotlin/A.kt android
expect kotlin/bridge/src/main/kotlin/B.kt android
expect settings.gradle.kts android

# 11. osv sem pacote
if command -v bun >/dev/null 2>&1; then
  o="$tmp/osv"; mkdir -p "$o/bin" "$o/out"
  printf '#!/bin/sh\necho "No package sources found" >&2\nexit 128\n' > "$o/bin/osv-scanner"; chmod +x "$o/bin/osv-scanner"
  (cd "$root" && BASE=HEAD STRICT=1 CI_OUT="$o/out" POSSESSIO_CI_TOOLS="$o/bin" bash tools/ci/ci.sh lane deps >/dev/null 2>&1)
  got=$(awk -F'\t' '$1 == "deps" { print $2 }' "$o/out/summary.tsv" 2>/dev/null)
  [ "$got" = pass ] && fail "lane deps verde com osv-scanner sem pacote nenhum"
fi

[ $fails = 0 ] && echo "ausencias: ok"
exit $fails

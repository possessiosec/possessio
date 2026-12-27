#!/usr/bin/env bash
# Copyright 2026 Under Protection
# SPDX-License-Identifier: AGPL-3.0-only
#
# CI do Possessio: um único ponto de entrada para os hooks do git, a fila de merge local e o forge.
# Mesma lane, mesmo comando, em qualquer lugar (S-0020). Compatível com o bash 3.2 do macOS.
#
#   tools/ci/ci.sh doctor                    o que está instalado e quais lanes rodam aqui
#   tools/ci/ci.sh tools                     instala as ferramentas fixadas em versions.env
#   tools/ci/ci.sh hooks install             liga os hooks (.githooks) e protege a main
#   tools/ci/ci.sh lanes [--base REF]        lanes afetadas pela mudança desde REF (padrão: main)
#   tools/ci/ci.sh run [--base REF] [--all] [--strict]   roda as lanes afetadas (ou todas)
#   tools/ci/ci.sh lane NOME...              roda lanes específicas
#   tools/ci/ci.sh merge-check BRANCH        testa BRANCH já mesclada na main, numa worktree à parte
#   tools/ci/ci.sh merge-check BRANCH --check-only | --into REF   só verifica, nunca mescla
#   tools/ci/ci.sh merge BRANCH              merge --no-ff na main, só com relatório verde e atual
#   tools/ci/ci.sh queue BRANCH... [--merge] fila em ordem: cada uma testada sobre a main já atualizada
#   tools/ci/ci.sh status                    relatórios recentes da fila
#   tools/ci/ci.sh baseline update --reason "..."   põe os achados atuais na linha de base, com prazo
#   tools/ci/ci.sh release-local [DIR]       SBOM, proveniência e assinatura cosign dos artefatos
#   tools/ci/ci.sh pin-actions               troca tags das Actions por SHA (precisa de rede)
set -euo pipefail

ROOT=$(git rev-parse --show-toplevel)
# CI_DIR é a pasta deste script, não a da árvore testada: a fila roda a CI da main sobre a branch.
CI_DIR=$(cd "$(dirname "$0")" && pwd)
# shellcheck source=/dev/null
. "$CI_DIR/versions.env"
# MERGE_MODE passado na chamada vale sobre o policy.env (só ele). auto = mescla quando verde; confirm = pede 'ci.sh merge'; check = nunca mescla.
_merge_mode_env=${MERGE_MODE:-}
# shellcheck source=/dev/null
. "$CI_DIR/policy.env"
[ -n "$_merge_mode_env" ] && MERGE_MODE=$_merge_mode_env
export MERGE_MODE
case $MERGE_MODE in auto|confirm|check) ;; *) printf 'MERGE_MODE inválido: %s (auto, confirm ou check)\n' "$MERGE_MODE" >&2; exit 2 ;; esac
COMMON_DIR=$(cd "$ROOT" && cd "$(git rev-parse --git-common-dir)" && pwd)
STATE="$COMMON_DIR/possessio-ci"
OUT="${CI_OUT:-$ROOT/.ci}"
TOOLS="${POSSESSIO_CI_TOOLS:-$HOME/.cache/possessio-ci/bin}"
export PATH="$TOOLS:$HOME/go/bin:$HOME/.bun/bin:$PATH"
# Toolchain Go de toda lane (S-0020): GO_TOOLCHAIN de versions.env (go1.27.5+auto), também nos módulos com directive
# menor (go/sensor fica em go 1.20 pelas camadas legadas, S-0026); a Go instalada na máquina fica de fora.
export GOTOOLCHAIN="${CI_GOTOOLCHAIN:-$GO_TOOLCHAIN}"   # versions.env; a local fica de fora
# Módulos Go: todo go.mod versionado fora de testdata (go/passkey entrou no módulo go/ na fix/enforce-blockers).
GO_MODULES=$(cd "$ROOT" && git ls-files "*go.mod" | grep -v /testdata/ | sed "s#/go.mod\$##" | tr "\n" " ")
# Tags de testes de integração que precisam de serviço do laboratório (Redis real em TLS mútuo...): os arquivos com
# a tag compilam em toda rodada da lane go (vet, também com GOOS=linux) e rodam só no laboratório. A lane lista nas
# notas cada arquivo que compila sem rodar.
GO_INT_TAGS="redisint pgint stepcaint"
ALWAYS_LANES="policy secrets sast deps"
ALL_LANES="policy secrets sast deps go fuzz jvm contract vectors formal web rn flutter swift android hardening"

if [ -t 1 ]; then B=$'\033[1m'; G=$'\033[32m'; R=$'\033[31m'; Y=$'\033[33m'; N=$'\033[0m'; else B= G= R= Y= N=; fi
say()  { printf '%s\n' "$*" >&2; }
die()  { say "${R}✘ $*${N}"; exit 1; }
have() { command -v "$1" >/dev/null 2>&1; }
now()  { date -u +%Y-%m-%dT%H:%M:%SZ; }

# ---------------------------------------------------------------- mudança e lanes afetadas

base_ref() { printf '%s' "${CI_BASE:-$PROTECTED_BRANCH}"; }

changed_files() { # $1 = base; arquivos alterados de merge-base(base, HEAD) até a árvore atual
  local base mb
  base=$1
  if ! git rev-parse -q --verify "$base^{commit}" >/dev/null; then git ls-files; return; fi
  mb=$(git merge-base "$base" HEAD 2>/dev/null || git rev-parse "$base")
  { changed_names "$mb" HEAD; changed_names HEAD; changed_names --cached; } | sort -u
}

# changed_names: nomes crus (-z, sem aspas nem escapes), um por linha; quebra de linha dentro de um nome vira \001,
# para lanes_for ver que o nome é estranho.
changed_names() { git diff -z --no-renames --name-only "$@" | tr '\n\000' '\001\n'; }

lanes_for() ( # stdin: arquivos; stdout: lanes afetadas. Subshell com set -f: padrões não viram glob.
  set -f
  local files lane pats p f hit all=0 out=""
  files=$(cat)
  case "$files" in *tools/ci/*|*.githooks/*|*.github/*) all=1 ;; esac
  # nome com espaço, aspas, barra invertida ou controle não casa com os padrões de forma confiável: roda tudo
  if printf '%s\n' "$files" | LC_ALL=C grep -q '[[:space:][:cntrl:]"\\]'; then all=1; fi
  if [ "$all" = 1 ]; then printf '%s\n' $ALL_LANES; return; fi
  out="$ALWAYS_LANES"
  while read -r lane pats; do
    case "$lane" in ''|'#'*) continue ;; esac
    # "<lane>-except <padrões>": a lane roda com qualquer arquivo que NÃO case com os padrões (lista do que ela
    # comprovadamente não lê, em vez de lista do que ela lê: esquecer um caminho faz a lane rodar a mais, não a menos).
    case "$lane" in *-except)
      lane=${lane%-except}; hit=0
      for f in $files; do
        local m=0
        for p in $pats; do
          # shellcheck disable=SC2254
          case "$f" in $p) m=1; break ;; esac
        done
        [ "$m" = 0 ] && { hit=1; break; }
      done
      if [ "$hit" = 1 ]; then case " $out " in *" $lane "*) ;; *) out="$out $lane" ;; esac; fi
      continue ;;
    esac
    hit=0
    for f in $files; do
      for p in $pats; do
        # shellcheck disable=SC2254
        case "$f" in $p) hit=1; break ;; esac
      done
      [ "$hit" = 1 ] && break
    done
    if [ "$hit" = 1 ]; then case " $out " in *" $lane "*) ;; *) out="$out $lane" ;; esac; fi
  done < "$CI_DIR/lanes.txt"
  printf '%s\n' $out
)

# ---------------------------------------------------------------- lanes

skip() { printf 'skip: %s\n' "$*" > "$LANE_DIR/skip"; return 0; }
allowed_skip() { case " $ALLOW_SKIP ${CI_ALLOW_SKIP:-} " in *" $1 "*|*" $1:"*) return 0 ;; esac; return 1; }
# Scanner ausente: aviso no dia a dia, falha em modo estrito (fila), salvo pulo declarado.
scanner() {
  have "$1" && return 0
  if [ "${STRICT:-0}" = 1 ] && ! allowed_skip "$1"; then say "✘ $1 ausente em modo estrito (tools/ci/ci.sh tools)"; exit 1; fi
  [ "${STRICT:-0}" = 1 ] && printf '%s pulado (declarado); ' "$1" >> "$LANE_DIR/notes"
  say "  ${Y}sem $1${N}"; return 1
}
need() { for t in "$@"; do have "$t" || { skip "sem $t"; return 1; }; done; }
findings() { bun "$CI_DIR/findings.ts" "$@"; }

lane_policy() {
  bash "$CI_DIR/test/resumo.test.sh" # a apresentação do resumo da fila (bloqueios antes dos avisos)
  bash "$CI_DIR/test/report.test.sh" # lane esperada que não rodou reprova o relatório
  bash "$CI_DIR/test/identidade.test.sh" # autor e Signed-off-by só da identidade do projeto
  bash "$CI_DIR/test/codeql-gate.test.sh" # portão de SARIF do CodeQL do Actions (corte em média)
  bash "$CI_DIR/test/swift-job.test.sh" # job swift obrigatório, com timeout, num rótulo macOS, no portão
  bash "$CI_DIR/test/runner-pin.test.sh" "$ROOT" # imagem dos runners e shellcheck fixos; hardening no Ubuntu 24.04
  bash "$CI_DIR/test/go-reads.test.sh" "$ROOT" # a lane go só deixa de rodar com caminhos que Go não lê
  bash "$CI_DIR/test/go-skips.test.sh" # teste que não rodou não conta como passou
  bash "$CI_DIR/test/ausencias.test.sh" # renomeação, gatilhos, rerun da jvm e scanner sem relatório
  bash "$CI_DIR/test/public-text.test.sh" # barreira de texto público: erro do git grep reprova, não passa como limpo
  need bun || return 0
  bash "$CI_DIR/test/licenca.test.sh" # regra caminho → licença do cabeçalho SPDX (S-0049)
  # a tabela de rastreabilidade das ameaças é gerada e lê o repositório inteiro (specs e testes de toda linguagem):
  # roda sempre, não só quando a lane contract é acionada
  bun "$ROOT/tools/threats/traceability.ts" --check
  bun "$CI_DIR/policy.ts" --base "$BASE" --range "${CI_RANGE:-}" --out "$LANE_DIR"
  # sigla POSSESSIO: READMEs e rodapé da console gerados de tools/brand/acronym.json, sem divergência
  [ -f "$ROOT/tools/brand/acronym.ts" ] || die "tools/brand/acronym.ts ausente"
  bun "$ROOT/tools/brand/acronym.ts" --check || die "sigla divergente: rode bun tools/brand/acronym.ts"
}

lane_secrets() {
  need gitleaks bun || return 0
  local mb opts
  mb=$(git merge-base "$BASE" HEAD 2>/dev/null || true)
  if [ -n "$mb" ] && [ "$mb" != "$(git rev-parse HEAD)" ]; then opts="$mb..HEAD"; else opts="-1"; fi
  [ "${CI_FULL_HISTORY:-0}" = 1 ] && opts="--all"
  # --exit-code 2 separa "achou" (2) de "quebrou" (1, o fatal do gitleaks); relatório ausente também é quebra.
  local rc mode
  for mode in git dir; do
    rm -f "$LANE_DIR/gitleaks-$mode.json"
    rc=0
    if [ $mode = git ]; then
      gitleaks git --no-banner --redact --exit-code 2 -c "$CI_DIR/gitleaks.toml" --log-opts="$opts" \
        -f json -r "$LANE_DIR/gitleaks-$mode.json" "$ROOT" >/dev/null 2>>"$LANE_DIR/gitleaks.err" || rc=$?
    else
      gitleaks dir --no-banner --redact --exit-code 2 -c "$CI_DIR/gitleaks.toml" \
        -f json -r "$LANE_DIR/gitleaks-$mode.json" "$ROOT" >/dev/null 2>>"$LANE_DIR/gitleaks.err" || rc=$?
    fi
    case $rc in 0|2) ;; *) die "gitleaks $mode quebrou (rc=$rc): $(tail -3 "$LANE_DIR/gitleaks.err")" ;; esac
    [ -s "$LANE_DIR/gitleaks-$mode.json" ] || die "gitleaks $mode não gerou relatório: $(tail -3 "$LANE_DIR/gitleaks.err")"
  done
  findings gate --tool gitleaks "$LANE_DIR/gitleaks-dir.json" "$LANE_DIR/gitleaks-git.json"
}

lane_sast() {
  need gosec bun || return 0
  local m files=""
  for m in $GO_MODULES; do
    # sem -quiet: com -quiet o gosec não escreve relatório quando não acha nada, e relatório ausente reprova
    (cd "$ROOT/$m" && gosec -no-fail -tests -tags isolated -log "$LANE_DIR/gosec-${m//\//_}.log" -fmt json -out "$LANE_DIR/gosec-${m//\//_}.json" ./... ) \
      2>>"$LANE_DIR/gosec.err" || die "gosec falhou em $m"
    [ -s "$LANE_DIR/gosec-${m//\//_}.json" ] || die "gosec não gerou relatório em $m"
    files="$files $LANE_DIR/gosec-${m//\//_}.json"
  done
  # shellcheck disable=SC2086
  findings gate --tool gosec $files
  if have semgrep; then  # opcional por decisão (S-0020 §2): CodeQL cobre no forge
    # sem --error, semgrep sai 0 com ou sem achado; outro código é quebra
    semgrep scan --metrics=off --config "$CI_DIR/semgrep.yml" --json -o "$LANE_DIR/semgrep.json" "$ROOT" \
      >/dev/null 2>"$LANE_DIR/semgrep.err" || die "semgrep quebrou: $(tail -3 "$LANE_DIR/semgrep.err")"
    findings gate --tool semgrep "$LANE_DIR/semgrep.json"
  else
    say "  ${Y}semgrep ausente: regras próprias cobertas pelo policy.ts; CodeQL roda no forge${N}"
  fi
}

lane_deps() {
  need osv-scanner bun || return 0
  local rc=0
  osv-scanner scan source -r --format json --output-file "$LANE_DIR/osv.json" "$ROOT" \
    >/dev/null 2>"$LANE_DIR/osv.err" || rc=$?
  # 128 = "nenhum pacote": o repositório tem go.mod, package.json e Gradle; não achar nenhum é não ter analisado
  case $rc in 0|1) ;; *) die "osv-scanner não analisou (rc=$rc): $(tail -2 "$LANE_DIR/osv.err")" ;; esac
  [ -s "$LANE_DIR/osv.json" ] || die "osv-scanner não gerou relatório (rc=$rc): $(tail -2 "$LANE_DIR/osv.err")"
  findings gate --tool osv "$LANE_DIR/osv.json"
}

# go_lint SO SUFIXO: staticcheck e errcheck no módulo corrente com GOOS=SO, relatórios em $LANE_DIR com SUFIXO.
# 0 = nada, 1 = achados no relatório; outro código, ou 1 com relatório vazio, é quebra (não "zero achados").
go_lint() {
  local os=$1 sfx=$2 t out rc
  for t in staticcheck errcheck; do
    scanner $t || continue
    if [ $t = staticcheck ]; then out="$LANE_DIR/staticcheck-$sfx.json"; else out="$LANE_DIR/errcheck-$sfx.txt"; fi
    rc=0
    if [ $t = staticcheck ]; then GOOS=$os staticcheck -tags isolated -checks all -f json ./... > "$out" 2>"$LANE_DIR/$t.err" || rc=$?
    else GOOS=$os errcheck -tags isolated -abspath ./... > "$out" 2>"$LANE_DIR/$t.err" || rc=$?; fi
    case $rc in
      0) ;;
      1) [ -s "$out" ] || { say "$t quebrou em $sfx sem relatório: $(tail -3 "$LANE_DIR/$t.err")"; return 1; } ;;
      *) say "$t quebrou em $sfx (rc=$rc): $(tail -3 "$LANE_DIR/$t.err")"; return 1 ;;
    esac
  done
}

lane_go() {
  need go bun || return 0
  local m unformatted
  for m in $GO_MODULES; do
    say "  ${B}go: $m${N}"
    ( cd "$ROOT/$m"
      unformatted=$(gofmt -l . | grep -v '^vendor/' || true)
      [ -z "$unformatted" ] || { say "gofmt pendente:"; say "$unformatted"; exit 1; }
      go mod verify
      go vet -tags "isolated $GO_INT_TAGS" ./...   # as tags só acrescentam arquivos: a análise vê tudo
      # Fora do Linux, vet/staticcheck/errcheck rodam também com GOOS=linux: *_linux.go só compila para Linux.
      [ "$(go env GOHOSTOS)" = linux ] || GOOS=linux go vet -tags "isolated $GO_INT_TAGS" ./...
      # Teste que se pula dentro de lane verde não é teste que passou: os pulos saem do -json e só valem os
      # aceitos por escrito em tools/ci/go-skips.txt; pulo novo bloqueia.
      go test -race -count=1 -shuffle=on -json ./... > "$LANE_DIR/gotest-${m//\//_}.json" \
        || { bun "$CI_DIR/go-skips.ts" fail "$LANE_DIR/gotest-${m//\//_}.json" >&2; exit 1; }
      # Todo *_test.go do módulo precisa entrar no build no Linux ou no macOS (senão não roda em lugar nenhum).
      # (sem descer em módulo aninhado: ele é julgado na própria volta do laço)
      find . -name '*_test.go' -not -path '*/testdata/*' -not -path './vendor/*' | sort \
        | grep -v -F -f <(find . -mindepth 2 -name go.mod | sed 's#/go.mod$#/#'; echo '/nenhum-modulo-aninhado/') \
        > "$LANE_DIR/testfiles-${m//\//_}.txt" || true
      GOOS=linux go list -tags isolated -e -json=Dir,TestGoFiles,XTestGoFiles ./... > "$LANE_DIR/golist-linux-${m//\//_}.json"
      GOOS=darwin go list -tags isolated -e -json=Dir,TestGoFiles,XTestGoFiles ./... > "$LANE_DIR/golist-darwin-${m//\//_}.json"
      # arquivos das tags de integração: compilados pelo vet acima, não rodam aqui; saem nas notas pelo nome.
      GOOS=linux go list -tags "isolated $GO_INT_TAGS" -e -json=Dir,TestGoFiles,XTestGoFiles ./... > "$LANE_DIR/golist-int-${m//\//_}.json"
      intf=$(grep -rlE --include="*_test.go" "^//go:build ($(printf "%s" "$GO_INT_TAGS" | tr " " "|"))$" . | sort | tr "\n" " " || true)
      [ -z "$intf" ] || printf "go %s: compilam sem rodar (tags %s): %s; " "$m" "$GO_INT_TAGS" "$intf" >> "$LANE_DIR/notes"
      bun "$CI_DIR/go-skips.ts" check "$CI_DIR/go-skips.txt" "$LANE_DIR/gotest-${m//\//_}.json" "$LANE_DIR/notes" \
        "$LANE_DIR/testfiles-${m//\//_}.txt" "$LANE_DIR/golist-linux-${m//\//_}.json" "$LANE_DIR/golist-darwin-${m//\//_}.json" \
        "$LANE_DIR/golist-int-${m//\//_}.json"
      # testes de custo em tempo de parede (build tag isolated): fora da rodada paralela, sozinhos em seguida.
      # Os nomes saem dos arquivos com a tag; cada um tem de aparecer como PASS (teste que não rodou reprova).
      iso=$(grep -rl --include="*_test.go" "^//go:build isolated$" . | sort | while read -r f; do grep -o "^func Test[A-Za-z0-9_]*" "$f" | sed "s/^func //"; done | sort -u || true)
      if [ -n "$iso" ]; then
        go test -tags isolated -p 1 -count=1 -v -run "^($(printf "%s\n" $iso | paste -sd"|" -))\$" ./... > "$LANE_DIR/go-isolated-${m//\//_}.txt" 2>&1 \
          || { cat "$LANE_DIR/go-isolated-${m//\//_}.txt"; exit 1; }
        for t in $iso; do
          grep -q "^--- PASS: $t " "$LANE_DIR/go-isolated-${m//\//_}.txt" || { say "teste isolado não rodou: $t"; exit 1; }
        done
      fi
      # staticcheck e errcheck passam pelo portão de achados: dívida antiga na linha de base, nova bloqueia.
      go_lint "$(go env GOOS)" "${m//\//_}" || exit 1
      [ "$(go env GOHOSTOS)" = linux ] || go_lint linux "${m//\//_}-linux" || exit 1
      if scanner govulncheck; then
        # Em -format json o código de saída só é diferente de 0 quando a consulta falhou: falha fechada.
        govulncheck -format json ./... > "$LANE_DIR/govulncheck-${m//\//_}.json" 2>"$LANE_DIR/govulncheck.err" \
          || { say "govulncheck não consultou a base de vulnerabilidades: $(tail -2 "$LANE_DIR/govulncheck.err")"; exit 1; }
      fi
    )
  done
  if scanner errcheck; then bash "$CI_DIR/test/goos-linux.test.sh" "$ROOT" || return 1; fi # a passada GOOS=linux acha *_linux.go
  local rc=0
  if have staticcheck; then findings gate --tool staticcheck "$LANE_DIR"/staticcheck-*.json || rc=1; fi
  if have errcheck; then findings gate --tool errcheck "$LANE_DIR"/errcheck-*.txt || rc=1; fi
  if have govulncheck; then findings gate --tool govulncheck "$LANE_DIR"/govulncheck-*.json || rc=1; fi
  return $rc
}

# Fuzz curto por alvo (BK-EX45): crash é achado bloqueante; o corpus semente já roda na lane go.
lane_fuzz() {
  need go || return 0
  bash "$CI_DIR/test/fuzz.test.sh"
  # Alvos: a lista da CI que julga somada à da árvore testada. Uma branch que acrescenta um alvo novo passa a ser
  # julgada com ele; um alvo que ela tira da própria lista continua exigido pela lista da main (só aperta).
  local targets="$LANE_DIR/fuzz-targets.txt" own=/dev/null
  [ -f "$ROOT/tools/ci/fuzz-targets.txt" ] && own="$ROOT/tools/ci/fuzz-targets.txt"
  cat "$CI_DIR/fuzz-targets.txt" "$own" | grep -v "^[[:space:]]*\(#\|$\)" | awk "{print \$1\" \"\$2\" \"\$3}" | sort -u > "$targets"
  "$CI_DIR/fuzz.sh" --time "${CI_FUZZ_TIME:-30s}" --targets "$targets" --out "$LANE_DIR/fuzz"
}

# Recursos sob demanda (regra do mantenedor): nada de daemon parado depois da lane. Gradle sem
# daemon, compilador Kotlin dentro do processo do Gradle; ao fim de cada lane, para o que sobrou.
# Toolchains Java da máquina: GRADLE_JAVA_HOMES (lista separada por vírgula) ou, no macOS com Homebrew, os
# openjdk@17/21/25 instalados; o updater pede JDK 21 e o resto JDK 17, e a autodetecção do Gradle não acha os do Homebrew.
java_homes() {
  local homes="${GRADLE_JAVA_HOMES:-}" v h
  if [ -z "$homes" ]; then
    for v in 17 21 25; do
      h="/opt/homebrew/opt/openjdk@$v/libexec/openjdk.jdk/Contents/Home"
      [ -d "$h" ] && homes="${homes:+$homes,}$h"
    done
  fi
  printf %s "$homes"
}
gradle_run() {
  local homes; homes=$(java_homes)
  set -- ${homes:+"-Porg.gradle.java.installations.paths=$homes"} "$@"
  ./gradlew --no-daemon --console=plain -Pkotlin.compiler.execution.strategy=in-process \
    -Dorg.gradle.jvmargs="${CI_GRADLE_JVMARGS:--Xmx2g}" "$@"
}
# Daemons que a lane pode deixar. Só mata o que NÃO existia antes da lane: outras execuções
# (outras worktrees, outras threads, o IDE) compartilham o usuário e o GRADLE_USER_HOME, e um
# 'gradlew --stop' ou um pkill geral derrubaria builds delas no meio. Além de novo, o processo
# precisa estar órfão (pai 1): o daemon de uma build em andamento ainda tem o cliente como pai.
LEFTOVER_RE='GradleDaemon|GradleWrapperMain|KotlinCompileDaemon'
leftover_pids() { pgrep -u "$(id -u)" -f "$LEFTOVER_RE" 2>/dev/null | sort || true; }
stop_leftovers() { # $1 = arquivo com os PIDs de antes da lane
  local p
  for p in $(leftover_pids | comm -13 "$1" - 2>/dev/null); do
    [ "$(ps -o ppid= -p "$p" 2>/dev/null | tr -d ' ')" = 1 ] && kill "$p" 2>/dev/null
  done
  pkill -u "$(id -u)" -f "$LANE_DIR/contract-adapter-go" 2>/dev/null || true
}

lane_jvm() {
  need java || return 0
  # Sem os relatórios antigos o Gradle não considera :test UP-TO-DATE e roda de novo: um rerun sem mudança
  # escreve relatórios desta execução, que é o que junit_strict exige.
  find "$ROOT/java" "$ROOT/kotlin" -type d -path '*/build/test-results' -prune -exec rm -rf {} + 2>/dev/null || true
  touch "$LANE_DIR/.jvm-start"
  # sem o build cache: com ele (org.gradle.caching=true), :test sai FROM-CACHE com relatórios novos e nenhum teste roda
  (cd "$ROOT" && gradle_run test --no-build-cache)
  junit_strict "$ROOT" "$LANE_DIR/.jvm-start"
}

# Relatórios JUnit do Gradle: teste pulado (@Disabled, suposição falsa) ou nenhum teste é ausência, não sucesso.
junit_strict() { # $1 = raiz, $2 = marca do início (só relatórios desta execução)
  local tests skipped
  read -r tests skipped < <(find "$1" -path '*/build/test-results/*' -name 'TEST-*.xml' -newer "$2" -print0 2>/dev/null \
    | xargs -0 cat 2>/dev/null \
    | sed -nE 's/.*<testsuite [^>]*tests="([0-9]+)"[^>]*skipped="([0-9]+)".*/\1 \2/p' \
    | awk '{t += $1; s += $2} END {print t + 0, s + 0}')
  [ "$tests" -gt 0 ] || { say "JUnit: nenhum relatório de teste desta execução"; return 1; }
  # cada módulo com testes precisa ter relatório desta execução (um módulo que rodou não cobre o outro)
  local d
  while IFS= read -r d; do
    [ -n "$(find "$d/build/test-results" -name 'TEST-*.xml' -newer "$2" -print -quit 2>/dev/null)" ] \
      || { say "JUnit: ${d#"$1"/} tem src/test e nenhum relatório desta execução"; return 1; }
  done < <(find "$1/java" "$1/kotlin" -type d -path '*/src/test' -prune 2>/dev/null | sed 's#/src/test$##' | sort -u)
  [ "$skipped" -eq 0 ] || { say "JUnit: $skipped teste(s) pulado(s) de $tests"; return 1; }
  printf 'jvm: %s testes passaram; ' "$tests" >> "$LANE_DIR/notes"
}

lane_android() {
  need java || return 0
  if [ -z "${ANDROID_HOME:-${ANDROID_SDK_ROOT:-}}" ] && [ ! -f "$ROOT/local.properties" ]; then skip "sem Android SDK"; return 0; fi
  (cd "$ROOT" && gradle_run :possessio-android:assembleRelease :possessio-android:lintRelease)
}

lane_contract() {
  need bun || return 0
  local ran=0
  if have java; then
    (cd "$ROOT" && gradle_run :possessio-server:jar -q)
    bun "$ROOT/tools/contract/run.ts" -- java -cp "$ROOT/java/server/build/libs/possessio-server.jar" \
      dev.possessio.server.contract.ContractAdapterMain
    # matriz de ordem das checagens: o esperado vem do modelo formal (formal/Oracle.lean)
    bun "$ROOT/tools/contract/run.ts" --cases "$ROOT/spec/contract/validator-order-cases.json" -- java -cp "$ROOT/java/server/build/libs/possessio-server.jar" \
      dev.possessio.server.contract.ContractAdapterMain
    ran=$((ran + 1))
  fi
  if have go; then
    (cd "$ROOT/go" && go build -trimpath -o "$LANE_DIR/contract-adapter-go" ./cmd/contract-adapter)
    bun "$ROOT/tools/contract/run.ts" -- "$LANE_DIR/contract-adapter-go"
    bun "$ROOT/tools/contract/run.ts" --cases "$ROOT/spec/contract/validator-order-cases.json" -- "$LANE_DIR/contract-adapter-go"
    ran=$((ran + 1))
  fi
  if [ ! -f "$ROOT/rust/Cargo.toml" ]; then
    printf 'rust/ ausente: contrato só contra o gate e a integração JVM; ' >> "$LANE_DIR/notes"
  elif have cargo; then
    (cd "$ROOT/rust" && cargo build --locked --release -q --bin contract-adapter)
    bun "$ROOT/tools/contract/run.ts" -- "$ROOT/rust/target/release/contract-adapter"
    ran=$((ran + 1))
  fi
  [ "$ran" -ge 2 ] || { skip "contrato precisa de ao menos duas implementações (rodou $ran)"; return 0; }
}

lane_hardening() { # S-0011: scripts de deploy/hardening (feat/hardening); sem rede, sem chave
  local d="$ROOT/deploy/hardening"
  # Ausência não é sucesso: cada checador que a lane promete precisa existir. Roda por bash, para que tirar o bit
  # de execução de um script não desligue a checagem em silêncio.
  local f
  for f in check-digests.sh check-runtime.sh check-edge-tls.sh check-edge-sandbox.sh check-edge-isolation.sh test/run.sh; do
    [ -f "$d/$f" ] || { say "lane hardening: $d/$f não existe"; return 1; }
  done
  [ -f "$ROOT/deploy/container/test/run.sh" ] || { say "lane hardening: deploy/container/test/run.sh não existe"; return 1; }
  bash "$d/check-digests.sh"
  bash "$d/check-runtime.sh"
  # S-0028: TLS da borda, perfis seccomp/AppArmor e borda sem caminho para CA, KMS, PostgreSQL e Redis.
  bash "$d/check-edge-tls.sh"
  bash "$d/check-edge-sandbox.sh"
  bash "$d/check-edge-isolation.sh"
  # O Envoy que o `possessio init` gera (ConfigMap do Kubernetes) passa no mesmo checador; sem java, só aviso.
  if have java; then
    (cd "$ROOT" && gradle_run -q :possessio-cli:installDist)
    local cli_out="$LANE_DIR/cli-envoy"; rm -rf "$cli_out"
    "$ROOT/java/cli/build/install/possessio/bin/possessio" init --profile lab --layout l1 --dir "$cli_out" >/dev/null
    bash "$d/check-edge-tls.sh" - <"$cli_out/envoy/envoy.yaml"
  elif [ "${STRICT:-0}" = 1 ]; then
    say "lane hardening: sem java, o Envoy gerado pela CLI não seria conferido (modo estrito)"; return 1
  else
    printf 'sem java: Envoy gerado pela CLI não conferido\n' >> "$LANE_DIR/notes"
  fi
  # BK-CR01: os servidores têm OpenSSL 3.0 (Ubuntu 22.04 e 24.04, Debian 12), que recusa assinar com a CA sem pedido;
  # um OpenSSL mais novo deixaria certs.test e start.test passarem com a renovação quebrada. Na CI é exigido; aqui fica
  # anotado no resumo.
  local ossl; ossl=$(openssl version 2>/dev/null | awk '{print $2}')
  if [ "${GITHUB_ACTIONS:-}" = true ]; then
    case "$ossl" in 3.0.*) ;; *) say "lane hardening: OpenSSL ${ossl:-ausente}, e certs.test e start.test precisam do 3.0 dos servidores"; return 1 ;; esac
  else
    case "$ossl" in 3.0.*) ;; *) printf 'OpenSSL %s: certs.test e start.test não provam o 3.0 dos servidores (a CI prova)\n' "${ossl:-ausente}" >> "$LANE_DIR/notes" ;; esac
  fi
  bash "$d/test/run.sh"
  # S-0040: instalador da pilha em contêiner e trava do SO (hosts falsos, sem rede).
  bash "$ROOT/deploy/container/test/run.sh"
}

lane_vectors() {
  need bun || return 0
  cp "$ROOT/spec/vectors/vectors.json" "$LANE_DIR/before.json"
  (cd "$ROOT" && bun tools/vectors/generate.ts >/dev/null)
  bun -e 'const a=require(process.argv[1]),b=require(process.argv[2]);for(const k of ["thumbprints","ath","htu"])if(JSON.stringify(a[k])!==JSON.stringify(b[k])){console.error("vetor divergente: "+k);process.exit(1)}' \
    "$LANE_DIR/before.json" "$ROOT/spec/vectors/vectors.json" \
    || { cp "$LANE_DIR/before.json" "$ROOT/spec/vectors/vectors.json"; return 1; }
  cp "$LANE_DIR/before.json" "$ROOT/spec/vectors/vectors.json"
}

lane_formal() {
  need bun lake || return 0
  (cd "$ROOT" && bun formal/check.ts)
}

# bun test sai com 0 quando há teste pulado (skip), por fazer (todo) ou nenhum teste: ausência não é sucesso.
bun_test_strict() { # $1 = diretório
  local log="$LANE_DIR/buntest-$(basename "$1").log"
  # CI=true: o bun recusa test.only, que esconderia os outros testes do arquivo
  (cd "$1" && CI=true bun test) >"$log" 2>&1 || { cat "$log"; return 1; }
  cat "$log"
  local pass skip todo
  pass=$(sed -nE 's/^ *([0-9]+) pass$/\1/p' "$log" | tail -1)
  skip=$(sed -nE 's/^ *([0-9]+) skip$/\1/p' "$log" | tail -1)
  todo=$(sed -nE 's/^ *([0-9]+) todo$/\1/p' "$log" | tail -1)
  [ -n "$pass" ] && [ "$pass" -gt 0 ] || { say "bun test em $1: nenhum teste passou"; return 1; }
  [ "${skip:-0}" -eq 0 ] && [ "${todo:-0}" -eq 0 ] || { say "bun test em $1: ${skip:-0} pulado(s), ${todo:-0} por fazer"; return 1; }
  printf '%s: %s testes passaram; ' "$(basename "$1")" "$pass" >> "$LANE_DIR/notes"
}

lane_web() {
  need bun || return 0
  bun_test_strict "$ROOT/web"
}

lane_rn() {
  need bun || return 0
  bun_test_strict "$ROOT/bindings/react-native"
}

lane_flutter() {
  need flutter || return 0
  (cd "$ROOT/bindings/flutter" && flutter analyze --no-pub 2>/dev/null || flutter analyze)
  # Pelo relatório em JSON: teste pulado ou nenhum teste é ausência, não sucesso.
  local log="$LANE_DIR/flutter-test.json"
  (cd "$ROOT/bindings/flutter" && flutter test --reporter json) >"$log" || { tail -40 "$log"; return 1; }
  bun -e '
    const evs = require("fs").readFileSync(process.argv[1], "utf8").split("\n").filter((l) => l.startsWith("{")).map((l) => JSON.parse(l));
    const done = evs.filter((e) => e.type === "testDone" && !e.hidden);
    const passed = done.filter((e) => e.result === "success" && !e.skipped).length;
    const skipped = done.filter((e) => e.skipped).length;
    if (passed === 0 || skipped > 0) { console.error(`flutter test: ${passed} passaram, ${skipped} pulados`); process.exit(1); }
    require("fs").appendFileSync(process.argv[2], `flutter: ${passed} testes passaram; `);
  ' "$log" "$LANE_DIR/notes"
}

lane_swift() {
  [ "$(uname -s)" = Darwin ] || { skip "Swift e iOS só no macOS"; return 0; }
  need swift xcodebuild || return 0
  local log="$LANE_DIR/swift-test.log"
  (cd "$ROOT" && swift test) >"$log" 2>&1 || { tail -60 "$log"; return 1; }
  # XCTSkip e nenhum teste são ausência, não sucesso
  # Cada produto de teste imprime o próprio bloco: XCTest ("Executed N tests, with M tests skipped" logo depois de
  # "Test Suite 'All tests'") e Swift Testing ("Test run with N tests ... passed"; cada pulo numa linha "Test x()
  # skipped" ou "Suite X skipped"). Soma de todos os produtos.
  local n nx ns sk skt
  nx=$(awk "/Test Suite 'All tests' (passed|failed)/ {getline; if (match(\$0, /Executed [0-9]+ test/)) {split(substr(\$0, RSTART), a, \" \"); s += a[2]}} END {print s + 0}" "$log")
  ns=$(sed -nE 's/.*Test run with ([0-9]+) tests?.*/\1/p' "$log" | awk '{s += $1} END {print s + 0}')
  n=$(( ${nx:-0} + ${ns:-0} ))
  sk=$(sed -nE "/Test Suite 'All tests'/{n;s/.*with ([0-9]+) tests? skipped.*/\1/p;}" "$log" | awk '{s += $1} END {print s + 0}')
  skt=$(grep -cE '(Test|Suite) .* skipped' "$log" || true)
  sk=$(( ${sk:-0} + ${skt:-0} ))
  [ "$n" -gt 0 ] || { say "swift test: nenhum teste executado"; return 1; }
  [ "$sk" -eq 0 ] || { say "swift test: $sk teste(s) pulado(s)"; return 1; }
  printf 'swift: %s testes passaram; ' "$n" >> "$LANE_DIR/notes"
  (cd "$ROOT" && xcodebuild -scheme Possessio -destination 'generic/platform=iOS' build -quiet)
}

# ---------------------------------------------------------------- execução e relatório

# Resumo de uma lane reprovada: primeiro as linhas de bloqueio (achado, recusa, teste que falhou), para que nunca fiquem
# escondidas atrás dos avisos; depois o fim do log, como antes. Só apresentação: o status da lane não muda aqui.
show_failure() { # $1 = log da lane
  local block
  # Linhas "ok ..." dos testes de shell descrevem recusas que passaram: não são bloqueio.
  block=$(grep -E '✘|recusad|--- FAIL|^FAIL|panic:|SC[0-9]{4}|FALHA' "$1" | grep -Ev '^[[:space:]]*ok[[:space:]]' | head -30 || true)
  if [ -n "$block" ]; then
    printf '    bloqueios:\n'
    printf '%s\n' "$block" | sed 's/^/      /'
    printf '    fim do log:\n'
  fi
  tail -25 "$1" | sed 's/^/    /'
}

run_lanes() { # $@ = lanes; grava $OUT/summary.tsv; retorna 1 se alguma falhou (ou pulou em modo estrito)
  local lane status start dur failed=0 reason
  mkdir -p "$OUT"
  : > "$OUT/summary.tsv"
  for lane in "$@"; do
    LANE_DIR="$OUT/$lane"; rm -rf "$LANE_DIR"; mkdir -p "$LANE_DIR"
    say "${B}▶ $lane${N}"
    start=$(date +%s)
    leftover_pids > "$LANE_DIR/.pids-before"
    # Processo próprio: dentro de "if" o bash desliga o set -e, e uma lane passaria com erro.
    if BASE="$BASE" LANE_DIR="$LANE_DIR" "$CI_DIR/ci.sh" _lane-exec "$lane" > "$LANE_DIR/log.txt" 2>&1; then
      if [ -f "$LANE_DIR/skip" ]; then status=skip; else status=pass; fi
    else status=fail; fi
    LANE_DIR="$LANE_DIR" stop_leftovers "$LANE_DIR/.pids-before"
    dur=$(( $(date +%s) - start ))
    reason=""
    [ -f "$LANE_DIR/skip" ] && reason=$(sed 's/^skip: //' "$LANE_DIR/skip")
    [ -f "$LANE_DIR/notes" ] && reason="$reason$(cat "$LANE_DIR/notes")"
    if [ "$status" = skip ] && [ "${STRICT:-0}" = 1 ]; then
      if allowed_skip "$lane"; then reason="$reason (pulo declarado: ${CI_ALLOW_SKIP:-$ALLOW_SKIP})"
      else status=fail; reason="$reason; lane afetada não rodou em modo estrito"; fi
    fi
    printf '%s\t%s\t%s\t%s\n' "$lane" "$status" "$dur" "$reason" >> "$OUT/summary.tsv"
    case $status in
      pass) say "  ${G}✔ $lane (${dur}s)${N}" ;;
      skip) say "  ${Y}○ $lane pulada: $reason${N}" ;;
      fail) failed=1; say "  ${R}✘ $lane (${dur}s)${N} $reason"; show_failure "$LANE_DIR/log.txt" >&2 ;;
    esac
  done
  return $failed
}

cmd_run() {
  local all=0 lanes
  BASE=$(base_ref)
  while [ $# -gt 0 ]; do
    case $1 in
      --base) BASE=$2; shift ;;
      --all) all=1 ;;
      --strict) STRICT=1 ;;
      *) die "opção desconhecida: $1" ;;
    esac; shift
  done
  if [ "$all" = 1 ]; then lanes=$ALL_LANES; else lanes=$(changed_files "$BASE" | lanes_for | tr '\n' ' '); fi
  say "${B}Lanes:${N} $lanes  (base $BASE)"
  # shellcheck disable=SC2086
  run_lanes $lanes
}

# ---------------------------------------------------------------- fila de merge

lock() {
  mkdir -p "$STATE"
  local i=0 owner pid host
  until mkdir "$STATE/merge.lock" 2>/dev/null; do
    # Lock de processo morto neste host (sessão encerrada, kill -9): recupera e registra.
    owner=$(cat "$STATE/merge.lock/owner" 2>/dev/null || true)
    if [ -n "$owner" ]; then
      read -r pid host _ <<<"$owner"
      if [ "$host" = "$(lock_host)" ] && ! kill -0 "$pid" 2>/dev/null && ! ps -p "$pid" >/dev/null 2>&1; then
        printf '%s\tstale-lock %s\n' "$(now)" "$owner" >> "$STATE/bypass.log"
        say "${Y}⚠ lock de processo morto removido ($owner); registrado em $STATE/bypass.log${N}"
        rm -rf "$STATE/merge.lock"; continue
      fi
    fi
    i=$((i + 1)); [ $i -gt 600 ] && die "fila travada há 10 min: $STATE/merge.lock (dono: ${owner:-desconhecido})"
    sleep 1
  done
  printf '%s %s %s\n' "$$" "$(lock_host)" "$(date -u +%FT%TZ)" > "$STATE/merge.lock/owner"
  trap unlock EXIT
}
unlock() { rm -rf "$STATE/merge.lock" 2>/dev/null || true; }
# Nome estável do host (o hostname do macOS pode devolver o IP, que muda com a rede).
lock_host() { scutil --get LocalHostName 2>/dev/null || hostname -s 2>/dev/null || uname -n; }

report_path() { printf '%s/reports/%s.json' "$STATE" "$1"; }   # $1 = árvore mesclada

cmd_merge_check() {
  local branch="" into=$PROTECTED_BRANCH base_sha
  while [ $# -gt 0 ]; do
    case $1 in
      --check-only|--no-merge) MERGE_MODE=check ;;
      --into) into=$2; shift ;;
      -*) die "opção desconhecida: $1" ;;
      *) if [ -z "$branch" ]; then branch=$1; else into=$1; fi ;;
    esac; shift
  done
  [ -n "$branch" ] || die "uso: ci.sh merge-check BRANCH [--into REF] [--check-only]"
  local head_sha wt tree rc=0 started
  git rev-parse -q --verify "$branch^{commit}" >/dev/null || die "branch inexistente: $branch"
  base_sha=$(git rev-parse "$into"); head_sha=$(git rev-parse "$branch")
  [ "$base_sha" != "$head_sha" ] || die "$branch já é a $into"
  if git merge-base --is-ancestor "$head_sha" "$base_sha"; then die "$branch já está na $into"; fi
  started=$(now)
  wt="${TMPDIR:-/tmp}/possessio-ci/wt-$$"
  rm -rf "$wt"; mkdir -p "$(dirname "$wt")"
  git worktree add -q --detach "$wt" "$base_sha"
  # shellcheck disable=SC2064
  trap "git -C '$ROOT' worktree remove --force '$wt' >/dev/null 2>&1; rm -rf '$wt' '$wt.base-ci' '$wt.out'; rm -rf '$STATE/merge.lock'" EXIT
  say "${B}merge-check${N} $branch ($head_sha) → $into ($base_sha)"
  if ! git -C "$wt" -c core.hooksPath=/dev/null merge --no-ff --no-commit -q "$head_sha" >/dev/null 2>&1; then
    git -C "$wt" diff --name-only --diff-filter=U >&2 || true
    die "conflito ao mesclar $branch na $into: rebase a branch sobre a $into e tente de novo"
  fi
  tree=$(git -C "$wt" write-tree)
  ( cd "$wt" && git -c core.hooksPath=/dev/null commit -q --no-verify -m "ci: merge-check $branch" >/dev/null )
  # A CI que julga é a da main (a branch não afrouxa as próprias regras). Se a branch muda a CI,
  # a versão nova também precisa passar. Sem tools/ci na main (primeira vez), vale a da branch.
  local runs="" cibase="$wt.base-ci" lanes
  if git cat-file -e "$base_sha:tools/ci/ci.sh" 2>/dev/null; then
    mkdir -p "$cibase"; git archive "$base_sha" tools/ci | tar -x -C "$cibase"
    runs="base:$cibase/tools/ci/ci.sh"
    git diff --quiet "$base_sha" "$tree" -- tools/ci .githooks .github || runs="$runs branch:$wt/tools/ci/ci.sh"
  else
    # Sem CI na main: vale a da branch, ou, se ela não traz CI, a cópia que está rodando agora.
    if [ -x "$wt/tools/ci/ci.sh" ]; then runs="bootstrap:$wt/tools/ci/ci.sh"; else runs="bootstrap:$CI_DIR/ci.sh"; fi
  fi
  local run label script summaries=""
  for run in $runs; do
    label=${run%%:*}; script=${run#*:}
    lanes=$(cd "$wt" && "$script" _lanes "$base_sha" "$tree" | tr '\n' ' ')
    say "${B}CI $label — lanes:${N} $lanes"
    ( cd "$wt" && CI_OUT="$wt.out/$label" CI_BASE="$base_sha" CI_RANGE="$base_sha..$head_sha" STRICT=1 \
        "$script" _run-lanes $lanes ) || rc=1
    summaries="$summaries --summary $label=$wt.out/$label/summary.tsv --expect $label=$(printf %s "$lanes" | tr -s " " ",")"
  done
  mkdir -p "$STATE/reports"
  # shellcheck disable=SC2086
  bun "$CI_DIR/report.ts" $summaries --branch "$branch" --branch-sha "$head_sha" \
    --base "$into" --base-sha "$base_sha" --tree "$tree" --started "$started" --out "$(report_path "$tree")" >&2
  # Rodada que saiu com erro nunca deixa relatório "pass" para o merge achar depois.
  if [ $rc != 0 ] && [ -f "$(report_path "$tree")" ]; then
    bun -e 'const f=process.argv[1],r=JSON.parse(require("fs").readFileSync(f,"utf8"));r.result="fail";r.runError=true;require("fs").writeFileSync(f,JSON.stringify(r,null,2)+"\n")' "$(report_path "$tree")"
  fi
  if [ $rc = 0 ]; then
    say "${G}✔ $branch pronta para a $into.${N} Relatório: $(report_path "$tree")"
    # Merge automático só na branch protegida.
    [ "$MERGE_MODE" = auto ] && [ "$into" = "$PROTECTED_BRANCH" ] && { trap unlock EXIT; git -C "$ROOT" worktree remove --force "$wt" >/dev/null 2>&1 || true; cmd_merge "$branch"; return; }
    if [ "$into" = "$PROTECTED_BRANCH" ] && [ "$MERGE_MODE" != check ]; then say "  Para mesclar: tools/ci/ci.sh merge $branch"
    else say "  Só verificação (MERGE_MODE=$MERGE_MODE, base $into): nada foi mesclado"; fi
  else
    say "${R}✘ $branch não pode entrar na $into.${N} Relatório: $(report_path "$tree")"
    return 1
  fi
}

cmd_merge() {
  # Mescla sem depender do checkout atual (o modo auto roda de qualquer branch): o merge commit é
  # montado com a árvore já testada e a main avança por ela; o hook confere o relatório de novo.
  local branch=$1 into=$PROTECTED_BRANCH base_sha head_sha tree rep lanes digest new wt_main
  [ "$MERGE_MODE" != check ] || die "MERGE_MODE=check: este modo nunca mescla"
  base_sha=$(git rev-parse "$into"); head_sha=$(git rev-parse "$branch")
  tree=$(git merge-tree --write-tree "$base_sha" "$head_sha" 2>/dev/null | head -1) || die "conflito: rode merge-check"
  rep=$(report_path "$tree")
  [ -f "$rep" ] || die "sem relatório da fila para $branch sobre a $into atual. Rode: tools/ci/ci.sh merge-check $branch"
  bun -e 'const r=require(process.argv[1]);if(r.result!=="pass"||r.branchSha!==process.argv[2]||r.baseSha!==process.argv[3]){console.error("relatório não está verde ou não é desta combinação de commits");process.exit(1)}' \
    "$rep" "$head_sha" "$base_sha" || die "rode de novo: tools/ci/ci.sh merge-check $branch"
  lanes=$(bun -e 'const r=require(process.argv[1]);console.log(r.lanes.filter(l=>l.status==="pass").map(l=>l.lane).join(","))' "$rep")
  digest=$(git hash-object "$rep")
  # Com commit.gpgsign ligado no repositório, o merge da fila sai assinado como os outros commits.
  local sgn=""; [ "$(git config --bool commit.gpgsign 2>/dev/null)" = true ] && sgn=1
  new=$(printf 'merge: %s\n\nCI-Report: %s\nCI-Lanes: %s\nCI-Tree: %s\n' "$branch" "$digest" "$lanes" "$tree" \
    | git commit-tree ${sgn:+-S} "$tree" -p "$base_sha" -p "$head_sha")
  # Se a main está em checkout em alguma worktree, avança por ela (arquivos acompanham); senão, só a ref.
  wt_main=$(git worktree list --porcelain | awk -v b="branch refs/heads/$into" '/^worktree /{w=substr($0,10)} $0==b{print w}')
  if [ -n "$wt_main" ]; then
    [ -z "$(git -C "$wt_main" status --porcelain --untracked-files=no)" ] \
      || die "a $into está em checkout em $wt_main com mudanças; o merge fica para quando ela estiver limpa"
    git -C "$wt_main" merge --ff-only -q "$new"
  else
    git update-ref -m "possessio-ci: merge $branch" "refs/heads/$into" "$new" "$base_sha"
  fi
  [ "$(git rev-parse "$into^{tree}")" = "$tree" ] || die "árvore do merge difere da testada (não deveria acontecer)"
  git notes --ref=ci add -f -F "$rep" "$new"
  [ "$(git config core.hooksPath || true)" = "$STATE/current/.githooks" ] && snapshot_ci
  say "${G}✔ $branch mesclada na $into ($(git rev-parse --short "$new")); relatório em git notes --ref=ci${N}"
}

cmd_queue() {
  local merge=0 b branches=""
  for b in "$@"; do case $b in --merge) merge=1 ;; *) branches="$branches $b" ;; esac; done
  [ -n "$branches" ] || die "uso: ci.sh queue BRANCH... [--merge]"
  for b in $branches; do
    ( "$CI_DIR/ci.sh" merge-check "$b" ) || die "fila parou em $b"
    if [ "$MERGE_MODE" = check ]; then continue; fi   # check: nada entra
    if [ $merge = 1 ] || [ "$MERGE_MODE" = auto ]; then
      if [ "$MERGE_MODE" != auto ]; then ( "$CI_DIR/ci.sh" merge "$b" ) || die "merge de $b falhou"; fi
    else
      say "${Y}Fila parada depois de $b (MERGE_MODE=confirm): confirme com 'ci.sh merge $b' ou rode a fila com --merge${N}"
      return 0
    fi
  done
}

cmd_status() {
  mkdir -p "$STATE/reports"
  local f
  for f in $(ls -t "$STATE/reports"/*.json 2>/dev/null | head -"${1:-10}"); do
    bun -e 'const r=require(process.argv[1]);console.log([r.finished,r.result.toUpperCase().padEnd(4),r.branch,r.branchSha.slice(0,8),"→",r.base,r.baseSha.slice(0,8),r.lanes.map(l=>l.lane+(l.status==="pass"?"":"("+l.status+")")).join(" ")].join("  "))' "$f"
  done
}

# ---------------------------------------------------------------- hooks e guarda da main

snapshot_ci() { # CI da main congelada para os hooks; atualizada a cada merge da fila
  local dst="$STATE/current"
  rm -rf "$dst.new"; mkdir -p "$dst.new"
  if git cat-file -e "$PROTECTED_BRANCH:tools/ci/ci.sh" 2>/dev/null; then
    git archive "$PROTECTED_BRANCH" tools/ci .githooks | tar -x -C "$dst.new"
  else
    mkdir -p "$dst.new/tools"; cp -R "$CI_DIR" "$dst.new/tools/ci"; cp -R "$CI_DIR/../../.githooks" "$dst.new/.githooks"
  fi
  rm -rf "$dst"; mv "$dst.new" "$dst"
}

cmd_hooks() {
  case ${1:-install} in
    install)
      snapshot_ci
      # Caminho absoluto: os hooks valem em qualquer checkout, até de branch antiga sem .githooks.
      git config core.hooksPath "$STATE/current/.githooks"
      git config "branch.$PROTECTED_BRANCH.mergeoptions" "--no-ff"
      git config notes.displayRef refs/notes/ci
      say "${G}✔ hooks ligados ($STATE/current/.githooks, cópia da $PROTECTED_BRANCH) e $PROTECTED_BRANCH protegida${N}" ;;
    uninstall)
      git config --unset core.hooksPath || true
      git config --unset "branch.$PROTECTED_BRANCH.mergeoptions" || true
      say "hooks desligados" ;;
    *) die "uso: ci.sh hooks install|uninstall" ;;
  esac
}

guard_main() { # stdin: "<old> <new> <ref>" do reference-transaction (estado prepared)
  local old new ref zero=0000000000000000000000000000000000000000 tree parents
  while read -r old new ref; do
    [ "$ref" = "refs/heads/$PROTECTED_BRANCH" ] || continue
    [ "$new" = "$zero" ] && die "apagar a $PROTECTED_BRANCH não é permitido"
    # O git manda old zerado quando quem chamou não informou o valor antigo (branch -f, update-ref):
    # o valor de verdade é o que a ref aponta agora, antes da transação.
    old=$(git rev-parse -q --verify "$ref" 2>/dev/null || echo "$zero")
    [ "$old" = "$zero" ] && continue                         # criação inicial (clone, bundle)
    [ "$old" = "$new" ] && continue
    if [ -n "${POSSESSIO_CI_BYPASS:-}" ]; then
      mkdir -p "$STATE"
      printf '%s\t%s\t%s..%s\t%s\n' "$(now)" "$(git config user.email || true)" "$old" "$new" "$POSSESSIO_CI_BYPASS" >> "$STATE/bypass.log"
      say "${Y}⚠ guarda da $PROTECTED_BRANCH contornada: $POSSESSIO_CI_BYPASS (registrado em $STATE/bypass.log)${N}"
      continue
    fi
    tree=$(git rev-parse "$new^{tree}")
    parents=$(git rev-list --parents -n1 "$new" | wc -w | tr -d ' ')
    if [ "$parents" -ge 3 ] && [ "$(git rev-parse "$new^1")" = "$old" ] && [ -f "$(report_path "$tree")" ] \
       && bun -e 'const r=require(process.argv[1]);process.exit(r.result==="pass"&&r.baseSha===process.argv[2]?0:1)' "$(report_path "$tree")" "$old"; then
      continue
    fi
    die "a $PROTECTED_BRANCH só recebe merge da fila: tools/ci/ci.sh merge-check <branch> && tools/ci/ci.sh merge <branch>.
  Commit direto, fast-forward e reset na $PROTECTED_BRANCH são recusados. Emergência: POSSESSIO_CI_BYPASS=\"motivo\" (fica registrado)."
  done
}

cmd_hook() {
  local name=$1; shift
  case $name in
    pre-commit)  BASE=HEAD; bun "$CI_DIR/policy.ts" --staged
                 if have gitleaks; then gitleaks git --pre-commit --staged --no-banner --redact -l warn -c "$CI_DIR/gitleaks.toml" "$ROOT" >&2 \
                   || die "gitleaks achou segredo no que está staged"; else say "${Y}gitleaks ausente: rode tools/ci/ci.sh tools${N}"; fi ;;
    commit-msg)  bun "$CI_DIR/policy.ts" --commit-msg "$1" ;;
    pre-merge-commit) : ;;   # a decisão fica no reference-transaction, que vê o commit final
    reference-transaction) [ "$1" = prepared ] && guard_main || cat >/dev/null ;;
    *) : ;;
  esac
}

# ---------------------------------------------------------------- ferramentas, liberação local

cmd_tools() {
  have go || die "precisa de Go para instalar as ferramentas"
  mkdir -p "$TOOLS"
  local spec
  for spec in \
    "golang.org/x/vuln/cmd/govulncheck@$GOVULNCHECK_VERSION" \
    "github.com/securego/gosec/v2/cmd/gosec@$GOSEC_VERSION" \
    "honnef.co/go/tools/cmd/staticcheck@$STATICCHECK_VERSION" \
    "github.com/kisielk/errcheck@$ERRCHECK_VERSION" \
    "github.com/zricethezav/gitleaks/v8@$GITLEAKS_VERSION" \
    "github.com/google/osv-scanner/v2/cmd/osv-scanner@$OSV_SCANNER_VERSION" \
    "github.com/anchore/syft/cmd/syft@$SYFT_VERSION" \
    "github.com/sigstore/cosign/v2/cmd/cosign@$COSIGN_VERSION" \
    "github.com/rhysd/actionlint/cmd/actionlint@$ACTIONLINT_VERSION"; do
    say "  go install $spec"; GOBIN="$TOOLS" go install "$spec"
  done
  say "${G}✔ ferramentas em $TOOLS${N}"
}

cmd_doctor() {
  local t v lane
  printf '%-14s %s\n' ferramenta versão
  for t in git bash go java bun cargo lake flutter swift xcodebuild gitleaks gosec govulncheck staticcheck errcheck osv-scanner syft cosign actionlint semgrep; do
    if have "$t"; then
      case $t in
        go) v=$(go version | awk '{print $3}') ;; java) v=$(java -version 2>&1 | head -1) ;;
        gosec|errcheck|staticcheck|govulncheck) v=$(go version -m "$(command -v $t)" 2>/dev/null | awk '$1=="mod"{print $3; exit}') ;;
        *) v=$("$t" --version 2>/dev/null | head -1 || true) ;;
      esac
      printf '%-14s %s\n' "$t" "${v:-ok}"
    else printf '%-14s %s\n' "$t" "${Y}ausente${N}"; fi
  done
  printf '\nhooks: %s   proteção da %s: %s\n' "$(git config core.hooksPath || echo desligados)" "$PROTECTED_BRANCH" \
    "$(git config "branch.$PROTECTED_BRANCH.mergeoptions" || echo não)"
}

cmd_release_local() { # SBOM + proveniência in-toto + assinatura de cada arquivo de DIR
  local dir=${1:-$OUT/dist} f
  need_tools() { for t in "$@"; do have "$t" || die "falta $t (tools/ci/ci.sh tools)"; done; }
  need_tools syft cosign bun
  mkdir -p "$dir"
  if [ -z "$(ls -A "$dir" 2>/dev/null)" ]; then
    say "construindo binários Go reprodutíveis em $dir"
    (cd "$ROOT/go" && CGO_ENABLED=0 go build -trimpath -ldflags=-buildid= -o "$dir/" ./cmd/possessio-gate ./cmd/contract-adapter)
  fi
  syft scan "dir:$ROOT" -q -o "cyclonedx-json=$dir/sbom.cdx.json" -o "spdx-json=$dir/sbom.spdx.json"
  bun "$CI_DIR/provenance.ts" --dir "$dir" --out "$dir/provenance.intoto.json"
  local key=${COSIGN_KEY:-$STATE/cosign.key}
  if [ ! -f "$key" ]; then
    say "${Y}sem chave local: gerando $key (só para o laboratório; o forge usa keyless)${N}"
    mkdir -p "$STATE"; (cd "$STATE" && COSIGN_PASSWORD=${COSIGN_PASSWORD:-} cosign generate-key-pair >/dev/null)
  fi
  for f in "$dir"/*; do
    case $f in *.sig|*.bundle|*.pub) continue ;; esac
    COSIGN_PASSWORD=${COSIGN_PASSWORD:-} cosign sign-blob --yes --tlog-upload=false --key "$key" \
      --bundle "$f.bundle" "$f" >/dev/null 2>&1
  done
  cp "${key%.key}.pub" "$dir/cosign.pub"
  say "${G}✔ $dir: SBOM (CycloneDX e SPDX), proveniência e assinaturas .bundle${N}"
  say "  verificar: cosign verify-blob --key $dir/cosign.pub --bundle ARQ.bundle --insecure-ignore-tlog ARQ"
}

cmd_pin_actions() {
  local wf line ref repo tag sha
  for wf in "$ROOT"/.github/workflows/*.yml; do
    grep -oE 'uses: [A-Za-z0-9_.-]+/[A-Za-z0-9_./-]+@[A-Za-z0-9_.-]+' "$wf" | sort -u | while read -r _ ref; do
      repo=${ref%@*}; tag=${ref#*@}
      case $tag in [0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f][0-9a-f]*) [ ${#tag} = 40 ] && continue ;; esac
      sha=$(git ls-remote "https://github.com/$(printf '%s' "$repo" | cut -d/ -f1-2).git" "refs/tags/$tag^{}" "refs/tags/$tag" | head -1 | cut -f1)
      [ -n "$sha" ] || { say "${Y}não resolvi $ref${N}"; continue; }
      bun -e 'const fs=require("fs");const[f,r,s,t]=process.argv.slice(1);fs.writeFileSync(f,fs.readFileSync(f,"utf8").split(r).join(r.split("@")[0]+"@"+s+" # "+t))' "$wf" "$ref" "$sha" "$tag"
      say "  $ref → $sha"
    done
  done
}

# ---------------------------------------------------------------- despacho

cmd=${1:-help}; [ $# -gt 0 ] && shift
case $cmd in
  doctor) cmd_doctor ;;
  tools) cmd_tools ;;
  hooks) cmd_hooks "$@" ;;
  hook) cmd_hook "$@" ;;
  lanes) BASE=$(base_ref); [ "${1:-}" = --base ] && BASE=$2; changed_files "$BASE" | lanes_for ;;
  run) cmd_run "$@" ;;
  lane) BASE=$(base_ref); run_lanes "$@" ;;
  _run-lanes) BASE=$(base_ref); run_lanes "$@" ;;
  _lane-exec) LANE_DIR=${LANE_DIR:?}; BASE=${BASE:?}; "lane_$1" ;;
  _lanes) changed_names "$1" "$2" | lanes_for ;;
  merge-check) [ $# -ge 1 ] || die "uso: ci.sh merge-check BRANCH"; lock; cmd_merge_check "$@" ;;
  merge) [ $# -ge 1 ] || die "uso: ci.sh merge BRANCH"; lock; cmd_merge "$1" ;;
  queue) cmd_queue "$@" ;;
  status) cmd_status "$@" ;;
  baseline) bun "$CI_DIR/findings.ts" baseline "$@" --dir "$OUT" ;;
  release-local) cmd_release_local "$@" ;;
  pin-actions) cmd_pin_actions ;;
  help|-h|--help) sed -n '5,22p' "$0" | sed 's/^# \{0,1\}//' ;;
  *) die "comando desconhecido: $cmd (tools/ci/ci.sh help)" ;;
esac

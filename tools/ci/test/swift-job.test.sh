#!/usr/bin/env bash
# Copyright 2026 Under Protection
# SPDX-License-Identifier: AGPL-3.0-only
#
# O job swift (Swift e iOS, só no macOS) continua obrigatório em ci.yml e release.yml: roda num rótulo macOS, tem
# timeout, não pode falhar calado (continue-on-error) e o portão (ci-gate, build da liberação) depende dele. Offline.
#   bash tools/ci/test/swift-job.test.sh
set -u
root=$(git rev-parse --show-toplevel 2>/dev/null || (cd "$(dirname "$0")/../../.." && pwd))
fails=0; passes=0
ok()  { passes=$((passes+1)); echo "  ok: $1"; }
bad() { fails=$((fails+1)); echo "  FALHOU: $1"; }
job() { awk -v j="  $2:" '$0==j{f=1;next} f&&/^  [a-z][a-z-]*:/{f=0} f' "$1"; } # job <workflow> <nome>

for wf in ci release; do
  f="$root/.github/workflows/$wf.yml"
  [ -f "$f" ] || { bad "$wf.yml existe"; continue; }
  s=$(job "$f" swift)
  [ -n "$s" ] && ok "$wf: job swift existe" || bad "$wf: job swift existe"
  printf '%s\n' "$s" | grep -Eq '^    runs-on: macos-[0-9a-z.-]+$' && ok "$wf: swift roda num rótulo macOS" || bad "$wf: swift roda num rótulo macOS"
  printf '%s\n' "$s" | grep -Eq '^    timeout-minutes: [0-9]+$' && ok "$wf: swift tem timeout" || bad "$wf: swift tem timeout"
  printf '%s\n' "$s" | grep -q 'continue-on-error' && bad "$wf: swift sem continue-on-error" || ok "$wf: swift sem continue-on-error"
  printf '%s\n' "$s" | grep -q 'lane swift' && ok "$wf: swift roda a lane swift" || bad "$wf: swift roda a lane swift"
done
g=$(job "$root/.github/workflows/ci.yml" ci-gate)
printf '%s\n' "$g" | grep -Eq '^    needs: \[.*\bswift\b.*\]$' && ok "ci-gate depende do swift" || bad "ci-gate depende do swift"
b=$(job "$root/.github/workflows/release.yml" build)
printf '%s\n' "$b" | grep -Eq '^    needs: (swift|\[.*\bswift\b.*\])$' && ok "build da liberação depende do swift" || bad "build da liberação depende do swift"
echo "swift-job.test.sh: $passes/$((passes+fails))"
[ "$fails" = 0 ]

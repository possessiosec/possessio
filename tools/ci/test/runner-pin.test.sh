#!/usr/bin/env bash
# Copyright 2026 Under Protection
# SPDX-License-Identifier: AGPL-3.0-only
#
# A imagem dos runners e o shellcheck ficam fixos (a release da v0.1.29 parou porque o ubuntu-latest virou 26.04, com
# OpenSSL 3.5, e o Ubuntu 24.04 traz um shellcheck mais velho que reprova SC2015): nenhum workflow usa ubuntu-latest;
# a lane hardening roda no ubuntu-24.04 no ci.yml e no release.yml, e o build da liberação não a roda no 26.04 e
# espera por ela; toda lane do Linux põe o shellcheck de versions.env no PATH antes de rodar. Offline.
#   bash tools/ci/test/runner-pin.test.sh [RAIZ]
set -u
root=${1:-$(git rev-parse --show-toplevel 2>/dev/null || (cd "$(dirname "$0")/../../.." && pwd))}
fails=0; passes=0
ok()  { passes=$((passes+1)); echo "  ok: $1"; }
bad() { fails=$((fails+1)); echo "  FALHOU: $1"; }
job() { awk -v j="  $2:" '$0==j{f=1;next} f&&/^  [a-z][a-z-]*:/{f=0} f' "$1"; } # job <workflow> <nome>
wf="$root/.github/workflows"

n=$(grep -l 'ubuntu-latest' "$wf"/*.yml 2>/dev/null | wc -l | tr -d ' ')
if [ "$n" = 0 ]; then ok "nenhum workflow em ubuntu-latest"; else bad "nenhum workflow em ubuntu-latest ($n arquivo(s))"; fi
if grep -qx '    - ubuntu-26.04' "$root/.github/actionlint.yaml" 2>/dev/null; then ok "actionlint conhece o ubuntu-26.04"; else bad "actionlint conhece o ubuntu-26.04"; fi

l=$(job "$wf/ci.yml" lane)
if printf '%s\n' "$l" | grep -qF "runs-on: \${{ matrix.lane == 'hardening' && 'ubuntu-24.04' || 'ubuntu-26.04' }}"; then ok "ci.yml: hardening no 24.04, o resto no 26.04"; else bad "ci.yml: hardening no 24.04, o resto no 26.04"; fi
if printf '%s\n' "$l" | awk '/shellcheck-pin.sh/{p=NR} /ci.sh lane/{c=NR} END{exit !(p && c && p<c)}'; then ok "ci.yml: shellcheck fixo antes da lane"; else bad "ci.yml: shellcheck fixo antes da lane"; fi

h=$(job "$wf/release.yml" hardening)
if printf '%s\n' "$h" | grep -qx '    runs-on: ubuntu-24.04'; then ok "release.yml: job hardening no 24.04"; else bad "release.yml: job hardening no 24.04"; fi
if printf '%s\n' "$h" | awk '/shellcheck-pin.sh/{p=NR} /ci.sh lane hardening/{c=NR} END{exit !(p && c && p<c)}'; then ok "release.yml: hardening com shellcheck fixo antes da lane"; else bad "release.yml: hardening com shellcheck fixo antes da lane"; fi
b=$(job "$wf/release.yml" build)
if printf '%s\n' "$b" | grep -Eq '^    needs: \[.*\bhardening\b.*\]$'; then ok "release.yml: build espera o hardening"; else bad "release.yml: build espera o hardening"; fi
if printf '%s\n' "$b" | grep -qF "grep -vxE 'swift|hardening'"; then ok "release.yml: build não roda hardening fora do 24.04"; else bad "release.yml: build não roda hardening fora do 24.04"; fi
if printf '%s\n' "$b" | awk '/shellcheck-pin.sh/{p=NR} /ci.sh lane/{c=NR} END{exit !(p && c && p<c)}'; then ok "release.yml: build com shellcheck fixo antes das lanes"; else bad "release.yml: build com shellcheck fixo antes das lanes"; fi

# shellcheck source=/dev/null
v=$(. "$root/tools/ci/versions.env" && printf '%s %s' "${SHELLCHECK_VERSION:-}" "${SHELLCHECK_SHA256_LINUX_X86_64:-}")
if printf '%s\n' "$v" | grep -Eqx 'v[0-9]+\.[0-9]+\.[0-9]+ [0-9a-f]{64}'; then ok "versions.env: versão e sha256 do shellcheck"; else bad "versions.env: versão e sha256 do shellcheck"; fi
if grep -q 'sha256sum -c' "$root/tools/ci/shellcheck-pin.sh"; then ok "shellcheck-pin confere o sha256 antes de extrair"; else bad "shellcheck-pin confere o sha256"; fi
echo "runner-pin.test.sh: $passes/$((passes+fails))"
[ "$fails" = 0 ]

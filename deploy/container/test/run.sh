#!/usr/bin/env bash
# Copyright 2026 Under Protection
# SPDX-License-Identifier: AGPL-3.0-only
#
# Testes offline da entrega em contêiner (S-0040): instalador e trava do SO com hosts falsos, em cada interpretador
# disponível (sh, dash, busybox), e o gerador do pacote. Sem rede, sem root, sem Docker.
#   deploy/container/test/run.sh
set -u
here=$(cd "$(dirname "$0")" && pwd)
status=0
for s in sh dash; do
  command -v "$s" >/dev/null 2>&1 || continue
  echo "== install.test.sh (SH=$s)"
  SH=$s bash "$here/install.test.sh" | grep -v '^  ok' || true
  SH=$s bash "$here/install.test.sh" >/dev/null 2>&1 || status=1
done
echo "== advisor.test.sh"
bash "$here/advisor.test.sh" | grep -v "^  ok" || true
bash "$here/advisor.test.sh" >/dev/null 2>&1 || status=1
echo "== support-spool.test.sh"
bash "$here/support-spool.test.sh" | grep -v "^  ok" || true
bash "$here/support-spool.test.sh" >/dev/null 2>&1 || status=1
echo "== check-public.test.sh"
bash "$here/check-public.test.sh" | grep -v "^  ok" || true
bash "$here/check-public.test.sh" >/dev/null 2>&1 || status=1
echo "== installer.test.sh"
bash "$here/installer.test.sh" | grep -v "^  ok" || true
bash "$here/installer.test.sh" >/dev/null 2>&1 || status=1
# Promoção agendada do WAF (waf-promote.sh) com o possessio-waf evaluate de verdade e logs sintéticos.
if command -v go >/dev/null 2>&1; then
  echo "== waf-promote.test.sh"
  bash "$here/waf-promote.test.sh" | grep -v "^  ok" || true
  bash "$here/waf-promote.test.sh" >/dev/null 2>&1 || status=1
else
  echo "== waf-promote.test.sh: FALHOU, falta go no PATH"; status=1
fi
# Ensaio da atualização automática (update.sh + possessio-ops reais, GitHub simulado local).
if command -v cosign >/dev/null 2>&1 && command -v go >/dev/null 2>&1 && command -v openssl >/dev/null 2>&1 && command -v python3 >/dev/null 2>&1; then
  echo "== update.e2e.sh"
  out=$(bash "$here/update.e2e.sh" 2>&1) || status=1
  printf '%s
' "$out" | grep -Ev '^  ok|^grep:' || true
else
  # Sem as ferramentas o ensaio não roda, e isso conta como falha: a CI (lane hardening) põe cosign no PATH.
  echo "== update.e2e.sh: FALHOU, faltam ferramentas (cosign, go, openssl e python3 no PATH)"
  status=1
fi
if command -v shellcheck >/dev/null 2>&1; then
  shellcheck -s sh "$here/../install.sh" "$here/../host-prepare.sh" "$here/../docker-install.sh" "$here/../bootstrap.sh" "$here/../apps.sh" "$here/../ban.sh" "$here/../cloudflare.sh" "$here/../provider.sh" "$here/../update.sh" "$here/../enroll.sh" "$here/../waf-promote.sh" "$here/../check-public.sh" "$here/../support-spool.sh" "$here/../advisor.sh" "$here/stub" || status=1
  shellcheck -s sh -S warning "$here/../wizard.sh" "$here/../lib/ui.sh" || status=1
  shellcheck "$here/../build.sh" "$here/../bundle.sh" "$here/../vault-local.sh" "$here/update.e2e.sh" || status=1
fi
[ "$status" -eq 0 ] && echo "container: todos os testes passaram" || echo "container: há falhas"
exit "$status"

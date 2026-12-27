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
echo "== upgrade.test.sh"
bash "$here/upgrade.test.sh" | grep -v "^  ok" || true
bash "$here/upgrade.test.sh" >/dev/null 2>&1 || status=1
echo "== advisor.test.sh"
bash "$here/advisor.test.sh" | grep -v "^  ok" || true
bash "$here/advisor.test.sh" >/dev/null 2>&1 || status=1
echo "== support-spool.test.sh"
bash "$here/support-spool.test.sh" | grep -v "^  ok" || true
bash "$here/support-spool.test.sh" >/dev/null 2>&1 || status=1
echo "== service-setup.test.sh"
bash "$here/service-setup.test.sh" | grep -v "^  ok" || true
bash "$here/service-setup.test.sh" >/dev/null 2>&1 || status=1
echo "== telemetry-setup.test.sh"
bash "$here/telemetry-setup.test.sh" | grep -v "^  ok" || true
bash "$here/telemetry-setup.test.sh" >/dev/null 2>&1 || status=1
echo "== check-public.test.sh"
bash "$here/check-public.test.sh" | grep -v "^  ok" || true
bash "$here/check-public.test.sh" >/dev/null 2>&1 || status=1
echo "== devices.test.sh"
bash "$here/devices.test.sh" | grep -v "^  ok" || true
bash "$here/devices.test.sh" >/dev/null 2>&1 || status=1
echo "== apps-ceiling.test.sh"
bash "$here/apps-ceiling.test.sh" | grep -v "^  ok" || true
bash "$here/apps-ceiling.test.sh" >/dev/null 2>&1 || status=1
echo "== installer.test.sh"
bash "$here/installer.test.sh" | grep -v "^  ok" || true
bash "$here/installer.test.sh" >/dev/null 2>&1 || status=1
echo "== update-switch.test.sh"
bash "$here/update-switch.test.sh" | grep -v "^  ok" || true
bash "$here/update-switch.test.sh" >/dev/null 2>&1 || status=1
# Promoção agendada do WAF (waf-promote.sh) com o possessio-waf evaluate de verdade e logs sintéticos.
if command -v go >/dev/null 2>&1; then
  echo "== waf-promote.test.sh"
  bash "$here/waf-promote.test.sh" | grep -v "^  ok" || true
  bash "$here/waf-promote.test.sh" >/dev/null 2>&1 || status=1
else
  echo "== waf-promote.test.sh: FALHOU, falta go no PATH"; status=1
fi
# Aprendizado e promoção do modelo positivo (positive-promote.sh) com o possessio-waf de verdade e logs sintéticos.
if command -v go >/dev/null 2>&1; then
  echo "== positive-promote.test.sh"
  out=$(bash "$here/positive-promote.test.sh" 2>&1) || status=1
  printf '%s\n' "$out" | grep -v "^  ok" || true
else
  echo "== positive-promote.test.sh: FALHOU, falta go no PATH"; status=1
fi
# Contratos por aplicação (guard.sh) com o possessio-gate guard e o openssl de verdade.
if command -v go >/dev/null 2>&1; then
  echo "== guard.test.sh"
  out=$(bash "$here/guard.test.sh" 2>&1) || status=1
  printf '%s\n' "$out" | grep -v "^  ok" || true
else
  echo "== guard.test.sh: FALHOU, falta go no PATH"; status=1
fi
# Guarda de saída (egress.sh) com o possessio-egress de verdade.
if command -v go >/dev/null 2>&1; then
  echo "== egress.test.sh"
  out=$(bash "$here/egress.test.sh" 2>&1) || status=1
  printf '%s\n' "$out" | grep -v "^  ok" || true
else
  echo "== egress.test.sh: FALHOU, falta go no PATH"; status=1
fi
# Backup da configuração (backup.sh) com o possessio-ops de verdade: agenda, chave, ajustes e restauração.
if command -v go >/dev/null 2>&1; then
  echo "== backup.test.sh"
  out=$(bash "$here/backup.test.sh" 2>&1) || status=1
  printf '%s\n' "$out" | grep -v "^  ok" || true
else
  echo "== backup.test.sh: FALHOU, falta go no PATH"; status=1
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
# `VAR=x funcao` seguida de outra chamada sem VAR: no sh do macOS a variável fica (o teste dependeria do shell).
echo "== func-prefix-assign.test.sh"
bash "$here/func-prefix-assign.test.sh" | grep -v "^  ok" || true
bash "$here/func-prefix-assign.test.sh" >/dev/null 2>&1 || status=1
sh "$here/func-prefix-assign.test.sh" >/dev/null 2>&1 || status=1  # o mesmo teste começado em sh recomeça em bash
sh "$here/func-prefix-assign.sh" "$(cd "$here/../../.." && pwd)" || status=1
# `algo | grep -q` em script com pipefail sai 141 à toa quando o grep para cedo: proibido no repositório inteiro.
echo "== pipefail-grep.test.sh"
bash "$here/pipefail-grep.test.sh" | grep -v "^  ok" || true
bash "$here/pipefail-grep.test.sh" >/dev/null 2>&1 || status=1
if command -v shellcheck >/dev/null 2>&1; then
  shellcheck -s sh "$here/pipefail-grep.sh" || status=1
  shellcheck -s sh "$here/func-prefix-assign.sh" || status=1
  shellcheck -S warning "$here/func-prefix-assign.test.sh" "$here/../../hardening/test/lib.sh" || status=1
  shellcheck -s sh "$here/../install.sh" "$here/../host-prepare.sh" "$here/../docker-install.sh" "$here/../bootstrap.sh" "$here/../apps.sh" "$here/../ban.sh" "$here/../cloudflare.sh" "$here/../provider.sh" "$here/../update.sh" "$here/../enroll.sh" "$here/../waf-promote.sh" "$here/../positive-promote.sh" "$here/../check-public.sh" "$here/../support-spool.sh" "$here/../advisor.sh" "$here/../telemetry-setup.sh" "$here/../service-setup.sh" "$here/../csp.sh" "$here/../guard.sh" "$here/../egress.sh" "$here/../tetragon-log.sh" "$here/../certs.sh" "$here/../units.sh" "$here/../backup.sh" "$here/../devices.sh" "$here/stub" || status=1
  shellcheck -s sh -S warning "$here/../wizard.sh" "$here/../lib/ui.sh" "$here/../lib/upgrade.sh" || status=1
  shellcheck "$here/../build.sh" "$here/../bundle.sh" "$here/../vault-local.sh" "$here/update.e2e.sh" || status=1
fi
[ "$status" -eq 0 ] && echo "container: todos os testes passaram" || echo "container: há falhas"
exit "$status"

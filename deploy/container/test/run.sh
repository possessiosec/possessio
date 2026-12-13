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
echo "== installer.test.sh"
bash "$here/installer.test.sh" | grep -v "^  ok" || true
bash "$here/installer.test.sh" >/dev/null 2>&1 || status=1
if command -v shellcheck >/dev/null 2>&1; then
  shellcheck -s sh "$here/../install.sh" "$here/../host-prepare.sh" "$here/../bootstrap.sh" "$here/../apps.sh" "$here/../ban.sh" "$here/../cloudflare.sh" "$here/../provider.sh" "$here/stub" || status=1
  shellcheck -s sh -S warning "$here/../wizard.sh" "$here/../lib/ui.sh" || status=1
  shellcheck "$here/../build.sh" "$here/../bundle.sh" "$here/../vault-local.sh" || status=1
fi
[ "$status" -eq 0 ] && echo "container: todos os testes passaram" || echo "container: há falhas"
exit "$status"

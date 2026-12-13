#!/usr/bin/env bash
# Copyright 2026 Under Protection
# SPDX-License-Identifier: AGPL-3.0-only
#
# Roda os testes shell do hardening, offline (stubs de cosign, syft, crane e docker no PATH).
#   deploy/hardening/test/run.sh            # da raiz do repositório
set -u
here=$(cd "$(dirname "$0")" && pwd)
cd "$here/../../.." || exit 2
status=0
for t in "$here"/*.test.sh; do
  echo "== $(basename "$t")"
  bash "$t" || status=1
done
[ "$status" -eq 0 ] && echo "hardening: todos os testes passaram" || echo "hardening: há falhas"
exit "$status"

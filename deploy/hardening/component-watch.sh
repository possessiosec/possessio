#!/usr/bin/env bash
# Copyright 2026 Under Protection
# SPDX-License-Identifier: AGPL-3.0-only
#
# BK-EX61..EX72: alvo local do vigia de componentes (o mesmo comando do workflow advisory-components). Lê os avisos e
# as releases públicas do que a suíte fixa e compara com os pins; nunca aplica a troca. Bash 3.2.
#
#   deploy/hardening/component-watch.sh                              # só avisos de segurança
#   deploy/hardening/component-watch.sh -routine -plan /tmp/p.json   # e versão nova, com o plano de trocas
#
# Do plano sai o diff: (cd go && go run ./cmd/possessio-advisory apply -root .. -plan /tmp/p.json -patch /tmp/p.diff)
# Saída: 0 nada; 10 aviso pendente no prazo; 11 prazo vencido; 12 triagem; 13 só rotina; 1 fonte que não abriu.
# GITHUB_TOKEN, se definido, só aumenta o limite de leitura da API do GitHub.
set -u
. "$(dirname "$0")/lib/common.sh"
cd "$REPO_ROOT/go" || exit 1
bin=$(mktemp -d "${TMPDIR:-/tmp}/possessio-advisory.XXXXXX") || exit 1
trap 'rm -rf "$bin"' EXIT
go build -trimpath -o "$bin/possessio-advisory" ./cmd/possessio-advisory || exit 1
"$bin/possessio-advisory" components -root "$REPO_ROOT" -fetch "$@"

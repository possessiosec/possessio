#!/bin/sh
# Copyright 2026 Under Protection
# SPDX-License-Identifier: AGPL-3.0-only
#
# Copia para a telemetria só os eventos do Tetragon do servidor que são da suíte (BK-T86): os das políticas possessio-* e
# os de programa executado por um serviço da pilha. O resto do export, com a linha de comando de todo processo do servidor,
# fica onde está. Roda como root pela unidade possessio-tetragon-log; a telemetria confere tudo de novo ao ler.
#
#   tetragon-log.sh            # segue o export e acrescenta em $POSSESSIO_DATA_DIR/tetragon-log/tetragon.log
#   tetragon-log.sh --filter   # só o filtro, da entrada para a saída (testes)
set -eu
IN=${POSSESSIO_TETRAGON_LOG:-/var/log/tetragon/tetragon.log}
OUT=${POSSESSIO_DATA_DIR:-/srv/possessio}/tetragon-log/tetragon.log
# Aspas dentro de um valor vêm escapadas (\"), então texto do atacante na linha de comando não casa com a chave.
# O binário que conta é o do pai (o serviço da pilha que executou outro programa), nunca o do processo ou dos ancestrais:
# senão todo healthcheck, com os argumentos, viria para a cópia. A telemetria ainda exige pai e filho no mesmo contêiner.
RE='"policy_name": *"possessio-|"process_exec".*"parent": *\{[^{}]*"binary": *"[^"]*/(possessio-[a-z-]+|envoy|postgres|redis-server)"'
[ "${1:-}" = --filter ] && exec grep --line-buffered -E "$RE"
tail -n 0 -F "$IN" 2>/dev/null | grep --line-buffered -E "$RE" >>"$OUT"

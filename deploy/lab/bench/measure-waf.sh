#!/bin/sh
# Copyright 2026 Under Protection
# SPDX-License-Identifier: AGPL-3.0-only
#
# S-0021: latência que o possessio-waf (Coraza + CRS 4.25 nível 1, por ext_proc) acrescenta, com e sem o gate. Precisa do
# laboratório de compose.yaml no ar com um gate (por padrão gate-go) e do possessio-bench em $BENCH_DIR.
#
#   (cd go && CGO_ENABLED=0 go build -tags no_fs_access -trimpath -ldflags="-s -w" -o build/possessio-waf ./cmd/possessio-waf)
#   BENCH_DIR=... deploy/lab/bench/measure-waf.sh
#
# 8082 sem nada, 8084 só WAF, 8080 só gate, 8083 WAF e gate. Uma linha por medida no stdout.
set -eu
SVC=${1:-gate-go}
P=${COMPOSE_PROJECT:-lab}
N=${N:-20000}
WARM=${WARM:-5000}
C="docker compose -p $P -f $(dirname "$0")/compose.yaml"
B="docker run --rm -v $BENCH_DIR:/b:ro --network container:$P-envoy-1 --entrypoint /b/possessio-bench redis:7.4-alpine"
$C up -d --build waf >/dev/null 2>&1
$C --profile "${SVC#gate-}" up -d "$SVC" >/dev/null 2>&1
$B firstok -dir /b -target grpc://127.0.0.1:9191 -since "$(date +%s%N)" >/dev/null

for round in 1 2; do
  $B run -dir /b -label "r$round baseline(8082)" -scenario valid -n "$N" -warmup "$WARM" -target http://127.0.0.1:8082/v1/accounts/1
  $B run -dir /b -label "r$round waf(8084)" -scenario valid -n "$N" -warmup "$WARM" -target http://127.0.0.1:8084/v1/accounts/1
  $B run -dir /b -label "r$round gate(8080)" -scenario valid -n "$N" -warmup "$WARM" -target http://127.0.0.1:8080/v1/accounts/1
  $B run -dir /b -label "r$round waf+gate(8083)" -scenario valid -n "$N" -warmup "$WARM" -target http://127.0.0.1:8083/v1/accounts/1
  $B run -dir /b -label "r$round gate-refuse(8080)" -scenario refuse -n "$N" -warmup "$WARM" -target http://127.0.0.1:8080/v1/accounts/1
  $B run -dir /b -label "r$round waf+gate-refuse(8083)" -scenario refuse -n "$N" -warmup "$WARM" -target http://127.0.0.1:8083/v1/accounts/1
  $B run -dir /b -label "r$round waf+gate-c16(8083)" -scenario valid -n "$N" -warmup "$WARM" -c 16 -target http://127.0.0.1:8083/v1/accounts/1
  $B run -dir /b -label "r$round gate-c16(8080)" -scenario valid -n "$N" -warmup "$WARM" -c 16 -target http://127.0.0.1:8080/v1/accounts/1
done

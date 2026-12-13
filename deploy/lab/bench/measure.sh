#!/bin/sh
# Copyright 2026 Under Protection
# SPDX-License-Identifier: AGPL-3.0-only
#
# Mede o gate (serviço gate-go do compose) no laboratório de compose.yaml. Precisa do laboratório no ar e do possessio-bench em $BENCH_DIR. Uma linha por medida no stdout.
#
#   BENCH_DIR=... deploy/lab/bench/measure.sh gate-go
set -eu
SVC=$1
P=${COMPOSE_PROJECT:-lab}
N=${N:-20000}
WARM=${WARM:-20000}
C="docker compose -p $P -f $(dirname "$0")/compose.yaml"
B="docker run --rm -v $BENCH_DIR:/b:ro --network container:$P-envoy-1 --entrypoint /b/possessio-bench redis:7.4-alpine"
pid() { docker inspect -f '{{.State.Pid}}' "$P-$SVC-1"; }
mem() { awk '/VmRSS|VmHWM/ {printf "%s=%dMiB ", $1, $2/1024}' "/proc/$(pid)/status"; echo; }
cpu() { awk '{printf "%.2f", ($14+$15)/100}' "/proc/$(pid)/stat"; }

docker stop "$P-gate-go-1" >/dev/null 2>&1 || true
$C --profile "${SVC#gate-}" up -d "$SVC" >/dev/null 2>&1

# partida até a primeira decisão correta (permissão com proof e token verificados), 5 vezes
for i in 1 2 3 4 5; do
  docker stop "$P-$SVC-1" >/dev/null
  t0=$(date +%s%N)
  docker start "$P-$SVC-1" >/dev/null
  echo "$SVC startup#$i $($B firstok -dir /b -target grpc://127.0.0.1:9191 -since "$t0")"
done
echo "$SVC mem-after-start $(mem)"

c0=$(cpu)
$B run -dir /b -label "$SVC envoy-refuse" -scenario refuse -n "$N" -warmup "$WARM"
$B run -dir /b -label "$SVC envoy-valid" -scenario valid -n "$N" -warmup "$WARM"
$B run -dir /b -label "$SVC baseline-valid(sem ext_authz)" -scenario valid -n "$N" -warmup 2000 -target http://127.0.0.1:8082/v1/accounts/1
$B run -dir /b -label "$SVC grpc-refuse" -scenario refuse -n "$N" -warmup 2000 -target grpc://127.0.0.1:9191
$B run -dir /b -label "$SVC grpc-valid" -scenario valid -n "$N" -warmup 2000 -target grpc://127.0.0.1:9191
$B run -dir /b -label "$SVC envoy-valid-c16" -scenario valid -n "$N" -warmup 2000 -c 16
c1=$(cpu)
echo "$SVC cpu-seconds-during-runs $(echo "$c1 $c0" | awk '{print $1-$2}')"
echo "$SVC mem-after-load $(mem)"

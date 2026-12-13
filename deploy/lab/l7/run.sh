#!/usr/bin/env bash
# Copyright 2026 Under Protection
# SPDX-License-Identifier: AGPL-3.0-only
#
# Small, controlled load test of the S-0029 limits (BK-L7-60). Everything runs in throwaway pb-lab-l7-* containers
# with CPU and memory caps and is removed on exit (trap), whatever happens:
#   envoy (deploy/lab/l7/envoy-l7.yaml) -> possessio-waf (real, enforce) -> ext_authz stub -> slow legacy
# The posture is switched with `possessio-l7 runtime` on the runtime volume while Envoy runs (no restart).
#
#   DOCKER_HOST=... deploy/lab/l7/run.sh [OUT.jsonl]
#
# Needs Go (GOTOOLCHAIN=go1.27.5+auto) on the host and a Docker engine with the Envoy and Alpine images below.
set -euo pipefail
# shellcheck source=deploy/lab/l7/lib.sh
. "$(dirname "${BASH_SOURCE[0]}")/lib.sh"
OUT="${1:-$ROOT/deploy/lab/l7/results/run-$(date +%Y%m%dT%H%M%S).jsonl}"
SHORT="${L7_SHORT:-0}"   # 1: shorter rounds
l7_up
mkdir -p "$(dirname "$OUT")"; : > "$OUT"
# L7_HOOK=script.sh: sourced with the lab up, instead of the rounds (debugging)
if [ -n "${L7_HOOK:-}" ]; then . "$L7_HOOK"; exit 0; fi
d() { if [ "$SHORT" = 1 ]; then echo "${2:-$1}"; else echo "$1"; fi; }

round() { # posture
  local p=$1
  posture "$p"; sleep 3
  echo "== posture $p ($(stats 'runtime.load_success' | tr '\n' ' '))"
  load load -name "$p/ip-flood"   -target envoy -path-name api-x      -c 20  -d "$(d 15s 8s)" -xff 203.0.113.7 | tee -a "$OUT"
  load load -name "$p/sensitive"  -target envoy -path-name auth-login -c 5   -d "$(d 10s 6s)" -xff 203.0.113.8 | tee -a "$OUT"
  load load -name "$p/unknown"    -target envoy -path-name wp-admin   -c 5   -d "$(d 10s 6s)" -xff 203.0.113.9 | tee -a "$OUT"
  load load -name "$p/one-device" -target envoy -path-name api-x      -c 20  -d "$(d 10s 6s)" -xff-pool 2000 -H x-lab-device:victim | tee -a "$OUT"
  load load -name "$p/spoof-cert" -target envoy -path-name api-x      -c 20  -d "$(d 10s 6s)" -xff-pool 2000 -H possessio-l7-cert:victim | tee -a "$OUT"
  # open loop at 100 req/s on the expensive route: 8 workers x 400 ms serve 20/s, so requests pile up until the
  # breaker (1024+256 normal, 512+64 paranoia) answers 503 with Retry-After
  load load -name "$p/ceiling-100rps" -target envoy -path-name slow   -c 2000 -rate 100 -d 28s -xff-pool 4000 -timeout 29s | tee -a "$OUT" &
  if [ -n "${L7_DEBUG:-}" ]; then sleep 14; stats '' | grep -E '^cluster\.possessio_waf\.(upstream_rq_pending_active|upstream_rq_active|upstream_cx_active|upstream_cx_total|http2\.)|^cluster\.backend\.(upstream_rq_active|upstream_rq_pending_active)' | grep -v ': 0$' | sed "s#^#$p mid #"; fi
  wait
  stats '' | grep -E '^cluster\.(backend|possessio_waf|possessio_gate)\.upstream_(rq_pending_overflow|rq_timeout|cx_overflow|rq_503|rq_504|rq_active)|ext_proc\..*(stream|timeout|fail)|ext_authz\..*(error|timeout)|downstream_rq_5xx|overload\.' \
    | grep -v ': 0$' | sed "s#^#$p #" | tee -a "$OUT.stats"
  sleep 30  # let the backend drain before the next round
}
round normal
load load -name "normal/method-trace" -method TRACE -target envoy -path-name api-x -c 1 -d 2s -xff 203.0.113.10 | tee -a "$OUT"
load load -name "normal/body-100k" -method POST -body 100000 -target envoy -path-name api-x -c 1 -d 2s -xff 203.0.113.11 | tee -a "$OUT"
load slowloris -addr envoy:8080 -conns 200 -d "$(d 15s 12s)" | tee -a "$OUT"
round paranoia
posture normal; sleep 3
load load -name "back-to-normal/ip-flood" -target envoy -path-name api-x -c 20 -d "$(d 10s 6s)" -xff 203.0.113.12 | tee -a "$OUT"
stats 'possessio_l7' | grep -E 'rate_limited|ok' | tee -a "$OUT.stats"
echo "results: $OUT"

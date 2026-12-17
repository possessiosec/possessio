#!/usr/bin/env bash
# Copyright 2026 Under Protection
# SPDX-License-Identifier: AGPL-3.0-only
#
# With and without Possessio (BK-L7-63): the same slow legacy backend attacked directly, through Possessio in
# `normal`, and through Possessio in `paranoia`, with legitimate traffic in parallel (10 addresses, 20 req/s in
# total). The mode `limits` is the same Envoy in `normal` with the WAF, the gate and the per-device bucket turned
# off: what the proxy limits alone give. Scenarios: no attack, flood from one address, flood from many addresses, the expensive route, slowloris.
# With L7_REAL_GATE=1 the real gate takes the stub's place and L7_ATTACKS accepts costly-<rate>
# (a body of L7_COSTLY_BYTES that costs the gate the most). L7_NO_WAF=1 takes the WAF out of the path.
# Measures the legitimate traffic (throughput, p50/p95/p99, errors), the attack's answers, and CPU and memory of the
# legacy, Envoy and the WAF. Same pb-lab-l7-* containers as run.sh, removed on exit.
#
#   DOCKER_HOST=... deploy/lab/l7/compare.sh [results.jsonl]      # about 17 minutes
#   L7_DURATION=20s L7_MODES="direct normal" deploy/lab/l7/compare.sh
set -euo pipefail
# The legacy accepts at most 256 connections at once, like a prefork server with 256 workers.
LEGACY_EXTRA="-max-conns 256"
# shellcheck source=deploy/lab/l7/lib.sh
. "$(dirname "${BASH_SOURCE[0]}")/lib.sh"
OUT="${1:-$ROOT/deploy/lab/l7/results/compare-$(date +%Y%m%dT%H%M%S).jsonl}"
D="${L7_DURATION:-30s}"
MODES="${L7_MODES:-direct limits normal paranoia}"
case " $MODES " in *" limits "*) L7_LIMITS=1 ;; esac
l7_up
mkdir -p "$(dirname "$OUT")"; : > "$OUT"
secs=${D%s}

scenario() { # mode attack
  local m=$1 a=$2 host
  case "$m" in
    direct) target=legacy; host=legacy:8081 ;;
    limits) target=limits; host=envoy-limits:8080 ;;
    *) target=envoy; host=envoy:8080 ;;
  esac
  echo "== $m / $a"
  load load -name "$m/$a/legit" -target "$target" -path-name api-legit -c 10 -rate 20 -d "$D" -xff-pool 10 -timeout 10s >> "$OUT" &
  local legit=$!
  case "$a" in
    none) sleep "$secs" ;;
    flood-one) load load -name "$m/$a/attack" -target "$target" -path-name api-x -c 50 -d "$D" -xff 198.51.100.7 -timeout 10s >> "$OUT" & ;;
    flood-many) load load -name "$m/$a/attack" -target "$target" -path-name api-x -c 100 -d "$D" -xff-pool 4000 -timeout 10s >> "$OUT" & ;;
    expensive) load load -name "$m/$a/attack" -target "$target" -path-name slow -c 2000 -rate 100 -d "$D" -xff-pool 4000 -timeout 20s >> "$OUT" & ;;
    # the request that costs the gate the most, from many addresses, at the rate in the name (costly-50: 50/s)
    costly-*) load load -name "$m/$a/attack" -target "$target" -path-name api-x -costly "${L7_COSTLY_BYTES:-32000}" -c 200 -rate "${a#costly-}" -d "$D" -xff-pool 4000 -timeout 10s >> "$OUT" & ;;
    slowloris) load slowloris -addr "$host" -conns 600 -d "$D" | sed "s#\"name\":\"slowloris\"#\"name\":\"$m/$a/attack\"#" >> "$OUT" & ;;
  esac
  local attack=$!
  sleep $((secs / 2)); usage "$m/$a/usage" >> "$OUT"
  wait $legit $attack 2>/dev/null || true
  tail -n 3 "$OUT" | cut -c1-200
  sleep "${L7_DRAIN:-20}"   # drain the backend before the next scenario
}

for m in $MODES; do
  case "$m" in limits) posture normal; sleep 3 ;; normal|paranoia) posture "$m"; sleep 3 ;; esac
  for a in ${L7_ATTACKS:-none flood-one flood-many expensive slowloris}; do scenario "$m" "$a"; done
done
docker run --rm -i -v $P-bin:/opt/l7:ro "$BASE_IMAGE" /opt/l7/possessio-l7lab report < "$OUT" | tee "${OUT%.jsonl}.md"
echo "results: $OUT"

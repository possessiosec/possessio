#!/usr/bin/env bash
# Copyright 2026 Under Protection
# SPDX-License-Identifier: AGPL-3.0-only
#
# `envoy --mode validate` of every configuration that carries the possessio-l7 blocks (S-0029). The YAML goes in on
# stdin, so it works with a Docker VM that does not mount this folder. The runtime root and the SDS files the
# reference names are created empty inside the throwaway container; nothing keeps running.
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
IMAGE="${POSSESSIO_LAB_ENVOY_IMAGE:-envoyproxy/envoy:v1.36.13@sha256:93e25ef06d87a908a1114e8dff9a2b3a3046fbbfda7e644d448d752332633de6}"
files=("$@")
[ ${#files[@]} -gt 0 ] || files=(deploy/envoy/envoy.yaml go/waf/testdata/envoy-deceive-lookup.yaml deploy/lab/l7/envoy-l7.yaml)
fail=0
for f in "${files[@]}"; do
  out=$(docker run --rm -i --cpus 1 --memory 256m --network none --entrypoint sh "$IMAGE" -c '
    mkdir -p /etc/envoy/runtime /etc/envoy/sds
    for s in edge-cert device-ca hop-cert internal-ca; do : > /etc/envoy/sds/$s.yaml; done
    cat > /tmp/c.yaml && envoy --mode validate -c /tmp/c.yaml --log-level warn 2>&1' < "$ROOT/$f") || true
  if printf '%s' "$out" | grep -q "configuration '/tmp/c.yaml' OK"; then
    echo "ok   $f"
  else
    echo "FAIL $f"; printf '%s\n' "$out" | tail -5; fail=1
  fi
done
exit $fail

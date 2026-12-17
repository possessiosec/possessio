#!/bin/sh
# Copyright 2026 Under Protection
# SPDX-License-Identifier: AGPL-3.0-only
# Confronta a busca de tokens do gate com decodificadores reais (PHP, Node, Python, Java). Uso: run.sh [casos] [semente]
# Tudo roda numa rede do Docker: o encaminhador de portas de uma VM não aguenta uma conexão por pedido e por backend.
set -eu
cd "$(dirname "$0")"
N=${1:-20000} SEED=${2:-20261217} P=possessio-decod W=$(mktemp -d)
BASE="${POSSESSIO_LAB_BASE_IMAGE:-alpine:3.20@sha256:d9e853e87e55526f6b2917df91a2115c36dd7c696a35be12163d44e6e2a4b6bc}"
stop() {
  for b in lab php node python java; do docker rm -f "$P-$b" >/dev/null 2>&1 || true; done
  docker volume rm "$P" >/dev/null 2>&1 || true
  docker network rm "$P" >/dev/null 2>&1 || true
  rm -rf "$W"
}
trap stop EXIT INT TERM
stop
mkdir -p "$W" results
for b in php node python java; do docker build -q -t "$P-$b" "$b" >/dev/null; done
case "$(docker info --format '{{.Architecture}}')" in aarch64 | arm64) arch=arm64 ;; *) arch=amd64 ;; esac
(cd ../../../go && CGO_ENABLED=0 GOOS=linux GOARCH=$arch go build -trimpath -o "$W/lab" ./cmd/possessio-decodlab)
docker network create "$P" >/dev/null
docker volume create "$P" >/dev/null
tar -C "$W" -cf - lab | docker run --rm -i -v "$P:/x" "$BASE" tar -xf - -C /x
docker run -d --name "$P-lab" --network "$P" --memory 1g -v "$P:/x" "$BASE" /x/lab -n "$N" -seed "$SEED" \
  -needle-file /x/needle -out /x/out.json -targets php=php:8080,node=node:8080,python=python:8080,java=java:8080 >/dev/null
i=0
until needle=$(docker exec "$P-lab" cat /x/needle 2>/dev/null) && [ -n "$needle" ]; do
  i=$((i + 1)); [ $i -lt 60 ] || { docker logs "$P-lab"; exit 1; }
  sleep 1
done
for b in php node python java; do
  docker run -d --rm --name "$P-$b" --network "$P" --network-alias "$b" --memory 768m -e NEEDLE="$needle" "$P-$b" >/dev/null
done
rc=$(docker wait "$P-lab")
docker logs "$P-lab"
OUT="results/$(date -u +%Y%m%dT%H%M%SZ).json"
docker run --rm -v "$P:/x:ro" "$BASE" cat /x/out.json > "$OUT"
exit "$rc"

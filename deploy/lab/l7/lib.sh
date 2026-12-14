#!/usr/bin/env bash
# Copyright 2026 Under Protection
# SPDX-License-Identifier: AGPL-3.0-only
#
# Shared by run.sh and compare.sh: builds the binaries, starts the pb-lab-l7-* containers with CPU and memory caps
# and removes everything on exit (trap). Source it, then call l7_up.
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
ENVOY_IMAGE="${POSSESSIO_LAB_ENVOY_IMAGE:-envoyproxy/envoy:v1.36.13@sha256:93e25ef06d87a908a1114e8dff9a2b3a3046fbbfda7e644d448d752332633de6}"
BASE_IMAGE="${POSSESSIO_LAB_BASE_IMAGE:-alpine:3.20@sha256:d9e853e87e55526f6b2917df91a2115c36dd7c696a35be12163d44e6e2a4b6bc}"
NET=pb-lab-l7
P=pb-lab-l7
BUILD=""
# legacy flags: 8 workers, 1 ms of CPU per request, /slow holds a worker 400 ms; LEGACY_EXTRA adds more
LEGACY_FLAGS="-listen :8081 -pool 8 -work 1ms -slow 400ms ${LEGACY_EXTRA:-}"

cleanup() {
  docker rm -f $P-envoy $P-waf $P-legacy $P-authz >/dev/null 2>&1 || true
  docker ps -aq --filter "name=$P-load" | xargs docker rm -f >/dev/null 2>&1 || true
  docker volume rm $P-bin $P-cfg $P-runtime >/dev/null 2>&1 || true
  docker network rm $NET >/dev/null 2>&1 || true
  [ -n "$BUILD" ] && rm -rf "$BUILD"
  return 0
}

# Runtime layer (BK-L7-22): written by RUNTIME_UID, read by Envoy (another user) through the shared RUNTIME_GID.
# The root is owned by the writer, group RUNTIME_GID, mode 2750 (setgid): every version inherits the group.
RUNTIME_UID=65532
RUNTIME_GID=1729
ENVOY_UID=101
posture() {
  docker run --rm --user $RUNTIME_UID:$RUNTIME_GID -v $P-bin:/opt/l7:ro -v $P-runtime:/rt "$BASE_IMAGE" \
    /opt/l7/possessio-l7 runtime -posture "$1" -root /rt
}
run() { local name=$1; shift; docker run -d --rm --name $P-$name --network $NET --network-alias "$name" "$@" >/dev/null; }

# L7_ONLY=regex runs only the scenarios whose name matches
load() {
  local n="" a; for a in "$@"; do [ "$n" = next ] && { n=$a; break; }; [ "$a" = -name ] && n=next; done
  if [ -n "${L7_ONLY:-}" ] && [ "$n" != "" ] && [ "$n" != next ] && ! printf '%s' "$n" | grep -Eq "$L7_ONLY"; then return 0; fi
  if [ "$1" = slowloris ] && [ -n "${L7_ONLY:-}" ] && ! printf slowloris | grep -Eq "$L7_ONLY"; then return 0; fi
  docker run --rm --name "$P-load-$RANDOM$RANDOM" --network $NET --cpus 1 --memory 256m -v $P-bin:/opt/l7:ro "$BASE_IMAGE" /opt/l7/possessio-l7lab "$@"
}
stats() { docker run --rm --network $NET "$BASE_IMAGE" wget -qO- "http://envoy:9901/stats?filter=$1" 2>/dev/null || true; }
# usage NAME: one JSON line with CPU and memory of the legacy, Envoy and WAF containers
usage() {
  docker stats --no-stream --format '{{.Name}} {{.CPUPerc}} {{.MemUsage}}' $P-legacy $P-envoy $P-waf 2>/dev/null |
    awk -v n="$1" 'BEGIN{printf "{\"name\":\"%s\",\"usage\":{", n} {gsub("%","",$2); printf "%s\"%s\":{\"cpu_pct\":%s,\"mem\":\"%s\"}", (NR>1?",":""), $1, $2, $3} END{print "}}"}'
}

l7_up() {
  trap cleanup EXIT INT TERM
  cleanup
  BUILD="$(mktemp -d)"
  local arch GOARCH
  arch=$(docker info --format '{{.Architecture}}')
  case "$arch" in aarch64|arm64) GOARCH=arm64 ;; x86_64|amd64) GOARCH=amd64 ;; *) echo "arch $arch" >&2; exit 1 ;; esac
  echo "== build (linux/$GOARCH)"
  (cd "$ROOT/go" && for c in possessio-l7 possessio-l7lab; do
    GOTOOLCHAIN=go1.27.5+auto CGO_ENABLED=0 GOOS=linux GOARCH=$GOARCH go build -trimpath -o "$BUILD/$c" ./cmd/$c; done
    GOTOOLCHAIN=go1.27.5+auto CGO_ENABLED=0 GOOS=linux GOARCH=$GOARCH go build -tags no_fs_access -trimpath -o "$BUILD/possessio-waf" ./cmd/possessio-waf)
  printf '{"mode":"enforce"}' > "$BUILD/possessio-waf.json"
  cp "$ROOT/deploy/lab/l7/envoy-l7.yaml" "$BUILD/envoy.yaml"
  # L7_BLOCKS_ONLY="hcm early-routes" empties every other possessio-l7 block (markers kept): the A/B baseline of an
  # edge without token buckets, breakers, overload manager and posture layer.
  if [ -n "${L7_BLOCKS_ONLY:-}" ]; then
    awk -v keep=" ${L7_BLOCKS_ONLY} " '
      { line = $0; sub(/^[ \t]+/, "", line) }
      line ~ /^# possessio-l7:begin / { n = line; sub(/^# possessio-l7:begin /, "", n); print; if (index(keep, " " n " ") == 0) skip = n; next }
      line ~ /^# possessio-l7:end / { skip = ""; print; next }
      skip == "" { print }' "$BUILD/envoy.yaml" > "$BUILD/envoy.yaml.tmp" && mv "$BUILD/envoy.yaml.tmp" "$BUILD/envoy.yaml"
  fi
  docker network create $NET >/dev/null
  for v in bin cfg runtime; do docker volume create $P-$v >/dev/null; done
  # what the installer does on a host: the runtime root, owned by the writer, shared group, setgid
  docker run --rm -v $P-runtime:/rt "$BASE_IMAGE" sh -c "chown $RUNTIME_UID:$RUNTIME_GID /rt && chmod 2750 /rt"
  # the Docker VM may not mount this folder: stream the files into volumes
  tar -C "$BUILD" -cf - possessio-l7 possessio-l7lab possessio-waf | docker run --rm -i -v $P-bin:/x "$BASE_IMAGE" tar -xf - -C /x
  tar -C "$BUILD" -cf - envoy.yaml possessio-waf.json | docker run --rm -i -v $P-cfg:/x "$BASE_IMAGE" tar -xf - -C /x
  posture normal
  # shellcheck disable=SC2086
  run legacy --cpus 0.5 --memory 64m -v $P-bin:/opt/l7:ro "$BASE_IMAGE" /opt/l7/possessio-l7lab legacy $LEGACY_FLAGS
  run authz --cpus 0.25 --memory 32m -v $P-bin:/opt/l7:ro "$BASE_IMAGE" /opt/l7/possessio-l7lab authz -listen :9191
  run envoy --cpus 1 --memory 256m -v $P-cfg:/etc/l7:ro -v $P-runtime:/etc/envoy/runtime:ro \
    --user $ENVOY_UID:$ENVOY_UID --group-add $RUNTIME_GID "$ENVOY_IMAGE" \
    -c /etc/l7/envoy.yaml --log-level warn
  # the WAF accepts plain ext_proc only on loopback (BK-H50): it joins Envoy's network namespace
  docker run -d --rm --name $P-waf --network container:$P-envoy --cpus 1 --memory 256m -v $P-bin:/opt/l7:ro \
    -v $P-cfg:/etc/possessio:ro "$BASE_IMAGE" \
    /opt/l7/possessio-waf serve -listen 127.0.0.1:9192 -health 127.0.0.1:9004 -mode-file /etc/possessio/possessio-waf.json >/dev/null
  local i
  for i in $(seq 1 60); do
    if docker run --rm --network $NET "$BASE_IMAGE" wget -qO- http://envoy:8080/api/ready >/dev/null 2>&1; then break; fi
    sleep 1
  done
}

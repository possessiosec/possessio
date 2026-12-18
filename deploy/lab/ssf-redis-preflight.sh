#!/usr/bin/env bash
# Copyright 2026 Under Protection
# SPDX-License-Identifier: AGPL-3.0-only
# Laboratório manual da pré-verificação do Redis do SSF (possessio-gate check-ssf-redis) contra um Redis real
# isolado em loopback; fora da CI de propósito (pede os binários do gate e do redis-server).
set -eu
umask 077
if [ "$#" -ne 2 ]; then
  printf 'usage: bash %s /path/to/possessio-gate /path/to/redis-server\n' "$0" >&2
  exit 2
fi
gate=$1
redis=$2
[ -x "$gate" ] && [ -x "$redis" ] || { echo 'gate and Redis binaries must be executable' >&2; exit 2; }
root=$(cd "$(dirname "$0")/../hardening" && pwd)
tmp=$(mktemp -d /tmp/possessio-ssf-preflight.XXXXXX)
pid=
cleanup() {
  if [ -n "$pid" ]; then
    kill "$pid" 2>/dev/null || true
    wait "$pid" 2>/dev/null || true
  fi
  rm -rf -- "$tmp"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
bash "$root/mtls/lab-ca.sh" "$tmp/tls" localhost gate >/dev/null
secret=$(openssl rand -hex 24)
printf '%s' "$secret" > "$tmp/password"
digest=$(printf '%s' "$secret" | openssl dgst -sha256 | awk '{print $NF}')
{
  printf 'user default off\n'
  printf 'user full on #%s ~possessio:ssf:* -@all +get +set +eval\n' "$digest"
  printf 'user noeval on #%s ~possessio:ssf:* -@all +get +set\n' "$digest"
  printf 'user limited on #%s ~possessio:ssf:jti:* -@all +get +set +eval\n' "$digest"
} > "$tmp/users.acl"
port=$(bun -e 'const s=require("net").createServer().listen(0,"127.0.0.1",()=>{console.log(s.address().port);s.close()})')
cat > "$tmp/redis.conf" <<CONFIG
bind 127.0.0.1
protected-mode yes
port 0
tls-port $port
tls-cert-file $tmp/tls/localhost/localhost.crt
tls-key-file $tmp/tls/localhost/localhost.key
tls-ca-cert-file $tmp/tls/ca.crt
tls-auth-clients yes
aclfile $tmp/users.acl
save ""
appendonly no
daemonize no
dir $tmp
CONFIG
"$redis" "$tmp/redis.conf" > "$tmp/redis.log" 2>&1 &
pid=$!
for ((i=0;i<100;i++)); do
  grep -qi 'ready to accept connections' "$tmp/redis.log" && break
  kill -0 "$pid" 2>/dev/null || { echo 'isolated Redis failed to start' >&2; exit 1; }
  sleep .1
done
grep -qi 'ready to accept connections' "$tmp/redis.log" || { echo 'Redis readiness deadline exceeded' >&2; exit 1; }
probe() {
  POSSESSIO_REDIS_URL="rediss://$1@localhost:$port" \
  POSSESSIO_REDIS_PASSWORD_FILE="$tmp/password" \
  POSSESSIO_REDIS_TLS_CA_FILE="$tmp/tls/ca.crt" \
  POSSESSIO_REDIS_TLS_CERT_FILE="$tmp/tls/gate/gate.crt" \
  POSSESSIO_REDIS_TLS_KEY_FILE="$tmp/tls/gate/gate.key" \
    "$gate" check-ssf-redis
}
probe full >"$tmp/probe.out"
grep -q 'preflight: OK' "$tmp/probe.out"
printf 'PASS: production mTLS and complete SSF ACL\n'
for entry in 'noeval:subject cutoff' 'limited:session revocation'; do
  user=${entry%%:*}
  stage=${entry#*:}
  if probe "$user" >"$tmp/probe.out"; then
    printf 'FAIL: expected insufficient permissions for %s\n' "$user" >&2
    exit 1
  fi
  grep -Fq "$stage write check failed" "$tmp/probe.out"
  if grep -Fq "$secret" "$tmp/probe.out"; then
    echo 'FAIL: unexpected credential in the probe output' >&2
    exit 1
  fi
  printf 'PASS: insufficient permissions rejected (%s)\n' "$user"
done

#!/bin/sh
# Copyright 2026 Under Protection
# SPDX-License-Identifier: AGPL-3.0-only
#
# O PostgreSQL do laboratório tem de sair com o esquema do gate (deploy/sql/gate-read-side.sql) e a senha de
# laboratório do papel possessio_gate aplicados, com a imagem padrão (Chainguard, que lê /var/lib/postgres/initdb)
# e com a oficial (POSSESSIO_LAB_POSTGRES_IMAGE=postgres:..., que lê /docker-entrypoint-initdb.d).
#
#   deploy/lab/test/postgres-init.test.sh                       # compose.yaml e bench/compose.yaml
#   COMPOSE=deploy/lab/compose.yaml deploy/lab/test/postgres-init.test.sh
#
# Sobe só o serviço postgres num projeto descartável e derruba tudo (com volumes) no fim.
set -eu
ROOT=$(cd "$(dirname "$0")/../../.." && pwd)
docker=${DOCKER:-docker}
fails=0
fail() { echo "FALHOU: $*" >&2; fails=$((fails + 1)); }

check() {
  compose=$1
  project="possessio-pginit-$$-$(basename "$(dirname "$compose")")"
  dc() { BENCH_DIR="$tmp" "$docker" compose -p "$project" -f "$compose" "$@"; }
  tmp=$(mktemp -d)
  # bench/compose.yaml lê de BENCH_DIR o que possessio-bench setup grava, com o mesmo modo do setup (0600, dono quem
  # roda o teste): o serviço bench-files entrega o SQL ao PostgreSQL e o JSON ao gate; o SQL daqui deixa uma marca
  printf -- 'CREATE TABLE bench_init_marker ();\n' >"$tmp/20-bench-device.sql"
  printf '{}\n' >"$tmp/possessio-gate.json"
  chmod 0700 "$tmp"; chmod 0600 "$tmp/20-bench-device.sql" "$tmp/possessio-gate.json"
  trap 'dc down -v >/dev/null 2>&1 || true; rm -rf "$tmp"' EXIT
  dc up -d --wait --wait-timeout 90 postgres >/dev/null 2>&1 || fail "$compose: postgres não ficou saudável"
  q() { dc exec -T postgres psql -v ON_ERROR_STOP=1 -U postgres -d possessio -Atc "$1" 2>&1; }
  # o entrypoint reinicia o servidor depois dos scripts de init; espere a segunda partida
  for _ in $(seq 1 30); do q "select 1" >/dev/null 2>&1 && break; sleep 1; done
  [ "$(q "select to_regclass('public.possessio_devices') is not null")" = t ] || fail "$compose: tabela possessio_devices ausente"
  [ "$(q "select to_regclass('public.possessio_gate_device_keys') is not null")" = t ] || fail "$compose: visão possessio_gate_device_keys ausente"
  [ "$(q "select count(*) from pg_roles where rolname = 'possessio_gate' and rolcanlogin")" = 1 ] || fail "$compose: papel possessio_gate ausente"
  case $compose in
    */bench/compose.yaml)
      [ "$(q "select to_regclass('public.bench_init_marker') is not null")" = t ] \
        || fail "$compose: o SQL 0600 de BENCH_DIR não chegou ao PostgreSQL por bench-files"
      # o uid dos gates (65532) lê o JSON que bench-files entregou (dono 65532, modo 0400)
      out=$(dc run --rm --no-deps --user 65532:65532 -v bench-gate:/g:ro --entrypoint cat bench-files /g/possessio-gate.json 2>&1) \
        && [ "$out" = "{}" ] || fail "$compose: uid 65532 não lê possessio-gate.json de bench-gate: $out"
      ;;
  esac
  # a senha de laboratório do 10-lab-gate-password.sql entrou: o papel do gate entra por TCP com ela
  out=$(dc exec -T -e PGPASSWORD=lab-gate postgres psql -h 127.0.0.1 -U possessio_gate -d possessio -Atc "select count(*) from possessio_gate_device_keys" 2>&1) \
    || fail "$compose: possessio_gate não entra com a senha de laboratório: $out"
  dc down -v >/dev/null 2>&1 || true
  rm -rf "$tmp"
  trap - EXIT
}

if [ -n "${COMPOSE:-}" ]; then
  check "$ROOT/$COMPOSE"
else
  check "$ROOT/deploy/lab/compose.yaml"
  check "$ROOT/deploy/lab/bench/compose.yaml"
fi
[ "$fails" = 0 ] || { echo "$fails falha(s)" >&2; exit 1; }
echo "ok: PostgreSQL do laboratório com o esquema do gate e o papel possessio_gate"

#!/usr/bin/env bash
# Copyright 2026 Under Protection
# SPDX-License-Identifier: AGPL-3.0-only
# Testes de go/enroll com a tag pgint contra um PostgreSQL de verdade e descartável. Com POSSESSIO_HARDENING_DOCKER=1,
# sobe a mesma imagem que o compose de produção fixa (images.lock, por digest), só em 127.0.0.1, com --rm, e derruba o
# contêiner no fim por trap. Sem Docker, confere só o próprio roteiro.
# shellcheck disable=SC2034 # H_RC e H_OUT são lidos por h_expect (lib.sh)
. "$(dirname "$0")/lib.sh"
h_sandbox
self="$H_TEST/pgint.test.sh"

# O roteiro não abre porta fora da máquina, não guarda o contêiner e usa a imagem fixada.
grep -Eq '^  "\$docker" run -d .*-p 127\.0\.0\.1::5432 ' "$self" && h_pass "PostgreSQL só em 127.0.0.1" || h_failed "PostgreSQL só em 127.0.0.1"
grep -Eq '^  "\$docker" run -d --rm ' "$self" && h_pass "contêiner descartável (--rm)" || h_failed "contêiner descartável (--rm)"
grep -Eq '^  trap ' "$self" && h_pass "contêiner derrubado por trap" || h_failed "contêiner derrubado por trap"
grep -Eq 'pg_isready -h 127\.0\.0\.1 -p 5432 ' "$self" && h_pass "sonda de prontidão por TCP (o socket Unix da imagem fica em /tmp)" || h_failed "sonda de prontidão por TCP (o socket Unix da imagem fica em /tmp)"
grep -Eq '^    "\$\(dg postgres\)" >/dev/null$' "$self" && h_pass "imagem do images.lock, a mesma do compose" || h_failed "imagem do images.lock, a mesma do compose"
grep -Eq '^postgres +[^ ]+ +[^ ]+ +sha256:[0-9a-f]{64}$' "$H_DIR/images.lock" && h_pass "imagem do PostgreSQL fixada por digest" || h_failed "imagem do PostgreSQL fixada por digest"

if [ "${POSSESSIO_HARDENING_DOCKER:-0}" = 1 ]; then
  docker=$(PATH=/usr/local/bin:/opt/homebrew/bin:/usr/bin:/bin command -v docker)
  dg() { awk -v n="$1" '$1==n{print $2":"$3"@"$4}' "$H_DIR/images.lock"; }
  name=possessio-it-pgint-$$
  pw=$(od -An -N16 -tx1 /dev/urandom | tr -d ' \n')
  stop_pg() { "$docker" rm -f "$name" >/dev/null 2>&1; }
  trap 'stop_pg; h_cleanup' EXIT INT TERM
  "$docker" run -d --rm --name "$name" -p 127.0.0.1::5432 --read-only --cap-drop ALL \
    --security-opt no-new-privileges:true -u 70:70 --tmpfs /var/lib/postgresql/data:uid=70,gid=70 \
    --tmpfs /var/run/postgresql:uid=70,gid=70 --tmpfs /tmp:uid=70,gid=70 \
    -e PGDATA=/var/lib/postgresql/data/pgdata -e POSTGRES_DB=possessio -e POSTGRES_PASSWORD="$pw" \
    "$(dg postgres)" >/dev/null
  ok=0
  for _ in $(seq 1 60); do
    # A imagem sobe, inicializa e reinicia: pronto de verdade só no segundo "ready to accept connections". A sonda é
    # por TCP: o socket Unix desta imagem fica em /tmp, não em /var/run/postgresql, e o servidor da inicialização
    # não ouve TCP, então responder em 127.0.0.1 já é o servidor final.
    if [ "$("$docker" logs "$name" 2>&1 | grep -c 'ready to accept connections')" -ge 2 ] &&
       "$docker" exec "$name" pg_isready -h 127.0.0.1 -p 5432 -d possessio >/dev/null 2>&1; then ok=1; break; fi
    sleep 1
  done
  [ "$ok" = 1 ] && h_pass "PostgreSQL descartável no ar" || h_failed "PostgreSQL descartável no ar" "$("$docker" logs "$name" 2>&1 | tail -5)"
  port=$("$docker" port "$name" 5432/tcp | sed -n 's/^127\.0\.0\.1:\([0-9]*\)$/\1/p' | head -1)
  [ -n "$port" ] && h_pass "porta publicada só em 127.0.0.1" || h_failed "porta publicada só em 127.0.0.1" "$("$docker" port "$name")"

  (cd "$H_ROOT/go" && POSSESSIO_TEST_PG_URL="postgres://postgres:$pw@127.0.0.1:$port/possessio?sslmode=disable" \
    go test -tags pgint -count=1 -race -run TestPostgres -v ./enroll/) >"$H_TMP/pgint.log" 2>&1
  H_RC=$?; H_OUT=$(grep -E '^(--- |ok|FAIL|panic)' "$H_TMP/pgint.log" | tail -30)
  h_expect "go/enroll com a tag pgint contra o PostgreSQL" 0 "ok"
  # Teste com tag que roda zero casos passaria calado: os 8 com banco têm de aparecer como PASS.
  n=$(grep -cE '^--- PASS: TestPostgres' "$H_TMP/pgint.log")
  skips=$(grep -cE '^--- SKIP' "$H_TMP/pgint.log")
  [ "$n" -ge 8 ] && [ "$skips" = 0 ] && h_pass "TestPostgres* rodaram: $n passaram, 0 pulados" \
    || h_failed "TestPostgres* rodaram" "$n passaram, $skips pulados"
else
  echo "  (pulado) prova em Docker: POSSESSIO_HARDENING_DOCKER=1"
fi
h_done

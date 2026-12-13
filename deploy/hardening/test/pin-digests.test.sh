#!/usr/bin/env bash
# Copyright 2026 Under Protection
# SPDX-License-Identifier: AGPL-3.0-only
# BK-H21, BK-H23: tag vira digest num lockfile; o lock reescreve as referências.
. "$(dirname "$0")/lib.sh"
h_sandbox
S="$H_DIR/pin-digests.sh"
D1=sha256:1111111111111111111111111111111111111111111111111111111111111111
D2=sha256:2222222222222222222222222222222222222222222222222222222222222222
cat >"$H_TMP/images.lock" <<'L'
# nome  imagem  tag  digest
static  cgr.dev/chainguard/static  latest  -
envoy   envoyproxy/envoy  distroless-v1.36.2  -
L
printf 'cgr.dev/chainguard/static:latest %s\nenvoyproxy/envoy:distroless-v1.36.2 %s\n' "$D1" "$D2" >"$H_TMP/registry"
export STUB_CRANE_DIGESTS="$H_TMP/registry"

h_run "$S" --lock "$H_TMP/images.lock"; h_expect "resolve tags pelo crane" 0
h_called "consulta o registro com crane digest" "crane digest cgr.dev/chainguard/static:latest"
if grep -q "static  *cgr.dev/chainguard/static  *latest  *$D1" "$H_TMP/images.lock"; then h_pass "lock recebe o digest"; else h_failed "lock recebe o digest" "$(cat "$H_TMP/images.lock")"; fi
grep -q '^# nome' "$H_TMP/images.lock" && h_pass "comentários do lock são preservados" || h_failed "comentários do lock são preservados"

h_run "$S" --lock "$H_TMP/images.lock" --check; h_expect "--check sem deriva passa" 0
printf 'cgr.dev/chainguard/static:latest %s\nenvoyproxy/envoy:distroless-v1.36.2 %s\n' "$D2" "$D2" >"$H_TMP/registry"
cp "$H_TMP/images.lock" "$H_TMP/before"
h_run "$S" --lock "$H_TMP/images.lock" --check; h_expect "--check com tag movida falha" 1 "static"
cmp -s "$H_TMP/before" "$H_TMP/images.lock" && h_pass "--check não escreve" || h_failed "--check não escreve"

printf 'FROM cgr.dev/chainguard/static:latest\nFROM envoyproxy/envoy:distroless-v1.36.2@sha256:%064d AS e\n' 0 >"$H_TMP/Dockerfile"
printf %s\\n "    image: \${X_IMAGE:-cgr.dev/chainguard/static:latest}" >>"$H_TMP/Dockerfile"
h_run "$S" --lock "$H_TMP/before" --rewrite "$H_TMP/Dockerfile"; h_expect "--rewrite aplica o lock" 0
grep -q "FROM cgr.dev/chainguard/static:latest@$D1$" "$H_TMP/Dockerfile" && h_pass "tag sem digest ganha o digest" || h_failed "tag sem digest ganha o digest" "$(cat "$H_TMP/Dockerfile")"
grep -q "envoy:distroless-v1.36.2@$D2 AS e" "$H_TMP/Dockerfile" && h_pass "digest antigo é trocado" || h_failed "digest antigo é trocado" "$(cat "$H_TMP/Dockerfile")"
grep -qF ":-cgr.dev/chainguard/static:latest@$D1}" "$H_TMP/Dockerfile" && h_pass "padrão de variável do compose é fixado" || h_failed "padrão de variável do compose é fixado" "$(cat "$H_TMP/Dockerfile")"

printf 'x  example.com/nao-existe  1  -\n' >"$H_TMP/bad.lock"
cp "$H_TMP/bad.lock" "$H_TMP/bad.before"
h_run "$S" --lock "$H_TMP/bad.lock"; h_expect "tag que não resolve falha" 1 "example.com/nao-existe:1"
cmp -s "$H_TMP/bad.before" "$H_TMP/bad.lock" && h_pass "falha não reescreve o lock" || h_failed "falha não reescreve o lock"

h_run "$S" --lock "$H_DIR/images.lock" --verify-format; h_expect "images.lock do repositório tem digest em toda linha" 0
h_done

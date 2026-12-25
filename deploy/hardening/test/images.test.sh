#!/usr/bin/env bash
# Copyright 2026 Under Protection
# SPDX-License-Identifier: AGPL-3.0-only
# BK-H10, BK-H11: estágio final sem shell nem pacotes, base fixada do lock, usuário 65532.
# Com POSSESSIO_HARDENING_DOCKER=1 também constrói a imagem do gate e prova em runtime.
. "$(dirname "$0")/lib.sh"
h_sandbox

final_stage() { awk '/^FROM /{buf=""} {buf=buf $0 "\n"} END{printf "%s", buf}' "$1"; }

for f in "$H_DIR"/images/*.Dockerfile; do
  n=$(basename "$f")
  last=$(final_stage "$f")
  if printf '%s' "$last" | grep -q '^USER 65532:65532$'; then h_pass "$n: estágio final como 65532"; else h_failed "$n: estágio final como 65532"; fi
  if printf '%s' "$last" | grep -Eq '^RUN '; then h_failed "$n: estágio final sem RUN (sem shell)"; else h_pass "$n: estágio final sem RUN (sem shell)"; fi
  if printf '%s' "$last" | grep -v '^#' | grep -Eq 'apk |apt-get|microdnf|/bin/sh|bash'; then
    h_failed "$n: estágio final sem gerenciador de pacotes nem shell"
  else
    h_pass "$n: estágio final sem gerenciador de pacotes nem shell"
  fi
  base=$(printf '%s' "$last" | sed -n 's/^FROM \${\([A-Z_]*\)}.*/\1/p')
  val=$(sed -n "s/^ARG $base=//p" "$f")
  case "$val" in
    cgr.dev/chainguard/static:*@sha256:*|cgr.dev/chainguard/jre:*@sha256:*) h_pass "$n: base Chainguard por digest" ;;
    *) h_failed "$n: base Chainguard por digest" "$val" ;;
  esac
  if printf '%s' "$last" | grep -q 'possessio.component='; then h_pass "$n: rótulo possessio.component"; else h_failed "$n: rótulo possessio.component"; fi
  if grep -F -q "${val##*@}" "$H_DIR/images.lock"; then h_pass "$n: digest da base vem do images.lock"; else h_failed "$n: digest da base vem do images.lock"; fi
done
# deploy/gate (cópia Java) saiu na somente-go; a imagem do gate em Go vem de deploy/gate-go e, na entrega em
# contêiner, de deploy/container/images/go-service.Dockerfile: as duas continuam conferidas por digest.
h_run "$H_DIR/check-digests.sh" "$H_ROOT/deploy/lab" "$H_ROOT/deploy/gate-go" "$H_ROOT/deploy/container/images"
h_expect "lab e Dockerfiles do gate por digest (S-0011)" 0

# O contexto da imagem do gate leva o que o go build lê: os arquivos de go:embed das dependências do possessio-gate
# não são .go, então o .dockerignore abre o módulo inteiro (!go), não só *.go.
emb=$(cd "$H_ROOT/go" && go list -deps -f '{{range .EmbedFiles}}{{$.Dir}}/{{.}}{{"\n"}}{{end}}' ./cmd/possessio-gate 2>&1)
di="$H_DIR/images/gate-go.Dockerfile.dockerignore"
if [ -z "$emb" ]; then h_failed "gate: go list das dependências" "nenhum arquivo de go:embed (esperado bsig, license, reonboard)"
elif grep -qx '!go' "$di"; then h_pass "gate: o contexto da imagem leva os $(printf '%s\n' "$emb" | wc -l | tr -d ' ') arquivo(s) de go:embed"
else h_failed "gate: o contexto da imagem leva os arquivos de go:embed" "$(printf '%s\n' "$emb" | head -3)"; fi

if [ "${POSSESSIO_HARDENING_DOCKER:-0}" = 1 ]; then
  docker=$(PATH=/usr/local/bin:/opt/homebrew/bin:/usr/bin:/bin command -v docker)
  img=possessio-hardening/gate-go:test
  name=possessio-hardening-gq
  h_run "$docker" build -q -f "$H_DIR/images/gate-go.Dockerfile" -t "$img" "$H_ROOT"
  h_expect "imagem do gate constrói" 0
  h_run "$docker" run --rm --read-only --entrypoint sh "$img" -c id
  h_expect "docker run com sh falha (sem shell)" 127 "executable file not found"
  h_run "$docker" image inspect "$img" --format '{{.Config.User}}'
  h_expect "usuário da imagem é 65532" 0 "65532:65532"
  "$docker" run -d --rm --read-only --cap-drop ALL --security-opt no-new-privileges:true --name "$name" \
    -v "$H_ROOT/deploy/lab/possessio-gate.lab.json:/etc/possessio/possessio-gate.json:ro" -e POSSESSIO_GATE_LAB=true \
    -e POSSESSIO_GATE_ASSERTION_KEY=generate -e POSSESSIO_REPLAY=memory -e POSSESSIO_REGISTRY=memory "$img" >/dev/null
  sleep 2
  h_run "$docker" top "$name" -o pid,uid,comm
  h_expect "processo roda como 65532" 0 "65532"
  h_run "$docker" inspect "$name" --format '{{.HostConfig.ReadonlyRootfs}}'
  h_expect "raiz só leitura" 0 "true"
  h_run "$docker" exec "$name" sh
  h_expect "docker exec sh também falha" 127 "executable file not found"
  "$docker" rm -f "$name" >/dev/null 2>&1
else
  echo "  (pulado) prova em Docker: POSSESSIO_HARDENING_DOCKER=1"
fi
h_done

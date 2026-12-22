#!/usr/bin/env bash
# Copyright 2026 Under Protection
# SPDX-License-Identifier: AGPL-3.0-only
#
# Imagens da suíte para linux/amd64 e linux/arm64 (S-0040 BK-CD01..CD03), sem emulação de CPU: Go por compilação
# cruzada, JVM e Keycloak com o estágio de build na plataforma de build. Rode da raiz do repositório.
#
#   deploy/container/build.sh --check-bases                     # BK-CD02: toda base do images.lock tem as duas CPUs
#   deploy/container/build.sh --registry REG/possessio --push --version 0.4.0    # índice multi-plataforma + release.env
#   deploy/container/build.sh --output DIR [--platforms linux/arm64] [--only gate,waf]  # OCI em arquivo, sem registry
#   deploy/container/build.sh --load --platforms linux/arm64 --only gate         # uma CPU no Docker local (testes)
#
# Depois do --push: deploy/hardening/sign.sh em cada imagem do release.env (assinatura, SBOM, proveniência) e
# deploy/container/bundle.sh para o pacote do operador.
set -u
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
cd "$ROOT" || exit 2
LOCK=deploy/hardening/images.lock
platforms=linux/amd64,linux/arm64
registry="" mode="" outdir="" only="" version=dev check=0 release=release.env

while [ $# -gt 0 ]; do
  case "$1" in
    --check-bases) check=1 ;;
    --registry) registry=${2:-}; shift ;;
    --push) mode=push ;;
    --load) mode=load ;;
    --output) mode=oci; outdir=${2:-}; shift ;;
    --platforms) platforms=${2:-}; shift ;;
    --only) only=${2:-}; shift ;;
    --version) version=${2:-}; shift ;;
    --release-env) release=${2:-}; shift ;;
    -h|--help) sed -n '5,14p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) echo "build: argumento desconhecido: $1" >&2; exit 2 ;;
  esac
  shift
done

# nome|Dockerfile|alvo|variável do release.env
IMAGES='gate|deploy/container/images/go-service.Dockerfile|gate|POSSESSIO_GATE_IMAGE
waf|deploy/container/images/go-service.Dockerfile|waf|POSSESSIO_WAF_IMAGE
telemetry|deploy/container/images/go-service.Dockerfile|telemetry|POSSESSIO_TELEMETRY_IMAGE
trap|deploy/container/images/go-service.Dockerfile|trap|POSSESSIO_TRAP_IMAGE
console|deploy/container/images/go-service.Dockerfile|console|POSSESSIO_CONSOLE_IMAGE
collector|deploy/container/images/go-service.Dockerfile|collector|POSSESSIO_COLLECTOR_IMAGE
enroll|deploy/container/images/go-service.Dockerfile|enroll|POSSESSIO_ENROLL_IMAGE
keycloak|deploy/hardening/images/keycloak.Dockerfile||POSSESSIO_KEYCLOAK_IMAGE
cli|deploy/hardening/images/cli.Dockerfile||POSSESSIO_CLI_IMAGE'

# Bases e imagens de terceiros que a pilha usa (images.lock); as só de laboratório ficam de fora.
BASE_NAMES='static jre go golang jdk keycloak envoy redis postgres step-ca jdk17-builder'

# platforms_of <imagem@digest>: "os/arch" de cada manifesto do índice, uma por linha.
platforms_of() {
  local raw
  if raw=$(docker buildx imagetools inspect --raw "$1" 2>/dev/null) && [ -n "$raw" ]; then :
  elif command -v crane >/dev/null 2>&1 && raw=$(crane manifest "$1" 2>/dev/null); then :
  else return 1; fi
  printf '%s' "$raw" | tr -d ' \n' | grep -Eo '"platform":\{[^}]*\}' \
    | sed -E 's/.*"architecture":"([^"]+)".*"os":"([^"]+)".*/\2\/\1/; s/.*"os":"([^"]+)".*"architecture":"([^"]+)".*/\1\/\2/' | sort -u
}

check_bases() { # BK-CD02
  local bad=0 one name img tag dig got p
  for name in $BASE_NAMES; do
    img="" tag="" dig=""
    read -r _ img tag dig < <(awk -v n="$name" '$1 == n' "$LOCK")
    [ -n "${img:-}" ] || { echo "build: $name ausente em $LOCK" >&2; bad=1; continue; }
    if ! got=$(platforms_of "$img:$tag@$dig"); then echo "build: não consegui ler o índice de $img@$dig" >&2; bad=1; continue; fi
    one=0
    for p in ${platforms//,/ }; do
      printf '%s\n' "$got" | grep -qx "$p" || { echo "build: $name ($img@$dig) sem $p" >&2; one=1; bad=1; }
    done
    [ "$one" = 0 ] && echo "  ok  $name: $(printf '%s' "$got" | grep -E '^linux/(amd64|arm64)$' | tr '\n' ' ')"
  done
  return "$bad"
}

if [ "$check" = 1 ]; then check_bases; exit $?; fi
[ -n "$mode" ] || { echo "build: escolha --push, --output DIR ou --load" >&2; exit 2; }
if [ "$mode" = push ] && [ -z "$registry" ]; then echo "build: --push precisa de --registry" >&2; exit 2; fi
if [ "$mode" = load ] && [ "${platforms//,/}" != "$platforms" ]; then echo "build: --load aceita uma plataforma só" >&2; exit 2; fi
case "$version" in *[!A-Za-z0-9._-]*|"") echo "build: --version inválida" >&2; exit 2 ;; esac
check_bases >/dev/null || { echo "build: recusado, base sem as plataformas pedidas (rode --check-bases)" >&2; exit 1; }
[ "$mode" = oci ] && mkdir -p "$outdir"

meta=$(mktemp -d "${TMPDIR:-/tmp}/possessio-build.XXXXXX")
trap 'rm -rf "$meta"' EXIT
rel="$meta/release.env"
{
  echo "# Gerado por deploy/container/build.sh em $(date -u +%Y-%m-%dT%H:%M:%SZ) ($platforms)."
  echo "POSSESSIO_VERSION=$version"
} >"$rel"

status=0
while IFS='|' read -r name file target var; do
  if [ -n "$only" ] && ! printf ',%s,' "$only" | grep -q ",$name,"; then continue; fi
  ref=${registry:+$registry/}$name:$version
  args=(--platform "$platforms" -f "$file" --provenance=false --metadata-file "$meta/$name.json" -t "$ref")
  [ -n "$target" ] && args+=(--target "$target")
  case "$mode" in
    push) args+=(--push) ;;
    load) args+=(--load) ;;
    oci) args+=(--output "type=oci,dest=$outdir/$name.oci.tar") ;;
  esac
  echo "== $name ($platforms)"
  if ! docker buildx build "${args[@]}" .; then echo "build: falhou: $name" >&2; status=1; continue; fi
  dig=$(tr -d ' \n' <"$meta/$name.json" | grep -Eo '"containerimage.digest":"sha256:[0-9a-f]{64}"' | grep -Eo 'sha256:[0-9a-f]{64}')
  if [ "$mode" = push ] && [ -n "$dig" ]; then echo "$var=$registry/$name@$dig" >>"$rel"
  elif [ -n "$dig" ]; then echo "# $var: $ref@$dig ($mode; publique e rode de novo com --push)" >>"$rel"; fi
done <<EOF
$IMAGES
EOF
cp "$rel" "$release"
echo "build: $release"
exit "$status"

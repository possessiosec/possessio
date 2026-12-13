#!/usr/bin/env bash
# Copyright 2026 Under Protection
# SPDX-License-Identifier: AGPL-3.0-only
#
# BK-H20: assina IMAGENS por digest com cosign keyless (identidade OIDC do CI), gera SBOM CycloneDX e SPDX com syft
# e anexa SBOMs e provenance in-toto SLSA v1 com `cosign attest`. Binários e jars a CI já assina com sign-blob.
# Usa as versões de tools/ci/versions.env (COSIGN_VERSION, SYFT_VERSION) e os binários de
# ${POSSESSIO_CI_TOOLS:-$HOME/.cache/possessio-ci/bin} quando existirem.
#
#   deploy/hardening/sign.sh [--out DIR] registro/imagem@sha256:... [...]
#
# Ambiente: POSSESSIO_BUILDER_ID (id do builder do CI), POSSESSIO_SOURCE_URI e POSSESSIO_SOURCE_DIGEST (padrão: o
# repositório git atual), POSSESSIO_BUILD_INVOCATION (id da execução). Nível SLSA alcançado depende do builder:
# L3 exige builder hospedado e isolado que gera e assina a provenance, não este script na máquina de alguém.
set -u
. "$(dirname "$0")/lib/common.sh"

outdir=""
refs=()
while [ $# -gt 0 ]; do
  case "$1" in
    --out) outdir=${2:-}; shift ;;
    -h|--help) sed -n '2,16p' "$0"; exit 0 ;;
    *) refs+=("$1") ;;
  esac
  shift
done
[ ${#refs[@]} -gt 0 ] || { h_err "uso: sign.sh [--out DIR] imagem@sha256:..."; exit 1; }
for r in "${refs[@]}"; do
  h_has_digest "$r" || { h_err "recusado: $r sem digest; assine só por digest (BK-H21)"; exit 1; }
done

cosign=$(h_tool cosign) || { h_err "recusado: cosign ausente"; exit 1; }
syft=$(h_tool syft) || { h_err "recusado: syft ausente"; exit 1; }
h_check_version "$cosign" COSIGN_VERSION version || exit 1
h_check_version "$syft" SYFT_VERSION version || exit 1

[ -n "$outdir" ] || outdir=$(mktemp -d "${TMPDIR:-/tmp}/possessio-sign.XXXXXX")
mkdir -p "$outdir"

src_uri=${POSSESSIO_SOURCE_URI:-}
src_digest=${POSSESSIO_SOURCE_DIGEST:-}
if [ -z "$src_uri" ] || [ -z "$src_digest" ]; then
  src_digest=${src_digest:-$(git -C "$REPO_ROOT" rev-parse HEAD 2>/dev/null)}
  src_uri=${src_uri:-git+file://$REPO_ROOT}
fi
builder=${POSSESSIO_BUILDER_ID:-local://$(hostname 2>/dev/null || echo unknown)}
invocation=${POSSESSIO_BUILD_INVOCATION:-local-$(date -u +%Y%m%dT%H%M%SZ)}
started=$(date -u +%Y-%m-%dT%H:%M:%SZ)
cosign_v=$(h_tool_version "$cosign" version)
syft_v=$(h_tool_version "$syft" version)

for ref in "${refs[@]}"; do
  base=$(printf '%s' "${ref%@*}" | tr '/:' '__')-$(printf '%s' "${ref##*:}" | cut -c1-12)
  cdx="$outdir/$base.sbom.cdx.json"
  spdx="$outdir/$base.sbom.spdx.json"
  prov="$outdir/$base.provenance.json"

  echo "sign: $ref"
  "$syft" "$ref" -o "cyclonedx-json=$cdx" -o "spdx-json=$spdx" >/dev/null \
    || { h_err "recusado: SBOM de $ref falhou (syft)"; exit 1; }
  [ -s "$cdx" ] && [ -s "$spdx" ] || { h_err "recusado: SBOM de $ref vazio"; exit 1; }

  cat >"$prov" <<JSON
{
  "buildDefinition": {
    "buildType": "https://possessiosec.com/possessio/buildtypes/oci-image/v1",
    "externalParameters": {
      "image": $(h_json_str "$ref"),
      "source": { "uri": $(h_json_str "$src_uri"), "digest": { "gitCommit": $(h_json_str "$src_digest") } }
    },
    "internalParameters": { "cosign": $(h_json_str "$cosign_v"), "syft": $(h_json_str "$syft_v") },
    "resolvedDependencies": [
      { "uri": $(h_json_str "$src_uri"), "digest": { "gitCommit": $(h_json_str "$src_digest") } }
    ]
  },
  "runDetails": {
    "builder": { "id": $(h_json_str "$builder") },
    "metadata": { "invocationId": $(h_json_str "$invocation"), "startedOn": $(h_json_str "$started"), "finishedOn": $(h_json_str "$(date -u +%Y-%m-%dT%H:%M:%SZ)") }
  }
}
JSON

  "$cosign" sign --yes "$ref" || { h_err "recusado: assinatura de $ref falhou"; exit 1; }
  "$cosign" attest --yes --type cyclonedx --predicate "$cdx" "$ref" || { h_err "recusado: atestação CycloneDX falhou"; exit 1; }
  "$cosign" attest --yes --type spdxjson --predicate "$spdx" "$ref" || { h_err "recusado: atestação SPDX falhou"; exit 1; }
  "$cosign" attest --yes --type slsaprovenance1 --predicate "$prov" "$ref" || { h_err "recusado: atestação de provenance falhou"; exit 1; }
done
echo "sign: ok, ${#refs[@]} imagem(ns); SBOMs e provenance em $outdir"

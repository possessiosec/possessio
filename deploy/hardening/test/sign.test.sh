#!/usr/bin/env bash
# Copyright 2026 Under Protection
# SPDX-License-Identifier: AGPL-3.0-only
# BK-H20: assinatura keyless, SBOM CycloneDX e SPDX, provenance SLSA v1 como atestações.
. "$(dirname "$0")/lib.sh"
h_sandbox
S="$H_DIR/sign.sh"
REF=registry.example.com/possessio/gate@sha256:1111111111111111111111111111111111111111111111111111111111111111
printf 'SYFT_VERSION=v1.57.2\nCOSIGN_VERSION=v2.6.5\n' >"$H_TMP/versions.env"
export POSSESSIO_VERSIONS_ENV="$H_TMP/versions.env"
export POSSESSIO_SOURCE_URI=git+https://git.example.com/possessio POSSESSIO_SOURCE_DIGEST=0123456789abcdef0123456789abcdef01234567
export POSSESSIO_BUILDER_ID=https://ci.example.com/builder

h_run "$S" --out "$H_TMP/out" registry.example.com/possessio/gate:1.0; h_expect "tag é recusada" 1 "digest"
h_not_called "nada é assinado por tag" "cosign sign"

h_run "$S" --out "$H_TMP/out" "$REF"; h_expect "assina por digest" 0
h_called "cosign keyless sem prompt" "cosign sign --yes $REF"
h_called "SBOM em CycloneDX e SPDX" "syft $REF -o cyclonedx-json=$H_TMP/out/"
h_called "SBOM CycloneDX atestado" "cosign attest --yes --type cyclonedx"
h_called "SBOM SPDX atestado" "cosign attest --yes --type spdxjson"
h_called "provenance SLSA v1 atestada" "cosign attest --yes --type slsaprovenance1"
P=$(ls "$H_TMP"/out/*provenance*.json 2>/dev/null | head -1)
grep -q '"buildType"' "$P" && grep -q '1111111111111111111111111111111111111111111111111111111111111111' "$P" && grep -q 'https://ci.example.com/builder' "$P"   && h_pass "provenance com subject, buildType e builder" || h_failed "provenance com subject, buildType e builder" "$(cat "$P" 2>/dev/null)"
(cd "$H_TMP" && bun -e 'JSON.parse(require("fs").readFileSync(process.argv[1],"utf8"))' "$P" >/dev/null 2>&1) && h_pass "provenance é JSON válido" || h_failed "provenance é JSON válido"

STUB_COSIGN_VERSION=v9.9.9 h_run "$S" --out "$H_TMP/out2" "$REF"; h_expect "cosign fora da versão fixada é recusado" 1 "COSIGN_VERSION"
STUB_SYFT_FAIL=1 h_run "$S" --out "$H_TMP/out3" "$REF"; h_expect "falha do syft interrompe" 1 "SBOM"
h_done

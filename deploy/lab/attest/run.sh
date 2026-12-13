#!/bin/sh
# Copyright 2026 Under Protection
# SPDX-License-Identifier: AGPL-3.0-only
# Laboratório de atestação: pede um App Attest a um iPhone físico pelo SDK e o confere com o verificador de
# produção. Uso: ATTESTLAB_TEAM=<time pago> ATTESTLAB_DEVICE=<UDID> deploy/lab/attest/run.sh [production|development]
# Precisa de Xcode, xcodegen, Go e do iPhone plugado, desbloqueado e em Modo Desenvolvedor.
set -eu
ENVIRONMENT="${1:-production}"
: "${ATTESTLAB_TEAM:?defina ATTESTLAB_TEAM (time pago do Apple Developer Program)}"
: "${ATTESTLAB_DEVICE:?defina ATTESTLAB_DEVICE (UDID de xcrun devicectl list devices)}"
export ATTESTLAB_BUNDLE="${ATTESTLAB_BUNDLE:-dev.possessio.attestlab}" ATTESTLAB_ENVIRONMENT="$ENVIRONMENT"
HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$HERE/../../.." && pwd)"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
(cd "$ROOT/go" && go build -o "$WORK/attestlab" ./cmd/possessio-attestlab)
CHALLENGE="$("$WORK/attestlab" challenge)"
(cd "$HERE/ios" && xcodegen generate >/dev/null && xcodebuild -project AttestLab.xcodeproj -scheme AttestLab \
  -configuration Debug -destination "id=$ATTESTLAB_DEVICE" -derivedDataPath "$WORK/dd" -allowProvisioningUpdates \
  ATTESTLAB_ENVIRONMENT="$ENVIRONMENT" build >"$WORK/build.log" 2>&1) || { tail -20 "$WORK/build.log"; exit 1; }
xcrun devicectl device install app --device "$ATTESTLAB_DEVICE" "$WORK/dd/Build/Products/Debug-iphoneos/AttestLab.app" >/dev/null
xcrun devicectl device process launch --device "$ATTESTLAB_DEVICE" --terminate-existing \
  --environment-variables "{\"POSSESSIO_CHALLENGE\":\"$CHALLENGE\"}" "$ATTESTLAB_BUNDLE" >/dev/null
sleep 15
STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
OUT="$HERE/results/$STAMP-$ENVIRONMENT"
xcrun devicectl device copy from --device "$ATTESTLAB_DEVICE" --domain-type appDataContainer \
  --domain-identifier "$ATTESTLAB_BUNDLE" --source Documents/attest.json --destination "$OUT.attest.json" >/dev/null
ALLOW=""
[ "$ENVIRONMENT" = development ] && ALLOW="-allow-development"
"$WORK/attestlab" verify -team "$ATTESTLAB_TEAM" -bundle "$ATTESTLAB_BUNDLE" -in "$OUT.attest.json" \
  -challenge "$CHALLENGE" $ALLOW | tee "$OUT.verify.json"

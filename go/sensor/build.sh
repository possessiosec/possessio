#!/bin/sh
# Copyright 2026 Under Protection
# SPDX-License-Identifier: AGPL-3.0-only
#
# Builds the tiers of BK-N11 for the architectures of BK-N15 from one source,
# then the packages of BK-N17. Toolchains are selected with GOTOOLCHAIN; pin
# them by checksum in the release pipeline (S-0011). Every binary is static
# (CGO_ENABLED=0) and needs nothing on the host (BK-N16).
set -eu
cd "$(dirname "$0")"
VERSION="${VERSION:-0.1.0}"
RELEASE="${RELEASE:-1}"
MODERN="${MODERN_GO:-go1.27.5}"
LEGACY_LINUX="${LEGACY_LINUX_GO:-go1.23.12}"
LEGACY_WINDOWS="${LEGACY_WINDOWS_GO:-go1.20.14}"
OUT="${OUT:-dist}"
SOURCE_DATE_EPOCH="${SOURCE_DATE_EPOCH:-$(git log -1 --format=%ct 2>/dev/null || echo 0)}"
export SOURCE_DATE_EPOCH
mkdir -p "$OUT/bin" "$OUT/packages"

build() { # cmd toolchain tier goos arch(amd64|386|arm64|armv7) suffix
  goarch="$5"; goarm=""
  [ "$5" = armv7 ] && { goarch=arm; goarm=7; }
  name="$1-$VERSION-$3-$4-$5$6"
  GOTOOLCHAIN="$2" CGO_ENABLED=0 GOOS="$4" GOARCH="$goarch" GOARM="$goarm" go build -trimpath \
    -ldflags "-s -w -buildid= -X main.version=$VERSION -X main.buildTier=$3" \
    -o "$OUT/bin/$name" "./cmd/$1"
  echo "$OUT/bin/$name"
}

package() { # cmd tier arch
  GOTOOLCHAIN="$MODERN" go run ./cmd/possessio-pkg --component "${1#possessio-}" --version "$VERSION" \
    --release "$RELEASE" --tier "$2" --arch "$3" --bin "$OUT/bin/$1-$VERSION-$2-linux-$3" --out "$OUT/packages"
}

for cmd in possessio-sensor possessio-fence; do
  for arch in amd64 386 arm64 armv7; do
    build $cmd "$MODERN" modern linux $arch ""
    package $cmd modern $arch
  done
  for arch in amd64 386; do
    build $cmd "$LEGACY_LINUX" legacy-linux linux $arch ""
    package $cmd legacy-linux $arch
  done
  build $cmd "$MODERN" modern windows amd64 .exe
  build $cmd "$LEGACY_WINDOWS" legacy-windows windows amd64 .exe
done
# possessio-heal (S-0037): Linux only in the first version (host-containment.md section 9).
# possessio-tracer (S-0051): Linux only, like the healer.
for arch in amd64 386 arm64 armv7; do
  build possessio-tracer "$MODERN" modern linux $arch ""
  package possessio-tracer modern $arch
done
for arch in amd64 386; do
  build possessio-tracer "$LEGACY_LINUX" legacy-linux linux $arch ""
  package possessio-tracer legacy-linux $arch
done
for arch in amd64 386 arm64 armv7; do
  build possessio-heal "$MODERN" modern linux $arch ""
  package possessio-heal modern $arch
done
for arch in amd64 386; do
  build possessio-heal "$LEGACY_LINUX" legacy-linux linux $arch ""
  package possessio-heal legacy-linux $arch
done
GOTOOLCHAIN="$MODERN" CGO_ENABLED=0 go build -trimpath -ldflags "-s -w -buildid=" -o "$OUT/bin/possessio-collector-$VERSION-linux-amd64" ./cmd/possessio-collector
(cd "$OUT" && find bin packages -type f | LC_ALL=C sort | xargs sha256sum > SHA256SUMS)

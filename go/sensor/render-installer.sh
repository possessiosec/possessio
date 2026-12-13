#!/bin/sh
# Copyright 2026 Under Protection
# SPDX-License-Identifier: AGPL-3.0-only
#
# Writes the release copy of install.sh: version, repository and the SHA-256 of every package of this release
# embedded, so the one-command install checks each download without cosign on the legacy host.
#
#   go/sensor/render-installer.sh <version> <owner/repo> <SHA256SUMS> [PUBKEY.pem] > possessio-sensor-install.sh
# PUBKEY.pem defaults to go/sensor/keys/release-signing.pub.pem, the pinned release key.
set -eu
[ $# -eq 3 ] || [ $# -eq 4 ] || { echo "usage: render-installer.sh <version> <owner/repo> <SHA256SUMS> [PUBKEY.pem]" >&2; exit 2; }
v=$1 repo=$2 sums=$3
here=$(cd "$(dirname "$0")" && pwd)
key=${4:-$here/keys/release-signing.pub.pem}
grep -q '^-----BEGIN PUBLIC KEY-----$' "$key" 2>/dev/null || { echo "render-installer: no public key in $key" >&2; exit 1; }
printf '%s\n' "$v" | grep -Eqx '[0-9]{1,6}\.[0-9]{1,6}\.[0-9]{1,6}' || { echo "render-installer: bad version $v" >&2; exit 1; }
printf '%s\n' "$repo" | grep -Eqx '[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+' || { echo "render-installer: bad repository $repo" >&2; exit 1; }
# Only packages, one per line, "<sha256>  <name>" with the directory dropped.
lines=$(grep -E '^[0-9a-f]{64}  packages/' "$sums" | sed 's|  packages/|  |')
[ -n "$lines" ] || { echo "render-installer: no packages in $sums" >&2; exit 1; }
pem=$(cat "$key")
awk -v v="$v" -v repo="$repo" -v lines="$lines" -v pem="$pem" '
  /^VERSION="@@VERSION@@"$/ { print "VERSION=\"" v "\""; next }
  /^PUBKEY=.@@PUBKEY@@.$/ { print "PUBKEY='"'"'" pem "'"'"'"; next }
  /^REPO="@@REPO@@"$/ { print "REPO=\"" repo "\""; next }
  /^@@SUMS@@$/ { print lines; next }
  { print }' "$here/install.sh"

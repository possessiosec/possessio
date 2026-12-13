#!/bin/sh
# Copyright 2026 Under Protection
# SPDX-License-Identifier: AGPL-3.0-only
#
# Fallback: signs the sensor package list of a published release by hand and attaches the signature
# (possessio-sensor-SHA256SUMS.sig), for a release whose sensor job could not sign (secret missing, key rotation).
# Normally the release workflow signs, with the key in the release environment's secret, after the maintainer approves.
#
#   go/sensor/sign-release.sh <tag> <private-key.pem> [owner/repo]     # needs gh (signed in), openssl
#
# It checks, before signing, that the list on the release is the one the installer of the same release embeds, and
# verifies the new signature against go/sensor/keys/release-signing.pub.pem before uploading it.
set -eu
[ $# -ge 2 ] || { echo "usage: sign-release.sh <tag> <private-key.pem> [owner/repo]" >&2; exit 2; }
tag=$1 key=$2 repo=${3:-possessiosec/possessio}
here=$(cd "$(dirname "$0")" && pwd)
pub="$here/keys/release-signing.pub.pem"
[ -f "$key" ] || { echo "sign-release: no private key $key" >&2; exit 1; }
[ -f "$pub" ] || { echo "sign-release: no pinned public key $pub" >&2; exit 1; }
w=$(mktemp -d "${TMPDIR:-/tmp}/possessio-sign.XXXXXX")
trap 'rm -rf "$w"' EXIT
S=possessio-sensor-SHA256SUMS
gh release download "$tag" -R "$repo" -D "$w" -p "$S" -p possessio-sensor-install.sh
# The installer embeds the same hashes: refuse to sign a list that does not match it.
grep -E '^[0-9a-f]{64}  packages/' "$w/$S" | sed 's|  packages/|  |' | sort >"$w/a"
grep -E '^[0-9a-f]{64}  possessio-' "$w/possessio-sensor-install.sh" | sort >"$w/b"
cmp -s "$w/a" "$w/b" || { echo "sign-release: $S and the installer of $tag disagree: not signing" >&2; exit 1; }
openssl dgst -sha256 -sign "$key" -out "$w/$S.sig" "$w/$S"
openssl dgst -sha256 -verify "$pub" -signature "$w/$S.sig" "$w/$S" >/dev/null \
  || { echo "sign-release: the signature does not verify with the pinned key: wrong private key?" >&2; exit 1; }
gh release upload "$tag" -R "$repo" --clobber "$w/$S.sig"
echo "sign-release: $tag signed ($(wc -l <"$w/a" | tr -d ' ') packages); key fingerprint $(sha256sum "$pub" | cut -d' ' -f1)"

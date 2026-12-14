#!/usr/bin/env bash
# Copyright 2026 Under Protection
# SPDX-License-Identifier: AGPL-3.0-only
# A lane go roda errcheck também com GOOS=linux fora do Linux: arquivo *_linux.go só compila para Linux e escapava
# da análise no Mac. Este teste extrai go_lint de ci.sh, roda num módulo com um "defer f.Close()" só em Linux e
# confere que a passada linux o acha; depois confere que o go/ops/capacity do repositório passa limpo.
#   bash tools/ci/test/goos-linux.test.sh [raiz]
set -u
here=$(cd "$(dirname "$0")" && pwd)
root=${1:-$(cd "$here/../../.." && pwd)}
if ! command -v errcheck >/dev/null || ! command -v go >/dev/null; then echo "goos-linux: falta errcheck ou go"; exit 1; fi
grep -q "go_lint linux .*-linux\"" "$here/../ci.sh" || { echo "goos-linux: lane go sem a passada GOOS=linux"; exit 1; }
eval "$(sed -n '/^go_lint() {/,/^}$/p' "$here/../ci.sh")"
say() { printf '%s\n' "$*" >&2; }
scanner() { [ "$1" = errcheck ]; }
tmp=$(mktemp -d); trap 'rm -rf "$tmp"' EXIT
LANE_DIR=$tmp/out; mkdir -p "$LANE_DIR" "$tmp/m"
printf 'module example.com/m\n\ngo 1.24\n' > "$tmp/m/go.mod"
printf 'package m\n' > "$tmp/m/m.go"
cat > "$tmp/m/probe_linux.go" <<'GO'
package m

import "os"

func memory() error {
	f, err := os.Open("/proc/meminfo")
	if err != nil {
		return err
	}
	defer f.Close()
	return nil
}
GO
( cd "$tmp/m" && GOFLAGS=-mod=mod go_lint linux fix-linux ) || true
grep -q 'probe_linux.go:10:.*f.Close' "$LANE_DIR/errcheck-fix-linux.txt" 2>/dev/null \
  || { echo "goos-linux: a passada linux não achou o Close sem conferência"; cat "$LANE_DIR/errcheck-fix-linux.txt" 2>/dev/null; exit 1; }
( cd "$tmp/m" && go_lint darwin fix-darwin ) || { echo "goos-linux: passada darwin quebrou"; exit 1; }
[ ! -s "$LANE_DIR/errcheck-fix-darwin.txt" ] || { echo "goos-linux: darwin não devia ver o arquivo linux"; exit 1; }
( cd "$root/go/ops/capacity" && go_lint linux repo-linux ) || { echo "goos-linux: go/ops/capacity com achado em linux"; cat "$LANE_DIR/errcheck-repo-linux.txt"; exit 1; }
[ ! -s "$LANE_DIR/errcheck-repo-linux.txt" ] || { echo "goos-linux: go/ops/capacity com achado em linux"; cat "$LANE_DIR/errcheck-repo-linux.txt"; exit 1; }
echo "goos-linux: ok"

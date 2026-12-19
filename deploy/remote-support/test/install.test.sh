#!/usr/bin/env bash
# Copyright 2026 Under Protection
# SPDX-License-Identifier: AGPL-3.0-only
#
# Instalador da ponte do suporte remoto (BK-RSUP14, ST-1079): assinatura que não confere, pacote com SHA256SUMS
# alterado ou sem install.json não instalam nada; o pacote certo instala a ponte e o token 0600. O cosign é um
# dublê que aceita ou recusa conforme STUB_VERIFY; o ponta a ponta usa o cosign de verdade. Precisa de Linux e root
# (o instalador recusa o resto); fora disso, pula.
set -u
[ "$(uname -s)" = Linux ] && [ "$(id -u)" = 0 ] || { echo "SKIP install.test.sh: precisa de Linux e root"; exit 0; }
here=$(cd "$(dirname "$0")/.." && pwd)
w=$(mktemp -d); trap 'rm -rf "$w"' EXIT
pass=0 fail=0
ok() { echo "PASS $*"; pass=$((pass+1)); }
bad() { echo "FAIL $*"; fail=$((fail+1)); }
arch=$(case "$(uname -m)" in x86_64|amd64) echo amd64 ;; *) echo arm64 ;; esac)
cat > "$w/cosign" <<'S'
#!/bin/sh
[ "${STUB_VERIFY:-ok}" = ok ] && exit 0
echo "Error: invalid signature" >&2; exit 1
S
chmod +x "$w/cosign"; echo key > "$w/k.pub"
mkpkg() { # mkpkg <dir> [tamper]
  local d=$1 top=possessio-remote-support-9.9.9
  rm -rf "$d"; mkdir -p "$d/src/$top"
  printf '#!/bin/sh\necho bridge\n' > "$d/src/$top/possessio-support-bridge-linux-$arch"
  cp "$here/possessio-support-bridge.service" "$d/src/$top/"
  (cd "$d/src/$top" && sha256sum possessio-support-bridge-linux-* possessio-support-bridge.service > SHA256SUMS)
  [ "${2:-}" = tamper ] && echo extra >> "$d/src/$top/possessio-support-bridge-linux-$arch"
  mkdir -p "$d/pkg"; tar -C "$d/src" -czf "$d/pkg/$top.tar.gz" "$top"
  echo '{}' > "$d/pkg/$top.tar.gz.sigstore.json"
  cp "$here/install.sh" "$d/pkg/possessio-remote-support-install.sh"
  echo '{"v":1,"iid":"i-0123456789abcdef","token":"t"}' > "$d/pkg/install.json"
}
run() { # run <pkgdir> <envs...>
  local d=$1; shift
  env POSSESSIO_SUPPORT_SBIN="$w/sbin" POSSESSIO_SUPPORT_ETC="$w/etc" "$@" sh "$d/pkg/possessio-remote-support-install.sh" --key "$w/k.pub" --cosign "$w/cosign" --no-start >"$w/out" 2>&1
}
rm -rf "${w:?}/sbin" "${w:?}/etc"; mkpkg "$w/a"
if ! run "$w/a" STUB_VERIFY=bad && grep -q "ASSINATURA DO PACOTE INVÁLIDA" "$w/out" && [ ! -e "$w/sbin/possessio-support-bridge" ]; then ok "assinatura errada: nada instalado"; else bad "assinatura errada"; cat "$w/out"; fi
mkpkg "$w/b" tamper
if ! run "$w/b" && grep -q "SHA256SUMS interno não confere" "$w/out" && [ ! -e "$w/sbin/possessio-support-bridge" ]; then ok "binário alterado depois do SHA256SUMS: nada instalado"; else bad "binário alterado"; cat "$w/out"; fi
mkpkg "$w/c"; rm "$w/c/pkg/install.json"
if ! run "$w/c" && grep -q "falta install.json" "$w/out"; then ok "sem install.json: recusado"; else bad "sem install.json"; cat "$w/out"; fi
mkpkg "$w/d"; rm "$w/d/pkg/"*.sigstore.json
if ! run "$w/d" && grep -q "sem assinatura nada é instalado" "$w/out"; then ok "sem assinatura: recusado"; else bad "sem assinatura"; cat "$w/out"; fi
mkpkg "$w/e"
if run "$w/e" && [ -x "$w/sbin/possessio-support-bridge" ] && [ "$(stat -c %a "$w/etc/install.json")" = 600 ] && [ "$(stat -c %a "$w/etc")" = 700 ]; then ok "pacote certo: ponte e token 0600 instalados"; else bad "pacote certo"; cat "$w/out"; fi
echo "install.test.sh: $pass passaram, $fail falharam"
[ "$fail" = 0 ]

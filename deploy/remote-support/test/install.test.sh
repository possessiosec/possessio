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
printf '%s\n' "$*" >>"${STUB_ARGS:-/dev/null}"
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
  env POSSESSIO_SUPPORT_SBIN="$w/sbin" POSSESSIO_SUPPORT_ETC="$w/etc" POSSESSIO_HOST_ENV="$w/sem-host.env" "$@" sh "$d/pkg/possessio-remote-support-install.sh" --key "$w/k.pub" --cosign "$w/cosign" --no-start >"$w/out" 2>&1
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
if run "$w/e" && [ -x "$w/sbin/possessio-support-bridge" ] && [ "$(stat -c %a "$w/etc/install.json")" = 600 ] && [ "$(stat -c %a "$w/etc")" = 700 ] && [ ! -e "$w/e/pkg/install.json" ]; then ok "pacote certo: ponte e token 0600 instalados"; else bad "pacote certo"; cat "$w/out"; fi
if ! sh "$w/e/pkg/possessio-remote-support-install.sh" --console-group nao-existe --no-start >"$w/out" 2>&1 && grep -q "grupo nao-existe não existe" "$w/out"; then ok "grupo da console que não existe: recusado"; else bad "grupo que não existe"; cat "$w/out"; fi
# A unidade precisa do grupo numérico da conta da console: com ele vazio a ponte nem subia.
mkpkg "$w/e"   # a instalação certa acima apagou o install.json do download
mkdir -p "$w/bin" "$w/run-systemd" "$w/units"; printf '#!/bin/sh\necho "$*" >>"%s/sysctl"\n' "$w" > "$w/bin/systemctl"; chmod +x "$w/bin/systemctl"
U="POSSESSIO_SUPPORT_UNITS=$w/units POSSESSIO_SUPPORT_SYSTEMD_RUN=$w/run-systemd POSSESSIO_HOST_ENV=$w/sem-host.env"
# shellcheck disable=SC2086 # U são atribuições separadas por espaço, de propósito
if env PATH="$w/bin:$PATH" POSSESSIO_SUPPORT_SBIN="$w/bin" POSSESSIO_SUPPORT_ETC="$w/etc" $U sh "$w/e/pkg/possessio-remote-support-install.sh" --key "$w/k.pub" --cosign "$w/cosign" >"$w/out" 2>&1 \
  && grep -q -- '-socket-group 65532$' "$w/units/possessio-support-bridge.service" && grep -q 'enable --now possessio-support-bridge' "$w/sysctl"; then ok "unidade com o grupo da console (65532)"; else bad "unidade"; cat "$w/out"; fi
cf=0; for d in /usr/local/sbin /usr/local/bin /usr/sbin /usr/bin /sbin /bin; do [ -x "$d/cloudflared" ] && cf=1; done
if grep -q "sem cloudflared" "$w/out"; then w1=1; else w1=0; fi
if [ "$cf" != "$w1" ]; then ok "aviso do cloudflared confere com o servidor ($cf)"; else bad "aviso do cloudflared ($cf)"; fi
# ST-1155: pela console roda a cópia do host e só o token vem do download; o token sai da pasta de quem baixou.
mkpkg "$w/f"; mkdir -p "$w/dl"; mv "$w/f/pkg/install.json" "$w/dl/install.json"; rm -rf "${w:?}/etc"
env POSSESSIO_SUPPORT_SBIN="$w/sbin" POSSESSIO_SUPPORT_ETC="$w/etc" POSSESSIO_HOST_ENV="$w/sem-host.env" sh "$w/f/pkg/possessio-remote-support-install.sh"  --key "$w/k.pub" --cosign "$w/cosign" --no-start --token "$w/dl/install.json" >"$w/out" 2>&1
if [ -f "$w/etc/install.json" ] && [ ! -e "$w/dl/install.json" ]; then ok "--token: instalado e apagado da pasta do download"; else bad "--token"; cat "$w/out"; fi
# A identidade em que se confia é a do host.env; a console não escolhe outra.
printf 'POSSESSIO_SIGNER_IDENTITY=^https://ci[.]exemplo/rel$\nPOSSESSIO_SIGNER_ISSUER=https://emissor.exemplo\n' >"$w/host.env"
hrun() { local d=$1; shift; env POSSESSIO_SUPPORT_SBIN="$w/sbin" POSSESSIO_SUPPORT_ETC="$w/etc" POSSESSIO_HOST_ENV="$w/host.env" STUB_ARGS="$w/args" \
  sh "$d/pkg/possessio-remote-support-install.sh" --cosign "$w/cosign" --no-start "$@" >"$w/out" 2>&1; }
mkpkg "$w/g"; : >"$w/args"
if ! hrun "$w/g" --identity '.*' --issuer https://emissor.exemplo && grep -q -- "--identity diferente do POSSESSIO_SIGNER_IDENTITY" "$w/out" && [ ! -s "$w/args" ]; then
  ok "identidade diferente da do host.env: recusada antes de conferir"; else bad "identidade do host.env"; cat "$w/out"; fi
mkpkg "$w/g"
if ! hrun "$w/g" --issuer https://outro.exemplo && grep -q -- "--issuer diferente" "$w/out"; then ok "emissor diferente do host.env: recusado"; else bad "emissor do host.env"; cat "$w/out"; fi
mkpkg "$w/g"; : >"$w/args"
if hrun "$w/g" && grep -qF -- '--certificate-identity-regexp ^https://ci[.]exemplo/rel$ --certificate-oidc-issuer https://emissor.exemplo' "$w/args"; then
  ok "sem --identity: confere pela identidade do host.env"; else bad "identidade padrão do host.env"; cat "$w/out" "$w/args"; fi
# ST-1190: servidor sem identidade no host.env (assinatura por chave) confere pela chave fixada dele.
nohost() { env POSSESSIO_SUPPORT_SBIN="$w/sbin" POSSESSIO_SUPPORT_ETC="$w/etc" POSSESSIO_HOST_ENV="$w/sem-host.env" POSSESSIO_UPDATE_ENV="$w/update.env" \
  POSSESSIO_INSTALL_KEY="$w/entrada.pub" POSSESSIO_SUPPORT_UNITS="$w/units" POSSESSIO_SUPPORT_SYSTEMD_RUN="$w/run-systemd" PATH="$w/bin:$PATH" STUB_ARGS="$w/args" \
  STUB_VERIFY="${V:-ok}" sh "$w/g/pkg/possessio-remote-support-install.sh" --cosign "$w/cosign" "$@" >"$w/out" 2>&1; }
mkpkg "$w/g"; : >"$w/args"
if ! nohost --no-start && grep -q "informe --identity e --issuer" "$w/out" && [ ! -s "$w/args" ]; then ok "sem identidade e sem chave: recusado"; else bad "sem identidade e sem chave"; cat "$w/out"; fi
echo key >"$w/entrada.pub"
if nohost --no-start && grep -qF -- "--key $w/entrada.pub" "$w/args"; then ok "sem identidade: chave guardada na instalação"; else bad "chave da instalação"; cat "$w/out"; fi
mkpkg "$w/g"; : >"$w/args"; echo "POSSESSIO_UPDATE_KEY=$w/k.pub" >"$w/update.env"
if nohost --no-start && grep -qF -- "--key $w/k.pub" "$w/args"; then ok "a chave das atualizações vem antes"; else bad "chave do update.env"; cat "$w/out"; fi
# ST-1191: --upgrade troca só o binário, com a mesma conferência, e reinicia sem religar.
mkpkg "$w/g"; rm -f "$w/g/pkg/install.json"; echo unidade-do-operador >"$w/units/possessio-support-bridge.service"
echo velha >"$w/sbin/possessio-support-bridge"; t0=$(cat "$w/etc/install.json"); : >"$w/sysctl"
if ! V=bad nohost --upgrade && [ "$(cat "$w/sbin/possessio-support-bridge")" = velha ] && [ ! -s "$w/sysctl" ]; then ok "--upgrade com assinatura errada: a ponte de antes fica"; else bad "--upgrade assinatura"; cat "$w/out"; fi
if nohost --upgrade && grep -q 'echo bridge' "$w/sbin/possessio-support-bridge" && [ -x "$w/sbin/possessio-support-bridge" ] && [ "$(cat "$w/etc/install.json")" = "$t0" ] \
  && [ "$(cat "$w/units/possessio-support-bridge.service")" = unidade-do-operador ] && [ "$(cat "$w/sysctl")" = "try-restart possessio-support-bridge.service" ]; then ok "--upgrade: binário novo, token e unidade intactos, só try-restart"; else bad "--upgrade"; cat "$w/out" "$w/sysctl"; fi
: >"$w/sysctl"
if nohost --upgrade && grep -q "já na versão" "$w/out" && [ ! -s "$w/sysctl" ]; then ok "--upgrade da mesma versão: nada reinicia"; else bad "--upgrade repetido"; cat "$w/out"; fi
rm -f "$w/sbin/possessio-support-bridge"
if ! nohost --upgrade && grep -q "não está instalada" "$w/out" && [ ! -e "$w/sbin/possessio-support-bridge" ]; then ok "--upgrade não instala onde não havia ponte"; else bad "--upgrade sem ponte"; cat "$w/out"; fi
# ST-1191: o download da console (install.json na pasta do pacote) não faz o --upgrade instalar onde não havia ponte.
mkpkg "$w/g"; : >"$w/sysctl"; rm -f "$w/units/possessio-support-bridge.service"
if ! nohost --upgrade && grep -q "não está instalada" "$w/out" && [ ! -e "$w/sbin/possessio-support-bridge" ] && [ -f "$w/g/pkg/install.json" ] \
  && [ ! -e "$w/units/possessio-support-bridge.service" ] && [ ! -s "$w/sysctl" ]; then ok "--upgrade com token baixado e sem ponte: nada instalado nem ligado"
else bad "--upgrade sem ponte com token"; cat "$w/out" "$w/sysctl"; fi
# Ponte sem o token desta instalação (desinstalação pela metade): recusado, e o binário fica.
echo velha >"$w/sbin/possessio-support-bridge"; chmod +x "$w/sbin/possessio-support-bridge"; mv "$w/etc/install.json" "$w/etc/install.json.fora"
if ! nohost --upgrade && grep -q "não está instalada" "$w/out" && [ "$(cat "$w/sbin/possessio-support-bridge")" = velha ] && [ ! -e "$w/etc/install.json" ]; then
  ok "--upgrade sem o token instalado: recusado, binário intacto"; else bad "--upgrade sem token instalado"; cat "$w/out"; fi
mv "$w/etc/install.json.fora" "$w/etc/install.json"
# A ponte nova que não reinicia dá lugar à de antes, e o serviço sobe com ela.
printf '#!/bin/sh
echo "$*" >>"%s/sysctl"
[ -e "%s/sysctl-falhou" ] && exit 0
: >"%s/sysctl-falhou"; exit 1
' "$w" "$w" "$w" >"$w/bin/systemctl"
: >"$w/sysctl"; rm -f "$w/sysctl-falhou"
if ! nohost --upgrade && grep -q "a de antes voltou" "$w/out" && [ "$(cat "$w/sbin/possessio-support-bridge")" = velha ] && [ ! -e "$w/sbin/possessio-support-bridge.old" ] \
  && [ ! -e "$w/sbin/possessio-support-bridge.new" ] && [ "$(grep -c try-restart "$w/sysctl")" = 2 ]; then ok "--upgrade que não reinicia: a ponte de antes volta e reinicia"
else bad "--upgrade que não reinicia"; cat "$w/out" "$w/sysctl"; ls -la "$w/sbin"; fi
printf '#!/bin/sh
echo "$*" >>"%s/sysctl"
' "$w" >"$w/bin/systemctl"
echo "install.test.sh: $pass passaram, $fail falharam"
[ "$fail" = 0 ]

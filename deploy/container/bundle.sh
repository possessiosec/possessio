#!/usr/bin/env bash
# Copyright 2026 Under Protection
# SPDX-License-Identifier: AGPL-3.0-only
#
# Pacote do operador (S-0040 BK-CD30): um tar.gz determinístico, a partir de um commit, com o perfil Compose, os
# perfis e scripts do hardening, o instalador, images.lock, versions.env, release.env e SHA256SUMS. Entradas em
# ordem, dono 0, data do commit, gzip -n: o mesmo commit e o mesmo release.env dão os mesmos bytes. Com
# --remote-support isso deixa de valer: os .sigstore.json da ponte mudam a cada assinatura.
#
#   deploy/container/bundle.sh --release-env release.env [--commit HEAD] [--out dist] [--bin DIR] [--remote-support DIR]
#
# --bin DIR: os binários estáticos possessio-ops-linux-amd64 e -arm64 (guarda de atualização, S-0047) vão para bin/
# do pacote, cobertos pelo SHA256SUMS e pela assinatura do pacote. Compilados com -trimpath e sem buildid, o mesmo
# commit dá os mesmos bytes.
#
# --remote-support DIR: o pacote assinado da ponte do suporte remoto e o instalador dele (S-0069, BK-RSUP14), cada um com
# o .sigstore.json, vão para remote-support/, de onde a console os entrega por link de uso único. Nada ali roda sozinho.
#
# A release assina o arquivo (cosign sign-blob, keyless) e publica o .sig e o certificado. O operador confere
# antes de extrair e de rodar qualquer coisa como root:
#   cosign verify-blob --bundle possessio-stack-<v>.tar.gz.sigstore.json \
#     --certificate-identity-regexp '<identidade do CI>' --certificate-oidc-issuer '<emissor>' possessio-stack-<v>.tar.gz
set -u
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
cd "$ROOT" || exit 2
commit=HEAD release="" out=dist bindir="" rsdir=""
while [ $# -gt 0 ]; do
  case "$1" in
    --commit) commit=${2:-}; shift ;;
    --release-env) release=${2:-}; shift ;;
    --out) out=${2:-}; shift ;;
    --bin) bindir=${2:-}; shift ;;
    --remote-support) rsdir=${2:-}; shift ;;
    -h|--help) sed -n '5,14p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) echo "bundle: argumento desconhecido: $1" >&2; exit 2 ;;
  esac
  shift
done
[ -f "$release" ] || { echo "bundle: --release-env ARQ (gerado por build.sh --push)" >&2; exit 2; }
version=$(sed -n 's/^POSSESSIO_VERSION=//p' "$release" | head -1)
case "$version" in ""|*[!A-Za-z0-9._-]*) echo "bundle: POSSESSIO_VERSION ausente ou inválida em $release" >&2; exit 1 ;; esac
# Só digests no release.env (BK-CD03): uma imagem por tag não entra no pacote.
if grep -E '^POSSESSIO_[A-Z]+_IMAGE=' "$release" | grep -Evq '@sha256:[0-9a-f]{64}$'; then
  echo "bundle: recusado, imagem sem digest em $release" >&2; exit 1
fi
grep -Eq '^POSSESSIO_[A-Z]+_IMAGE=' "$release" || echo "bundle: aviso, release.env sem imagens (pacote de teste)" >&2
sha=$(git rev-parse --verify "$commit^{commit}") || exit 1
when=$(git log -1 --format=%ct "$sha")
PATHS=(deploy/hardening/compose deploy/hardening/mtls deploy/hardening/seccomp deploy/hardening/apparmor
  deploy/hardening/tetragon deploy/hardening/secrets deploy/hardening/lib deploy/hardening/check-digests.sh deploy/hardening/check-runtime.sh
  deploy/hardening/check-edge-isolation.sh deploy/hardening/check-edge-sandbox.sh deploy/hardening/check-edge-tls.sh deploy/hardening/check-cert-curves.sh
  deploy/hardening/verify.sh deploy/hardening/trust-policy.txt deploy/hardening/images.lock deploy/hardening/host
  deploy/hardening/README.md deploy/hardening/README.pt-BR.md deploy/container/install.sh deploy/container/host-prepare.sh deploy/container/docker-install.sh deploy/container/base-install.sh deploy/container/fail2ban-install.sh deploy/container/wizard.sh deploy/container/apps.sh deploy/container/ban.sh deploy/container/cloudflare.sh deploy/container/provider.sh deploy/container/bootstrap.sh deploy/container/vault-local.sh deploy/container/update.sh deploy/container/enroll.sh deploy/container/lib deploy/container/README.md
  deploy/container/README.pt-BR.md tools/ci/versions.env LICENSE NOTICE)
# Lidos pelo instalador no host e fora das pastas acima: sem o capacity.conf a etapa 1 recusa ("falta capacity.conf
# ou o compose no pacote") e sem o texto do risco o KMS virtual não pode ser aceito (achado na VM).
# test/installer.test.sh confere que todo arquivo do pacote que os scripts leem está no pacote.
PATHS+=(deploy/hardening/capacity.conf deploy/container/software-kms-risk.txt)
# Chamados pelo caminho /opt/possessio/current/deploy/...: as unidades do install.sh (waf-promote.sh run e
# support-spool.sh run, que falhavam a cada disparo) e o que a console e o guia mandam o admin rodar (advisor.sh).
# backup.sh (S-0072) é a unidade do backup e o comando que a console mostra.
# Achado do simulador de operador; test/installer.test.sh confere todo caminho desses contra o pacote.
PATHS+=(deploy/container/waf-promote.sh deploy/container/positive-promote.sh deploy/container/support-spool.sh deploy/container/advisor.sh deploy/container/advisor-openai.json)
# Chamado pelo start.sh a cada subida e pelo assistente (BK-T84).
PATHS+=(deploy/container/telemetry-setup.sh deploy/container/service-setup.sh deploy/container/csp.sh deploy/container/guard.sh deploy/container/egress.sh deploy/container/tetragon-log.sh deploy/container/certs.sh deploy/container/units.sh)
# O start.sh prepara o cadastro a cada subida (BK-CD74): sem isto o banco nascia vazio e o gate sem o papel dele.
PATHS+=(deploy/sql/gate-read-side.sql)
# Matrícula de aparelhos (compose-enroll fase A, BK-CD77): com POSSESSIO_ENROLL_DEVICES=on o start.sh aplica o papel
# possessio_enroll e o de manutenção e chama o devices.sh, que prepara CA de aparelhos, certificado e senha.
PATHS+=(deploy/sql/enroll-write-side.sql deploy/sql/maintenance.sql deploy/container/devices.sh)
PATHS+=(deploy/container/backup.sh)

name="possessio-stack-$version"
tmp=$(mktemp -d "${TMPDIR:-/tmp}/possessio-bundle.XXXXXX")
trap 'rm -rf "$tmp"' EXIT
mkdir -p "$tmp/x" "$out"
git archive --format=tar "$sha" -- "${PATHS[@]}" | tar -xf - -C "$tmp/x" || { echo "bundle: git archive falhou" >&2; exit 1; }
cp "$release" "$tmp/x/release.env"
if [ -n "$bindir" ]; then
  mkdir -p "$tmp/x/bin"
  for a in amd64 arm64; do
    [ -f "$bindir/possessio-ops-linux-$a" ] || { echo "bundle: falta $bindir/possessio-ops-linux-$a" >&2; exit 1; }
    cp "$bindir/possessio-ops-linux-$a" "$tmp/x/bin/" && chmod 0755 "$tmp/x/bin/possessio-ops-linux-$a"
  done
fi
if [ -n "$rsdir" ]; then
  mkdir -p "$tmp/x/remote-support"
  for f in "possessio-remote-support-$version.tar.gz" possessio-remote-support-install.sh; do
    for s in "" .sigstore.json; do
      [ -s "$rsdir/$f$s" ] || { echo "bundle: falta $rsdir/$f$s" >&2; exit 1; }
      cp "$rsdir/$f$s" "$tmp/x/remote-support/" && chmod 0644 "$tmp/x/remote-support/$f$s"
    done
  done
fi
(cd "$tmp/x" && find . -type f | LC_ALL=C sort | sed 's|^\./||' | while IFS= read -r f; do
  if command -v sha256sum >/dev/null 2>&1; then sha256sum "$f"; else shasum -a 256 "$f"; fi
done) >"$tmp/SHA256SUMS"
mv "$tmp/SHA256SUMS" "$tmp/x/SHA256SUMS"
# Mesma data em tudo (a do commit) e lista ordenada; tar no formato ustar, dono 0, sem dados do host.
# touch -t lê a hora local: com TZ=UTC0 a data do commit fica a mesma em qualquer fuso (achado na VM: 3 h no futuro).
find "$tmp/x" -exec touch -h -d "@$when" {} + 2>/dev/null || TZ=UTC0 find "$tmp/x" -exec touch -h -t "$(date -u -r "$when" +%Y%m%d%H%M.%S 2>/dev/null)" {} +
list=$(cd "$tmp/x" && find . -mindepth 1 | LC_ALL=C sort)
if tar --version 2>/dev/null | grep -q GNU; then
  (cd "$tmp/x" && printf '%s\n' "$list" | tar --format=ustar --owner=0 --group=0 --numeric-owner --no-recursion \
    --transform "s|^\./|$name/|" -cf - -T -)
else
  (cd "$tmp/x" && printf '%s\n' "$list" | tar --format=ustar --uid 0 --gid 0 --uname "" --gname "" -n \
    -s "|^\./|$name/|" -cf - -T -)
fi | gzip -n -9 >"$out/$name.tar.gz" || { echo "bundle: tar falhou" >&2; exit 1; }
echo "bundle: $out/$name.tar.gz ($(wc -c <"$out/$name.tar.gz" | tr -d ' ') bytes, commit ${sha:0:12})"

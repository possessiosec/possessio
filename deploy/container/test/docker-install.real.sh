#!/usr/bin/env bash
# Copyright 2026 Under Protection
# SPDX-License-Identifier: AGPL-3.0-only
#
# docker-install.sh de verdade, num contêiner privilegiado de cada sistema: baixa a chave e os pacotes do repositório
# oficial do Docker, instala, liga o daemon e confere a versão. Precisa de Docker no host e de rede até o
# download.docker.com e os espelhos do sistema; por isso fica fora da lane offline (run.sh).
#   deploy/container/test/docker-install.real.sh [imagem...]   # padrão: ubuntu:24.04 rockylinux/rockylinux:9 almalinux:9
# Outra CPU (emulada): POSSESSIO_TEST_PLATFORM=linux/amd64.
# Atrás de um proxy que intercepta TLS: POSSESSIO_TEST_PROXY=http://host:porta POSSESSIO_TEST_CA=/caminho/ca.pem.
# Dentro do contêiner não há systemd: um systemctl de teste sobe containerd e dockerd à mão no "enable --now docker".
set -u
here=$(cd "$(dirname "$0")" && pwd)
src=$(cd "$here/../../.." && pwd)
[ $# -gt 0 ] || set -- ubuntu:24.04 rockylinux/rockylinux:9 almalinux:9
status=0
ca_args=()
plat_args=()
[ -n "${POSSESSIO_TEST_PLATFORM:-}" ] && plat_args=(--platform "$POSSESSIO_TEST_PLATFORM")
[ -n "${POSSESSIO_TEST_CA:-}" ] && ca_args=(-v "$POSSESSIO_TEST_CA:/possessio-test-ca.pem:ro")

for img in "$@"; do
  echo "== $img ${POSSESSIO_TEST_PLATFORM:-}"
  docker run --rm --privileged --network host "${plat_args[@]}" -v "$src:/src:ro" "${ca_args[@]}" \
    -e POSSESSIO_TEST_PROXY="${POSSESSIO_TEST_PROXY:-}" "$img" bash -c '
set -u
fails=0
ok() { echo "  ok    $1"; }
bad() { echo "  FALHA $1"; printf "%s\n" "${2:-}" | tail -15 | sed "s/^/        /"; fails=$((fails + 1)); }
. /etc/os-release
# --- só do ambiente de teste: proxy com TLS interceptado
if [ -n "$POSSESSIO_TEST_PROXY" ]; then
  export http_proxy=$POSSESSIO_TEST_PROXY https_proxy=$POSSESSIO_TEST_PROXY HTTPS_PROXY=$POSSESSIO_TEST_PROXY
  if [ "$ID" = ubuntu ]; then
    mkdir -p /usr/local/share/ca-certificates && cp /possessio-test-ca.pem /usr/local/share/ca-certificates/possessio-test-ca.crt
    sed -i "s#http://#https://#g" /etc/apt/sources.list.d/ubuntu.sources
    echo "Acquire::https::CAInfo \"/possessio-test-ca.pem\";" >/etc/apt/apt.conf.d/00possessio-test-ca
  else
    cp /possessio-test-ca.pem /etc/pki/ca-trust/source/anchors/ && update-ca-trust
  fi
fi
# --- systemctl de teste (sem systemd no contêiner)
cat >/usr/local/sbin/systemctl <<"EOF"
#!/bin/sh
case "$*" in
  "enable --now docker")
    (containerd >/var/log/containerd.log 2>&1 &)
    sleep 2
    (dockerd --storage-driver=vfs >/var/log/dockerd.log 2>&1 &) ;;
esac
exit 0
EOF
chmod 0755 /usr/local/sbin/systemctl
S=/src/deploy/container/docker-install.sh
repo_file() { [ -f /etc/apt/sources.list.d/docker.sources ] || [ -f /etc/yum.repos.d/docker-ce.repo ]; }

# 1. chave com outra impressão digital: para antes de gravar o repositório
sed -e "s/^FPR_DEB=.*/FPR_DEB=0000000000000000000000000000000000000000/" -e "s/^FPR_RPM=.*/FPR_RPM=0000000000000000000000000000000000000000/" "$S" >/tmp/di-wrong.sh
out=$(sh /tmp/di-wrong.sh ensure 2>&1); rc=$?
if [ "$rc" = 1 ] && printf "%s" "$out" | grep -q "impressão digital da chave do Docker não confere" && ! repo_file; then ok "chave errada: recusa e não grava o repositório"
else bad "chave errada deveria parar sem repositório (rc=$rc)" "$out"; fi

# 2. sem Docker: instalável
sh "$S" can-install && ok "can-install: sem Docker, sistema coberto" || bad "can-install deveria sair 0"

# 3. instala e liga
out=$(sh "$S" ensure 2>&1); rc=$?
if [ "$rc" = 0 ] && printf "%s" "$out" | grep -q "instalados do repositório oficial e em uso"; then ok "ensure instalou: $(printf "%s" "$out" | tail -1 | sed "s/^docker-install: //")"
else bad "ensure deveria instalar (rc=$rc)" "$out"; tail -5 /var/log/dockerd.log 2>/dev/null; fi
v=$(docker version --format "{{.Server.Version}}" 2>/dev/null); c=$(docker compose version --short 2>/dev/null)
[ -n "$v" ] && [ -n "$c" ] && ok "daemon responde: Engine $v, Compose $c" || bad "daemon ou compose sem resposta"
if [ "$ID" = ubuntu ]; then
  grep -q "^Signed-By: /etc/apt/keyrings/docker.asc" /etc/apt/sources.list.d/docker.sources && ok "repositório preso à chave conferida" || bad "docker.sources sem Signed-By"
  apt-cache policy docker-ce | grep -q "download.docker.com" && ok "docker-ce vem do download.docker.com" || bad "docker-ce de outra origem"
else
  grep -q "^gpgcheck=1" /etc/yum.repos.d/docker-ce.repo && grep -q "gpgkey=file:///etc/pki/rpm-gpg/possessio-docker-ce.asc" /etc/yum.repos.d/docker-ce.repo \
    && ok "repositório com gpgcheck e chave local conferida" || bad "docker-ce.repo sem gpgcheck ou chave local"
  [ "$(dnf -q repoquery --installed --qf "%{from_repo}" docker-ce 2>/dev/null)" = docker-ce-stable ] && ok "docker-ce vem do docker-ce-stable" || bad "docker-ce de outra origem"
fi

# 4. de novo: nada a fazer; can-install diz que já há Docker
out=$(sh "$S" ensure 2>&1); rc=$?
[ "$rc" = 0 ] && printf "%s" "$out" | grep -q "nada a fazer" && ok "segunda rodada: nada a fazer" || bad "segunda rodada (rc=$rc)" "$out"
sh "$S" can-install && bad "can-install com Docker presente deveria sair 1" || ok "can-install: Docker presente"

# 5. install.sh check vê o Docker instalado
out=$(POSSESSIO_SKIP_HOST_PREPARE=1 sh /src/deploy/container/install.sh check 2>&1)
printf "%s\n" "$out" | grep -Eq "\[ok   \] runtime +Docker Engine" && printf "%s\n" "$out" | grep -Eq "\[ok   \] compose" \
  && ok "install.sh check: runtime e compose ok" || bad "install.sh check não aceitou o Docker instalado" "$(printf "%s\n" "$out" | grep -E "runtime|compose")"

# 6. Docker velho: para com aviso e não troca
mkdir -p /tmp/old && cat >/tmp/old/docker <<"EOF"
#!/bin/sh
case "$*" in --version) echo "Docker version 19.03.15, build x" ;; *Server.Version*) echo 19.03.15 ;; "compose version --short") echo 2.29.7 ;; esac
EOF
chmod +x /tmp/old/docker
out=$(PATH=/tmp/old:$PATH sh "$S" ensure 2>&1); rc=$?
[ "$rc" = 1 ] && printf "%s" "$out" | grep -q "não troca um Docker existente" && ok "Docker 19.03: para com aviso, sem trocar" || bad "Docker velho (rc=$rc)" "$out"

pkill dockerd; pkill containerd
[ "$fails" = 0 ]
' || status=1
done
[ "$status" -eq 0 ] && echo "docker-install: todos os sistemas passaram" || echo "docker-install: há falhas"
exit "$status"

#!/bin/sh
# Copyright 2026 Under Protection
# SPDX-License-Identifier: AGPL-3.0-only
#
# Liga a matrícula de servidores pela console (agent-enrollment.md, S-0042) numa instalação de produção. Depois disso,
# a tela "Servidores" da console gera um código de uso único e mostra uma linha só, que o admin do servidor legado
# cola: baixa o sensor do GitHub, confere a assinatura, instala, matricula e espera a aprovação na console.
#
#   sudo enroll.sh setup [--collector-url https://IP-OU-NOME:9443]   # idempotente; sem a opção, detecta o IP
#   enroll.sh status                                                 # endereço e pin que a console mostra
#
# O que o setup faz (só o que falta):
#   - CA mínima de matrícula (P-256, raiz própria, só assina certificados de cliente de 30 dias que o sensor renova):
#     certificado em $PKI/collector/enroll-ca.crt, chave só no segredo do coletor ($SECRETS/collector-enroll-ca.key,
#     0400, dono 65532), nunca no diretório dividido com a console;
#   - $DATA/enroll (dividido entre coletor e console) e $DATA/collector-keys (mapa de chaves dos sensores, que cada
#     aprovação regrava; o /etc/possessio/sensor-keys.json antigo é copiado na primeira vez);
#   - POSSESSIO_ENROLL=1 e POSSESSIO_COLLECTOR_URL no host.env. O start.sh então soma o compose.enroll.yaml e calcula o
#     pin do coletor a partir do certificado em uso.
# Depois: systemctl restart possessio-stack. A porta 9443 do coletor precisa estar aberta para os servidores legados.
set -eu
CONF=${POSSESSIO_CONFIG_DIR:-/etc/possessio}
HOST_ENV=${POSSESSIO_HOST_ENV:-$CONF/host.env}
OWNER=${POSSESSIO_ENROLL_OWNER:-65532}

die() { echo "enroll: $1" >&2; exit "${2:-1}"; }
say() { echo "enroll: $*"; }
# hv <chave>: valor no host.env (sem executar o arquivo)
hv() { [ -f "$HOST_ENV" ] && sed -n "s/^$1=//p" "$HOST_ENV" | tail -1 || true; }
PKI=${POSSESSIO_PKI_DIR:-$(hv POSSESSIO_PKI_DIR)}; PKI=${PKI:-$CONF/pki}
SEC=${POSSESSIO_SECRETS_DIR:-$(hv POSSESSIO_SECRETS_DIR)}; SEC=${SEC:-/run/possessio-secrets}
DATA=${POSSESSIO_DATA_DIR:-$(hv POSSESSIO_DATA_DIR)}; DATA=${DATA:-/srv/possessio}

pin_of() { openssl x509 -in "$1" -pubkey -noout | openssl pkey -pubin -outform der | openssl dgst -sha256 -r | cut -d' ' -f1; }

valid_url() { # https://host:port, nada depois da porta
  case "$1" in https://*) ;; *) return 1 ;; esac
  printf '%s' "${1#https://}" | grep -Eqx '[]A-Za-z0-9.:[-]+:[0-9]{1,5}'
}

detect_url() {
  ip=""
  if command -v ip >/dev/null 2>&1; then ip=$(ip -4 route get 192.0.2.1 2>/dev/null | sed -n 's/.* src \([0-9.]*\).*/\1/p' | head -1); fi
  [ -n "$ip" ] || ip=$(hostname -I 2>/dev/null | awk '{print $1}')
  [ -n "$ip" ] || die "não achei o IP desta máquina: use --collector-url https://IP:9443"
  echo "https://$ip:9443"
}

set_env() { # set_env CHAVE valor: troca a linha (ou acrescenta) sem mexer no resto
  t="$HOST_ENV.tmp.$$"
  { [ -f "$HOST_ENV" ] && grep -v "^$1=" "$HOST_ENV" || true; echo "$1=$2"; } >"$t"
  chmod 0644 "$t"; mv "$t" "$HOST_ENV"
}

setup() {
  url=""
  while [ $# -gt 0 ]; do
    case "$1" in
      --collector-url) url=${2:-}; shift ;;
      *) die "opção desconhecida: $1" 2 ;;
    esac
    shift
  done
  [ "$(id -u)" = 0 ] || [ -n "${POSSESSIO_HOST_ROOT:-}" ] || die "rode como root (sudo)"
  command -v openssl >/dev/null 2>&1 || die "openssl ausente"
  [ -f "$PKI/collector/collector.crt" ] || die "certificado do coletor ausente em $PKI/collector (rode o wizard antes)"
  [ -n "$url" ] || url=$(hv POSSESSIO_COLLECTOR_URL)
  [ -n "$url" ] || url=$(detect_url)
  valid_url "$url" || die "endereço do coletor inválido: $url (use https://IP-ou-nome:porta)" 2

  ca="$CONF/ca/enroll"
  umask 077
  mkdir -p "$ca"
  if [ ! -f "$ca/enroll-ca.crt" ]; then
    openssl ecparam -name prime256v1 -genkey -noout -out "$ca/enroll-ca.ec"
    openssl pkcs8 -topk8 -nocrypt -in "$ca/enroll-ca.ec" -out "$ca/enroll-ca.key"
    rm -f "$ca/enroll-ca.ec"
    openssl req -x509 -new -key "$ca/enroll-ca.key" -sha256 -days 1825 -subj "/CN=possessio sensor enrollment CA" \
      -addext "basicConstraints=critical,CA:TRUE,pathlen:0" -addext "keyUsage=critical,keyCertSign" \
      -addext "extendedKeyUsage=clientAuth" -out "$ca/enroll-ca.crt"
    say "CA mínima de matrícula criada em $ca"
  fi
  install -m 0644 "$ca/enroll-ca.crt" "$PKI/collector/enroll-ca.crt"
  mkdir -p "$SEC"
  install -m 0400 "$ca/enroll-ca.key" "$SEC/collector-enroll-ca.key"
  chown "$OWNER:$OWNER" "$SEC/collector-enroll-ca.key" 2>/dev/null || [ -n "${POSSESSIO_HOST_ROOT:-}" ] || die "chown do segredo falhou"
  for d in enroll collector-keys; do
    mkdir -p "$DATA/$d"; chmod 0700 "$DATA/$d"
    chown "$OWNER:$OWNER" "$DATA/$d" 2>/dev/null || [ -n "${POSSESSIO_HOST_ROOT:-}" ] || die "chown de $DATA/$d falhou"
  done
  keys="$DATA/collector-keys/sensor-keys.json"
  if [ ! -f "$keys" ]; then
    if [ -f "$CONF/sensor-keys.json" ]; then cp "$CONF/sensor-keys.json" "$keys"; else printf '{}\n' >"$keys"; fi
    chmod 0600 "$keys"; chown "$OWNER:$OWNER" "$keys" 2>/dev/null || true
  fi
  set_env POSSESSIO_ENROLL 1
  set_env POSSESSIO_COLLECTOR_URL "$url"
  say "matrícula ligada: coletor $url, pin $(pin_of "$PKI/collector/collector.crt")"
  say "agora: systemctl restart possessio-stack; libere a porta ${url##*:} para os servidores legados"
}

status() {
  url=$(hv POSSESSIO_COLLECTOR_URL)
  if [ "$(hv POSSESSIO_ENROLL)" != 1 ] || [ -z "$url" ]; then echo "matrícula: desligada (sudo enroll.sh setup)"; return 0; fi
  echo "matrícula: ligada"
  echo "coletor: $url"
  echo "pin: $(pin_of "$PKI/collector/collector.crt" 2>/dev/null || echo '?')"
}

case "${1:-}" in
  setup) shift; setup "$@" ;;
  status) status ;;
  *) sed -n '5,20p' "$0" | sed 's/^# \{0,1\}//'; exit 2 ;;
esac

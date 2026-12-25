#!/bin/sh
# Copyright 2026 Under Protection
# SPDX-License-Identifier: AGPL-3.0-only
#
# Prepara a telemetria da instalação padrão (S-0019, BK-T83, BK-T84). O start.sh chama a cada subida, depois de
# verificar e baixar as imagens; o assistente chama antes. Só cria o que falta e nunca troca chave que já existe:
# trocar a chave de pseudônimo muda todos os pseudônimos no SIEM, e trocar a da trilha quebra a verificação dela.
#
#   sudo telemetry-setup.sh ensure         # tudo; sai 0 só com a telemetria pronta para subir
#   sudo telemetry-setup.sh prepare        # o que não precisa da imagem (certificados, chave de pseudônimo, pastas)
#   sudo telemetry-setup.sh placeholders   # só arquivos vazios, para a pilha subir sem a telemetria
#
# O que cria:
#   - certificado de servidor da telemetria e de cliente da console, pela CA interna do instalador ($CONF/ca);
#   - $SECRETS/telemetry-pseudonym-key (openssl rand) e $SECRETS/telemetry-audit.key (ML-DSA-65 + Ed25519, gerada pela
#     imagem verificada, sem rede); a chave pública da trilha fica em $CONF/telemetry/audit.pub.pem;
#   - $CONF/telemetry.json, só com referências, e $DATA/telemetry (destinos, spool e trilha).
# A renovação dos certificados é do certs.sh, com os dos outros serviços.
# Sem a CA do instalador (SPIRE) ou com os segredos em /run (Vault Agent, somem no reinício) não gera nada: diz o que
# falta, e quem opera entrega os arquivos.
set -eu
CONF=${POSSESSIO_CONFIG_DIR:-/etc/possessio}
HOST_ENV=${POSSESSIO_HOST_ENV:-$CONF/host.env}
OWNER=${POSSESSIO_TELEMETRY_OWNER:-65532:65532}
HERE=$(cd "$(dirname "$0")" && pwd)
# pasta do certificado da console: do root, lida pelo grupo do contêiner (como as outras de pki)
PKI_OWNER=${POSSESSIO_TELEMETRY_OWNER:-0:65532}

say() { echo "telemetry-setup: $*" >&2; }
fail() { say "$1"; exit 1; }
hv() { [ -f "$HOST_ENV" ] && sed -n "s/^$1=//p" "$HOST_ENV" | tail -1 || true; }
PKI=${POSSESSIO_PKI_DIR:-$(hv POSSESSIO_PKI_DIR)}; PKI=${PKI:-$CONF/pki}
SEC=${POSSESSIO_SECRETS_DIR:-$(hv POSSESSIO_SECRETS_DIR)}; SEC=${SEC:-/run/possessio-secrets}
DATA=${POSSESSIO_DATA_DIR:-$(hv POSSESSIO_DATA_DIR)}; DATA=${DATA:-/srv/possessio}
CA=$CONF/ca

NEEDED="telemetry-pseudonym-key telemetry-audit.key telemetry-tls.key telemetry-tls.crt telemetry-client-ca.crt console-telemetry.key"
OPTIONAL="siem-ca siem-client-cert siem-client-key"

# put <arquivo de segredo> (conteúdo na entrada padrão): troca atômica, 0400, dono do contêiner
put() {
  t=$(mktemp "$SEC/.telemetry.XXXXXX") || return 1
  if cat >"$t" && chmod 0400 "$t" && chown "$OWNER" "$t" && mv -f "$t" "$SEC/$1"; then return 0; fi
  rm -f "$t"; return 1
}

pair_ok() { # pair_ok <crt> <chave>
  a=$(openssl x509 -in "$1" -noout -pubkey 2>/dev/null) && [ -n "$a" ] && [ "$a" = "$(openssl pkey -in "$2" -pubout 2>/dev/null)" ]
}

placeholders() { # o Compose não cria o contêiner sem o arquivo do segredo; vazio conta como ausente
  mkdir -p "$SEC" || return 1
  for f in $NEEDED $OPTIONAL; do [ -e "$SEC/$f" ] || put "$f" </dev/null || return 1; done
  mounts
}

# mounts: as pastas que o compose monta, também numa instalação atualizada sem install.sh apply. O Podman recusa
# montar pasta que não existe; o Docker a criaria como root.
mounts() {
  mkdir -p "$PKI/console" || return 1
  for x in tetragon-log history-events egress-log; do
    [ -d "$DATA/$x" ] && continue
    mkdir -p "$DATA/$x" && chmod 0700 "$DATA/$x" && chown "$OWNER" "$DATA/$x" || return 1
  done
}

missing() { # o que ainda falta para subir
  for f in $NEEDED; do [ -s "$SEC/$f" ] || printf '%s ' "$SEC/$f"; done
  for f in console.crt ca.crt; do [ -s "$PKI/console/$f" ] || printf '%s ' "$PKI/console/$f"; done
  [ -s "$CONF/telemetry.json" ] || printf '%s ' "$CONF/telemetry.json"
}

can_create() {
  case "$SEC" in /run/*|/var/run/*) say "segredos em $SEC somem no reinício: a telemetria precisa que o Vault Agent entregue os dela"; return 1 ;; esac
  [ -s "$CA/ca.key" ] && [ -s "$CA/ca.crt" ] || { say "sem a CA interna do instalador em $CA: não há como emitir os certificados"; return 1; }
  command -v openssl >/dev/null 2>&1 || { say "openssl ausente"; return 1; }
}

certs() {
  for s in telemetry console; do
    # O .crt é o último que o lab-ca.sh escreve por serviço: sem ele, emite de novo.
    [ -s "$CA/$s/$s.crt" ] && [ -s "$CA/$s/$s.key" ] && continue
    POSSESSIO_CERT_DAYS=365 bash "$HERE/../hardening/mtls/lab-ca.sh" "$CA" "$s" >/dev/null || return 1
  done
  [ -s "$SEC/telemetry-tls.key" ] && [ -s "$SEC/telemetry-tls.crt" ] || {
    put telemetry-tls.key <"$CA/telemetry/telemetry.key" && put telemetry-tls.crt <"$CA/telemetry/telemetry.crt"; } || return 1
  [ -s "$SEC/telemetry-client-ca.crt" ] || put telemetry-client-ca.crt <"$CA/ca.crt" || return 1
  if [ ! -s "$SEC/console-telemetry.key" ] || [ ! -s "$PKI/console/console.crt" ] || [ ! -s "$PKI/console/ca.crt" ]; then
    mkdir -p "$PKI/console" && chmod 0750 "$PKI/console" && chown "$PKI_OWNER" "$PKI/console" || return 1
    cp "$CA/console/console.crt" "$PKI/console/console.crt" && cp "$CA/ca.crt" "$PKI/console/ca.crt" \
      && chmod 0644 "$PKI/console/console.crt" "$PKI/console/ca.crt" && put console-telemetry.key <"$CA/console/console.key" || return 1
  fi
}

prepare() {
  can_create || return 1
  mkdir -p "$DATA/telemetry" && chmod 0700 "$DATA/telemetry" && chown "$OWNER" "$DATA/telemetry" || return 1
  certs || { say "certificados da telemetria não emitidos"; return 1; }
  [ -s "$SEC/telemetry-pseudonym-key" ] || openssl rand -hex 32 | put telemetry-pseudonym-key || return 1
}

audit_key() { # a chave da trilha sai da própria imagem verificada: contêiner descartável, sem rede, só com uma pasta vazia
  [ -s "$SEC/telemetry-audit.key" ] && return 0
  img=${POSSESSIO_TELEMETRY_IMAGE:-}
  printf '%s' "$img" | grep -Eq '@sha256:[0-9a-f]{64}$' || { say "sem POSSESSIO_TELEMETRY_IMAGE por digest: chave da trilha não gerada"; return 1; }
  eng=docker; [ "${POSSESSIO_RUNTIME:-$(hv POSSESSIO_RUNTIME)}" = podman ] && eng=podman
  command -v "$eng" >/dev/null 2>&1 || { say "$eng ausente: chave da trilha não gerada"; return 1; }
  d=$(mktemp -d "$SEC/.telemetry-key.XXXXXX") || return 1
  rc=1
  if chown "$OWNER" "$d" && "$eng" run --rm --pull never --network none --read-only --cap-drop ALL \
      --security-opt no-new-privileges --user "$OWNER" -v "$d:/out" --entrypoint /possessio-telemetry "$img" \
      gen-audit-key -out /out/audit.key >"$d.pub" && [ -s "$d/audit.key" ] && grep -q 'BEGIN' "$d.pub"; then
    # A pública primeiro: sem ela não há como verificar a trilha que a chave assinar.
    mkdir -p "$CONF/telemetry" && cp "$d.pub" "$CONF/telemetry/audit.pub.pem" && chmod 0644 "$CONF/telemetry/audit.pub.pem" \
      && put telemetry-audit.key <"$d/audit.key" && rc=0
  fi
  rm -rf "$d" "$d.pub"
  [ "$rc" = 0 ] || say "a imagem da telemetria não gerou a chave da trilha"
  return "$rc"
}

name_or() { # name_or <valor> <padrão>: só nomes que cabem no JSON e no tenant
  if printf '%s' "$1" | grep -Eqx '[A-Za-z0-9][A-Za-z0-9._-]{0,63}'; then printf '%s' "$1"; else printf '%s' "$2"; fi
}

# history_input: telemetry.json gerado antes de a história do aparelho vir na instalação ganha a entrada dela (BK-DH18).
# Só o bloco que este script escreveu, byte a byte; arquivo editado pelo operador fica como está.
history_input() {
  l='    "tetragon": "/var/log/possessio-tetragon/tetragon.log"'
  grep -q '"history"' "$CONF/telemetry.json" && return 0
  grep -qx "$l" "$CONF/telemetry.json" || return 0
  t="$CONF/telemetry.json.tmp.$$"
  awk -v l="$l" '$0 == l { print l ","; print "    \"history\": \"/var/log/possessio-history/events.jsonl\""; next } { print }' "$CONF/telemetry.json" >"$t" \
    && chmod 0644 "$t" && mv -f "$t" "$CONF/telemetry.json"
}

config() { # telemetry.json: uma vez; depois é do operador
  [ -s "$CONF/telemetry.json" ] && { history_input; return; }
  host=$(name_or "$(uname -n 2>/dev/null)" possessio)
  tenant=$(name_or "${host%%.*}" possessio)
  kid=audit-1
  [ -s "$CONF/telemetry/audit.pub.pem" ] && kid="audit-$(openssl dgst -sha256 -r "$CONF/telemetry/audit.pub.pem" | cut -c1-12)"
  t="$CONF/telemetry.json.tmp.$$"
  cat >"$t" <<JSON || return 1
{
  "tenant": "$tenant",
  "host": "$host",
  "lab": false,
  "pseudonym_key_ref": "secret:telemetry-pseudonym-key",
  "audit": {
    "dir": "/var/lib/possessio-telemetry/audit",
    "id": "telemetry",
    "key_id": "$kid",
    "signing_key_ref": "secret:telemetry-audit-key",
    "retention_days": 400
  },
  "store": "/var/lib/possessio-telemetry/siem.json",
  "spool_dir": "/var/lib/possessio-telemetry/spool",
  "panel": {
    "listen": "0.0.0.0:9300",
    "cert_ref": "secret:telemetry-tls-cert",
    "key_ref": "secret:telemetry-tls-key",
    "client_ca_ref": "secret:telemetry-client-ca",
    "allowed_hosts": [],
    "delegating_clients": ["console"]
  },
  "inputs": {
    "gate_log": "/var/log/possessio-gate/decisions.log",
    "waf": "/var/log/possessio-waf/waf.log",
    "collector": "/var/log/possessio/collector.jsonl",
    "tetragon": "/var/log/possessio-tetragon/tetragon.log",
    "history": "/var/log/possessio-history/events.jsonl"
  }
}
JSON
  chmod 0644 "$t" && mv -f "$t" "$CONF/telemetry.json"
}

cmd=${1:-}
case "$cmd" in ensure|prepare|placeholders) ;; *) sed -n '5,12p' "$0" | sed 's/^# \{0,1\}//'; exit 2 ;; esac
[ "$(id -u)" = 0 ] || [ -n "${POSSESSIO_HOST_ROOT:-}" ] || fail "rode como root (sudo)"
umask 077
case "$cmd" in
  placeholders) placeholders || fail "não consegui criar os arquivos em $SEC" ;;
  prepare) prepare || exit 1; placeholders || fail "não consegui criar os arquivos em $SEC"; say "certificados, chave de pseudônimo e pastas prontos" ;;
  ensure)
    if [ -n "$(missing)" ]; then
      { prepare && audit_key && config; } || true
      m=$(missing); [ -z "$m" ] || fail "falta: $m"
      say "telemetria preparada; aponte o SIEM na console"
    fi
    config || fail "não consegui atualizar $CONF/telemetry.json"
    # Par que não casa (renovação cortada, chave restaurada de outra cópia, edição à mão): a pilha sobe sem a
    # telemetria e avisa, em vez de a console ou o painel recusarem subir.
    pair_ok "$SEC/telemetry-tls.crt" "$SEC/telemetry-tls.key" || fail "certificado e chave da telemetria não casam: $SEC/telemetry-tls.*"
    pair_ok "$PKI/console/console.crt" "$SEC/console-telemetry.key" || fail "certificado e chave da console não casam: $PKI/console/console.crt"
    placeholders || fail "não consegui criar os arquivos em $SEC" ;;
esac

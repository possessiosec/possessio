#!/bin/sh
# Copyright 2026 Under Protection
# SPDX-License-Identifier: AGPL-3.0-only
#
# Prepara os serviços da instalação padrão que alimentam telas da console e de que a proteção não depende. O start.sh
# chama a cada subida, depois de verificar e baixar as imagens. Só cria o que falta e nunca troca chave que já existe.
# (A telemetria, que veio antes, tem o telemetry-setup.sh.)
#
#   sudo service-setup.sh ensure history         # sai 0 só com o serviço pronto para subir
#   sudo service-setup.sh placeholders history   # só pastas e arquivos vazios, para a pilha subir sem ele; com
#                                                # POSSESSIO_HISTORY=off, apaga também o que só ela lia
#   sudo service-setup.sh ensure csp             # idem; na saída, como a borda trata a falta dele: o modo do filtro
#                                                # (open ou closed) e APP=open|closed de cada aplicação
#   sudo service-setup.sh placeholders ops       # pasta do status do possessio-ops, que a console monta (BK-OP55)
#   sudo service-setup.sh placeholders support   # pastas que a console monta para o suporte remoto (BK-RSUP19)
#
# history (S-0043, BK-DH21, BK-DH22): $SECRETS/history-keyring (chave dos pseudônimos) e $SECRETS/history-signing.key
# (ML-DSA-65 + Ed25519), gerados pela imagem verificada, sem rede; a pública fica em $CONF/history/signing.pub.pem, com o
# history.json; a trilha em $DATA/history e os eventos para o SIEM em $DATA/history-events.
# csp (S-0054, BK-CP55, BK-CP73): certificado do serviço pela CA interna em $PKI/csp e, pela imagem verificada, uma
# versão só de observação para cada aplicação do apps.env que a política em $DATA/csp-policy ainda não cobre.
# Com os segredos em /run (somem no reinício) não gera nada: diz o que falta, e quem opera entrega os arquivos.
set -eu
CONF=${POSSESSIO_CONFIG_DIR:-/etc/possessio}
HERE=$(cd "$(dirname "$0")" && pwd)
HOST_ENV=${POSSESSIO_HOST_ENV:-$CONF/host.env}
OWNER=${POSSESSIO_TELEMETRY_OWNER:-65532:65532}

say() { echo "service-setup: $*" >&2; }
fail() { say "$1"; exit 1; }
hv() { [ -f "$HOST_ENV" ] && sed -n "s/^$1=//p" "$HOST_ENV" | tail -1 || true; }
SEC=${POSSESSIO_SECRETS_DIR:-$(hv POSSESSIO_SECRETS_DIR)}; SEC=${SEC:-/run/possessio-secrets}
DATA=${POSSESSIO_DATA_DIR:-$(hv POSSESSIO_DATA_DIR)}; DATA=${DATA:-/srv/possessio}
PKI=${POSSESSIO_PKI_DIR:-$(hv POSSESSIO_PKI_DIR)}; PKI=${PKI:-$CONF/pki}

# put <arquivo de segredo> (conteúdo na entrada padrão): troca atômica, 0400, dono do contêiner
put() {
  t=$(mktemp "$SEC/.setup.XXXXXX") || return 1
  if cat >"$t" && chmod 0400 "$t" && chown "$OWNER" "$t" && mv -f "$t" "$SEC/$1"; then return 0; fi
  rm -f "$t"; return 1
}

# own_dir <pasta em $DATA>: cria com o dono do contêiner. A que já existe fica como está: root não muda dono nem escreve
# dentro da pasta de outro dono, onde um link plantado o levaria para fora.
own_dir() {
  [ -d "$DATA/$1" ] && return 0
  mkdir -p "$DATA" && mkdir "$DATA/$1" && chmod 0700 "$DATA/$1" && chown "$OWNER" "$DATA/$1"
}

empties() { # empties <segredo>...: o Compose não cria o contêiner sem o arquivo; vazio conta como ausente
  mkdir -p "$SEC" || return 1
  for f in "$@"; do [ -e "$SEC/$f" ] || put "$f" </dev/null || return 1; done
}

persistent() {
  case "$SEC" in /run/*|/var/run/*) say "segredos em $SEC somem no reinício: entregue os arquivos de $1 pelo Vault Agent"; return 1 ;; esac
}

# from_image <VAR da imagem> <pasta de saída> <programa> [args]: contêiner descartável da imagem verificada, sem rede,
# que só enxerga uma pasta vazia (/out).
from_image() {
  v=$1 d=$2 p=$3 img=""; shift 3
  eval "img=\${$v:-}"
  printf '%s' "$img" | grep -Eq '@sha256:[0-9a-f]{64}$' || { say "sem $v por digest"; return 1; }
  eng=docker; [ "${POSSESSIO_RUNTIME:-$(hv POSSESSIO_RUNTIME)}" = podman ] && eng=podman
  command -v "$eng" >/dev/null 2>&1 || { say "$eng ausente"; return 1; }
  "$eng" run --rm --pull never --network none --read-only --cap-drop ALL --security-opt no-new-privileges \
    --user "$OWNER" -v "$d:/out" --entrypoint "$p" "$img" "$@"
}

# ---------------------------------------------------------------- history
H=$CONF/history
history_missing() {
  for f in "$SEC/history-keyring" "$SEC/history-signing.key" "$H/signing.pub.pem" "$H/history.json"; do [ -s "$f" ] || printf '%s ' "$f"; done
}

history_placeholders() {
  mkdir -p "$H" && chmod 0755 "$H" || return 1
  if [ ! -d "$DATA/history" ]; then # requests/ nasce antes de a pasta mudar de dono; a console só escreve nela
    # Trilha nova (instalação, chave nova ou pasta tirada do caminho pelo operador): a testemunha da console é da que
    # saiu (BK-DH24). O contêiner da história não apaga a pasta montada dele, então só o host chega aqui.
    rm -f "$DATA/console/history-witness.json" || return 1
    mkdir -p "$DATA/history/requests" && chmod 0700 "$DATA/history" "$DATA/history/requests" \
      && chown "$OWNER" "$DATA/history/requests" && chown "$OWNER" "$DATA/history" || return 1
  elif [ ! -h "$DATA/history" ] && [ ! -e "$DATA/history/requests" ] && [ ! -h "$DATA/history/requests" ]; then
    # Pasta de antes sem requests/: o Compose a criaria como root e a console não escreveria nela. Dentro da pasta de
    # outro dono, nada que siga link: mkdir já com o modo, e o dono trocado com -h.
    mkdir -m 0700 "$DATA/history/requests" && chown -h "$OWNER" "$DATA/history/requests" || return 1
  fi
  own_dir history-events && own_dir edge-log && empties history-keyring history-signing.key
}

# history_off: desligada, nada mais apaga o que só a história lia. Some o feed do gate com o giro guardado (o gate sobe
# sem ele) e, da trilha, os segmentos parados há mais de um dia, do mais antigo para o mais novo, parando no primeiro
# recente: o começo que falta a história registra com retenção assinada quando volta. rm não segue link.
history_off() {
  rm -f "$DATA/gate-log/history-feed.log" "$DATA"/gate-log/history-feed.log.2* || return 1
  pruned=0
  for f in "$DATA"/history/trail/history-[0-9][0-9][0-9][0-9][0-9][0-9].log; do
    [ -f "$f" ] && [ ! -h "$f" ] && [ -n "$(find "$f" -prune -mtime +0)" ] || break
    rm -f "$f" || return 1
    pruned=1
  done
  # Esta poda tirou o último segmento: a próxima trilha nasce nova, e a âncora e a testemunha da que saiu a acusariam de
  # cortada (BK-DH23, BK-DH24). Trilha que já sumiu sem esta poda (apagada por quem escreve nela) não as leva junto.
  [ "$pruned" = 1 ] || return 0
  for f in "$DATA"/history/trail/history-*.log; do
    [ -e "$f" ] || [ -h "$f" ] || rm -f "$DATA/history/anchor.json" "$DATA/console/history-witness.json" || return 1
    break
  done
}

history_keys() {
  persistent "a história do aparelho" || return 1
  d=$(mktemp -d "$SEC/.history-key.XXXXXX") || return 1
  rc=0
  chown "$OWNER" "$d" || rc=1
  if [ "$rc" = 0 ] && [ ! -s "$SEC/history-keyring" ]; then
    { from_image POSSESSIO_TELEMETRY_IMAGE "$d" /possessio-history keygen -keyring /out/keyring -id "k$(date -u +%Y%m%d)" \
      && [ -s "$d/keyring" ] && put history-keyring <"$d/keyring"; } || rc=1
  fi
  if [ "$rc" = 0 ] && { [ ! -s "$SEC/history-signing.key" ] || [ ! -s "$H/signing.pub.pem" ]; }; then history_sign "$d" || rc=1; fi
  rm -rf "$d"
  [ "$rc" = 0 ] || say "chaves da história do aparelho não geradas"
  return "$rc"
}

history_sign() { # par de assinatura novo, em $1
  from_image POSSESSIO_TELEMETRY_IMAGE "$1" /possessio-history signkey -out /out/key && [ -s "$1/key" ] && grep -q BEGIN "$1/key.pub" || return 1
  # Chave nova não confere a trilha antiga, e a história recusaria subir: a antiga sai do caminho inteira, com os
  # pacotes, para a pasta datada ao lado.
  if [ -d "$DATA/history/trail" ]; then
    old="$DATA/history.$(date -u +%Y%m%dT%H%M%SZ)"
    mv "$DATA/history" "$old" || return 1
    say "trilha assinada com a chave anterior guardada em $old"
    history_placeholders || return 1
  fi
  # A pública primeiro: sem ela não há como verificar a trilha que a chave assinar.
  cat "$1/key.pub" >"$H/signing.pub.pem" && chmod 0644 "$H/signing.pub.pem" && put history-signing.key <"$1/key" && new_key=1
}

history_config() { # history.json: uma vez; depois é do operador, menos o id da chave, que acompanha a pública
  kid="hist-$(openssl dgst -sha256 -r "$H/signing.pub.pem" | cut -c1-12)"
  if [ -s "$H/history.json" ]; then
    grep -q "\"signing_key_id\": *\"$kid\"" "$H/history.json" && return 0
    [ -n "$new_key" ] || return 0
    t="$H/history.json.tmp.$$"
    sed "s/\"signing_key_id\": *\"[^\"]*\"/\"signing_key_id\": \"$kid\"/" "$H/history.json" >"$t" && chmod 0644 "$t" && mv -f "$t" "$H/history.json"
    return
  fi
  t="$H/history.json.tmp.$$"
  # Tetos para os 128 MiB do contêiner e da console, que relê a trilha inteira: 32 MiB são perto de 45 mil pedidos.
  # Passado o teto, sai antes da hora o mais antigo, e o SIEM recebe history.capacity (BK-DH09).
  cat >"$t" <<JSON || return 1
{
  "dir": "/var/lib/possessio-history",
  "keyring": "/run/secrets/history-keyring",
  "signing_key": "/run/secrets/history-signing-key",
  "signing_key_id": "$kid",
  "events": "/var/log/possessio-history/events.jsonl",
  "inputs": {
    "decision_log": "/var/log/possessio-gate/decisions.log",
    "gate_feed": "/var/log/possessio-gate/history-feed.log",
    "waf": "/var/log/possessio-waf/waf.log",
    "access": "/var/log/possessio-edge/access.log",
    "collector": "/var/log/possessio/collector.jsonl"
  },
  "max_memory_entries": 20000,
  "max_disk_bytes": 33554432
}
JSON
  chmod 0644 "$t" && mv -f "$t" "$H/history.json"
}

history_ensure() {
  history_placeholders || fail "não consegui criar as pastas da história do aparelho"
  [ -z "$(history_missing)" ] && return 0
  new_key=
  { history_keys && history_config; } || true
  m=$(history_missing); [ -z "$m" ] || fail "história do aparelho, falta: $m"
  say "história do aparelho preparada"
}

# ---------------------------------------------------------------- suporte remoto
# A pasta do soquete é do root, e a conta da console só entra nela; quem cria o soquete é a ponte, se for instalada.
support_placeholders() {
  r=${POSSESSIO_RUN_DIR:-/run/possessio} p=$(cd "$(dirname "$0")/../.." && pwd)/remote-support
  [ -d "$r" ] || { mkdir -p "$r" && chmod 0750 "$r" && chgrp "${OWNER#*:}" "$r"; } || return 1
  [ -d "$p" ] || { mkdir "$p" && chmod 0755 "$p"; } # a console (65532) lê a pasta
}

# ---------------------------------------------------------------- operação
# Do root, que é quem escreve o status; a conta da console só lê, pelo grupo.
ops_placeholders() {
  [ -d "$DATA/ops" ] && return 0
  mkdir -p "$DATA/ops" && chmod 0750 "$DATA/ops" && chgrp "${OWNER#*:}" "$DATA/ops"
}

# ---------------------------------------------------------------- csp
csp_placeholders() { own_dir csp-policy && own_dir csp-log && own_dir csp-state && mkdir -p "$PKI/csp"; }

csp_cert() { # par do serviço na mesma forma do WAF: pasta do root, chave lida pelo grupo do contêiner
  if [ ! -s "$PKI/csp/csp.crt" ] || [ ! -s "$PKI/csp/csp.key" ] || [ ! -s "$PKI/csp/ca.crt" ]; then
    [ -s "$CONF/ca/ca.key" ] && [ -s "$CONF/ca/ca.crt" ] || { say "sem a CA interna do instalador em $CONF/ca: entregue $PKI/csp/csp.crt, csp.key e ca.crt"; return 1; }
    [ -s "$CONF/ca/csp/csp.crt" ] || POSSESSIO_CERT_DAYS=365 bash "$HERE/../hardening/mtls/lab-ca.sh" "$CONF/ca" csp >/dev/null || return 1
    g=${POSSESSIO_TELEMETRY_OWNER:-0:65532}
    chown "$g" "$PKI/csp" && chmod 0750 "$PKI/csp" || return 1
    for f in csp.key csp.crt ca.crt; do rm -f "$PKI/csp/$f"; done
    cp "$CONF/ca/csp/csp.crt" "$CONF/ca/ca.crt" "$PKI/csp/" && chmod 0644 "$PKI/csp/csp.crt" "$PKI/csp/ca.crt" \
      && cp "$CONF/ca/csp/csp.key" "$PKI/csp/csp.key" && chown "$g" "$PKI/csp/csp.key" && chmod 0440 "$PKI/csp/csp.key" || return 1
  fi
  a=$(openssl x509 -in "$PKI/csp/csp.crt" -noout -pubkey 2>/dev/null) && [ "$a" = "$(openssl pkey -in "$PKI/csp/csp.key" -pubout 2>/dev/null)" ] \
    || { say "certificado e chave não casam: $PKI/csp"; return 1; }
}

csp_ensure() {
  csp_placeholders || fail "não consegui criar as pastas da CSP"
  csp_cert || fail "certificado da CSP não preparado"
  av() { sed -n "s/^POSSESSIO_APP_$1=//p" "$CONF/apps.env" 2>/dev/null | tail -1; }
  set --
  n=1
  while [ "$n" -le 9 ]; do
    id=$(av "${n}_NAME") h=$(av "${n}_HOST"); n=$((n + 1))
    printf '%s %s\n' "$id" "$h" | grep -Eqx '[a-z][a-z0-9-]* [A-Za-z0-9.-]+' && set -- "$@" -app "$id=$h,$h:8443"
  done
  [ $# -gt 0 ] || fail "nenhuma aplicação em $CONF/apps.env"
  from_image POSSESSIO_TELEMETRY_IMAGE "$DATA/csp-policy" /possessio-csp seed -dir /out "$@" >&2 || fail "política da CSP não preparada em $DATA/csp-policy"
  # Como a borda trata a falta do serviço, pela própria imagem (BK-CP73): closed onde alguma rota barra (política em
  # enforce, scripts em enforce, ou em monitor com a lista da central), open no resto; uma palavra por aplicação.
  if ! e=$(from_image POSSESSIO_TELEMETRY_IMAGE "$DATA/csp-policy" /possessio-csp edge -dir /out); then
    fail "sem versão em vigor em $DATA/csp-policy"
  fi
  if ! printf '%s\n' "$e" | grep -Eqx '(open|closed)( [a-z0-9][a-z0-9._-]*=(open|closed))*'; then
    fail "modo da borda ilegível: $e"
  fi
  echo "$e"
}

cmd=${1:-} svc=${2:-}
case "$cmd:$svc" in
  ensure:history|placeholders:history|placeholders:support|placeholders:ops|ensure:csp|placeholders:csp) ;;
  *) sed -n '5,14p' "$0" | sed 's/^# \{0,1\}//'; exit 2 ;;
esac
[ "$(id -u)" = 0 ] || [ -n "${POSSESSIO_HOST_ROOT:-}" ] || fail "rode como root (sudo)"
umask 077
case "$cmd" in
  ensure) "${svc}_ensure" ;;
  placeholders) "${svc}_placeholders" || fail "não consegui criar os arquivos de $svc" ;;
esac
if [ "$cmd:$svc" = placeholders:history ] && [ "${POSSESSIO_HISTORY:-$(hv POSSESSIO_HISTORY)}" = off ]; then
  history_off || fail "não consegui apagar o que a história do aparelho desligada deixou"
fi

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
#   sudo service-setup.sh ensure egress          # idem (S-0038, só com POSSESSIO_EGRESS=on); na saída, APP=open|closed
#   sudo service-setup.sh placeholders ops       # pasta do status do possessio-ops, que a console monta (BK-OP55)
#   sudo service-setup.sh placeholders support   # pastas que a console monta para o suporte remoto (BK-RSUP19)
#   sudo service-setup.sh ensure sync            # sync do plano de controle ligado (BK-CO39): pastas, cópia do pacote
#                                                # aplicado e confiança pública da console; sai 0 só com tudo refeito
#   service-setup.sh copy sync                   # só a cópia do pacote (unidade possessio-sync-bundle, usuário 65532)
#   sudo service-setup.sh ensure positive        # modelo positivo ligado (BK-PM29): pasta do modelo e chave HMAC; na
#                                                # saída, o caminho da chave
#   service-setup.sh key positive                # só o caminho da chave em uso, sem criar nada (positive-promote.sh)
#
# history (S-0043, BK-DH21, BK-DH22): $SECRETS/history-keyring (chave dos pseudônimos) e $SECRETS/history-signing.key
# (ML-DSA-65 + Ed25519), gerados pela imagem verificada, sem rede; a pública fica em $CONF/history/signing.pub.pem, com o
# history.json; a trilha em $DATA/history e os eventos para o SIEM em $DATA/history-events.
# csp (S-0054, BK-CP55, BK-CP73): certificado do serviço pela CA interna em $PKI/csp e, pela imagem verificada, uma
# versão só de observação para cada aplicação do apps.env que a política em $DATA/csp-policy ainda não cobre.
# sync (BK-CO39): $DATA/sync-state é o stateDir do gate (só dele); $DATA/sync-bundle só tem a cópia do bundle.json, que
# a console monta só leitura; $CONF/sync-trust/trust.json sai de possessio-gate sync-trust, pela imagem do gate.
# positive (spec/suite/positive-model.md BK-PM29): $DATA/positive (modelo e estado, que o WAF lê) e a chave HMAC da
# instalação (BK-PM3, BK-PM13). A chave nasce uma vez e nunca é trocada, porque trocar zera o aprendizado.
# Com os segredos em /run (somem no reinício) não gera nada: diz o que falta, e quem opera entrega os arquivos. A única
# exceção é a chave do modelo positivo, que não tem para onde ir no Vault: vai para $CONF/secrets, a pasta persistente
# dos segredos do instalador (vault-local.sh), em vez de sumir no reinício e zerar o aprendizado.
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

# ---------------------------------------------------------------- sync
# Pastas do contêiner (65532): o gate grava o estado, e a console lê a cópia. Compose criaria as duas como root.
sync_placeholders() { own_dir sync-state && own_dir sync-bundle; }

# sync_copy: só o bundle.json que o gate aplicou vai para a pasta que a console monta, por arquivo temporário e rename
# na mesma pasta (a console vê o pacote anterior ou o novo, nunca a metade). O stateDir é escrito pelo gate: dd abre sem
# seguir link (nofollow) e sem esperar em FIFO (nonblock), e lê no máximo um pouco mais que MaxBundleBytes (1 MiB, o
# maior pacote que o gate grava); link, pasta ou arquivo maior não passa, e a cópia anterior fica.
sync_copy() {
  src=$DATA/sync-state/bundle.json dst=$DATA/sync-bundle
  [ -e "$src" ] || [ -h "$src" ] || return 0 # nenhum pacote aplicado ainda: a tela diz que não há
  t=$(mktemp "$dst/.bundle.XXXXXX") || return 1
  if [ -f "$src" ] && [ ! -h "$src" ] && dd if="$src" of="$t" iflag=nofollow,nonblock bs=65536 count=17 2>/dev/null && [ "$(wc -c <"$t")" -le 1048576 ] \
    && chmod 0644 "$t" && mv -f "$t" "$dst/bundle.json"; then return 0; fi
  rm -f "$t"; say "pacote aplicado ilegível em $src (link, pasta ou maior que 1 MiB): a console fica com a cópia anterior"
  return 1
}

# sync_trust: possessio-gate sync-trust pela imagem do gate verificada, contêiner descartável sem rede, que lê a pasta
# do sync só leitura (configuração e certificado; a chave não é lida) e só escreve numa pasta vazia. O arquivo passa
# para a pasta da console por cópia do root e rename, 0644, e nunca com membro "d" (chave privada de JWK).
sync_trust() {
  img=${POSSESSIO_GATE_IMAGE:-}
  printf '%s' "$img" | grep -Eq '@sha256:[0-9a-f]{64}$' || { say "sem POSSESSIO_GATE_IMAGE por digest"; return 1; }
  eng=docker; [ "${POSSESSIO_RUNTIME:-$(hv POSSESSIO_RUNTIME)}" = podman ] && eng=podman
  command -v "$eng" >/dev/null 2>&1 || { say "$eng ausente"; return 1; }
  out=$CONF/sync-trust
  [ -d "$out" ] || { mkdir -p "$out" && chmod 0755 "$out"; } || return 1
  d=$(mktemp -d "$CONF/.sync-trust.XXXXXX") || return 1
  rc=1
  if chown "$OWNER" "$d" && "$eng" run --rm --pull never --network none --read-only --cap-drop ALL \
      --security-opt no-new-privileges --user "$OWNER" -v "$CONF/sync:/etc/possessio/sync:ro" -v "$d:/out" \
      --entrypoint /possessio-gate "$img" sync-trust -config /etc/possessio/sync/sync.json -out /out/trust.json >&2 \
    && [ -f "$d/trust.json" ] && [ ! -h "$d/trust.json" ] && [ -s "$d/trust.json" ] \
    && ! grep -q '"d"[[:space:]]*:' "$d/trust.json"; then
    t=$(mktemp "$out/.trust.XXXXXX") && cat "$d/trust.json" >"$t" && chmod 0644 "$t" && mv -f "$t" "$out/trust.json" && rc=0
    [ "$rc" = 0 ] || rm -f "$t"
  fi
  rm -rf "$d"
  [ "$rc" = 0 ] || say "possessio-gate sync-trust falhou: a console fica com a confiança anterior, ou sem ela (no_trust)"
  return "$rc"
}

sync_ensure() {
  sync_placeholders || fail "não consegui criar as pastas do sync"
  sync_copy || true # a cópia anterior fica; a unidade possessio-sync-bundle tenta de novo na próxima troca
  sync_trust || fail "confiança pública da console não refeita"
}

# ---------------------------------------------------------------- modelo positivo
# A pasta é do root e o WAF (65532) só lê, pelo grupo: só o positive-promote.sh escreve modelo e estado.
positive_placeholders() {
  [ -d "$DATA/positive" ] && return 0
  mkdir -p "$DATA/positive" && chmod 0750 "$DATA/positive" && chgrp "${OWNER#*:}" "$DATA/positive"
}

# positive_key: o caminho da chave em uso. A que o operador entregou nos segredos vale, mesmo em /run (o Vault Agent a
# entrega de novo a cada subida); sem ela, a dos segredos persistentes, que é onde positive_ensure gera.
positive_key() {
  if [ -s "$SEC/positive-key" ]; then echo "$SEC/positive-key"; return; fi
  case "$SEC" in /run/*|/var/run/*) echo "$CONF/secrets/positive-key" ;; *) echo "$SEC/positive-key" ;; esac
}

positive_ensure() {
  positive_placeholders || fail "não consegui criar $DATA/positive"
  k=$(positive_key) kd=$(dirname "$(positive_key)")
  if [ ! -s "$k" ]; then
    [ -d "$kd" ] || { mkdir -p "$kd" && chmod 0700 "$kd"; } || fail "não consegui criar $kd"
    t=$(mktemp "$kd/.positive-key.XXXXXX") || fail "não consegui criar a chave do modelo positivo em $kd"
    # 32 bytes do gerador do sistema em hex: 256 bits, um arquivo de texto de 64 bytes (o mínimo do WAF é 32).
    if openssl rand -hex 32 | tr -d '\n' >"$t" && [ "$(wc -c <"$t")" -eq 64 ] && chmod 0400 "$t" && chown "$OWNER" "$t" && mv -f "$t" "$k"; then
      say "chave do modelo positivo criada em $k"
    else rm -f "$t"; fail "chave do modelo positivo não gerada em $k"; fi
  fi
  n=$(wc -c <"$k" | tr -d ' ')
  [ "$n" -ge 32 ] || fail "chave do modelo positivo em $k com $n bytes (o WAF exige 32): uma chave que existe não é trocada; entregue outra só junto com um aprendizado novo"
  echo "$k"
}

# ---------------------------------------------------------------- csp
csp_placeholders() { own_dir csp-policy && own_dir csp-log && own_dir csp-state && mkdir -p "$PKI/csp"; }

edge_cert() { # edge_cert csp|egress: par do serviço na mesma forma do WAF: pasta do root, chave lida pelo grupo do contêiner
  c=$1
  if [ ! -s "$PKI/$c/$c.crt" ] || [ ! -s "$PKI/$c/$c.key" ] || [ ! -s "$PKI/$c/ca.crt" ]; then
    [ -s "$CONF/ca/ca.key" ] && [ -s "$CONF/ca/ca.crt" ] || { say "sem a CA interna do instalador em $CONF/ca: entregue $PKI/$c/$c.crt, $c.key e ca.crt"; return 1; }
    [ -s "$CONF/ca/$c/$c.crt" ] || POSSESSIO_CERT_DAYS=365 bash "$HERE/../hardening/mtls/lab-ca.sh" "$CONF/ca" "$c" >/dev/null || return 1
    g=${POSSESSIO_TELEMETRY_OWNER:-0:65532}
    chown "$g" "$PKI/$c" && chmod 0750 "$PKI/$c" || return 1
    for f in "$c.key" "$c.crt" ca.crt; do rm -f "${PKI:?}/${c:?}/$f"; done
    cp "$CONF/ca/$c/$c.crt" "$CONF/ca/ca.crt" "$PKI/$c/" && chmod 0644 "$PKI/$c/$c.crt" "$PKI/$c/ca.crt" \
      && cp "$CONF/ca/$c/$c.key" "$PKI/$c/$c.key" && chown "$g" "$PKI/$c/$c.key" && chmod 0440 "$PKI/$c/$c.key" || return 1
  fi
  a=$(openssl x509 -in "$PKI/$c/$c.crt" -noout -pubkey 2>/dev/null) && [ "$a" = "$(openssl pkey -in "$PKI/$c/$c.key" -pubout 2>/dev/null)" ] \
    || { say "certificado e chave não casam: $PKI/$c"; return 1; }
}

csp_ensure() {
  csp_placeholders || fail "não consegui criar as pastas da CSP"
  edge_cert csp || fail "certificado da CSP não preparado"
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

# ---------------------------------------------------------------- guarda de saída
egress_placeholders() {
  own_dir egress-log && own_dir egress-state && mkdir -p "$PKI/egress" || return 1
  [ -d "$CONF/egress" ] || { mkdir -p "$CONF/egress" && chmod 0750 "$CONF/egress" && chgrp "${OWNER#*:}" "$CONF/egress"; }
}

# Chave que cifra quem entrou pelo login da aplicação (BK-QC19): criada uma vez, fora da pasta de dados, 0600 do
# usuário do contêiner (o serviço recusa chave que outro lê). Uma entregue pelo operador fica, com o dono e o modo
# acertados.
egress_key() {
  k="$CONF/egress/state.key"
  if [ ! -s "$k" ]; then
    t="$CONF/egress/.state.key.$$"
    { openssl rand -hex 32 >"$t" && [ "$(wc -c <"$t")" -ge 64 ] && mv -f "$t" "$k"; } || { rm -f "$t"; return 1; }
  fi
  chown "$OWNER" "$k" && chmod 0600 "$k"
}

# Na saída, APP=open|closed de cada aplicação com guarda: closed (sem o serviço, 503) só onde alguma relação bloqueia.
egress_ensure() {
  egress_placeholders || fail "não consegui criar as pastas da guarda de saída"
  egress_key || say "chave da guarda de saída não criada: depois de um reinício, quem entrou pelo login da aplicação fica sem identificação até entrar de novo"
  edge_cert egress || fail "certificado da guarda de saída não preparado"
  out=""
  for f in "$CONF"/egress/*/egress.json; do
    [ -f "$f" ] || continue
    d=${f%/egress.json} id=${f%/egress.json}; id=${id##*/}
    printf '%s\n' "$id" | grep -Eqx '[a-z][a-z0-9-]{0,30}' || continue
    n=$(sed -n "s/^POSSESSIO_APP_\([0-9]\)_NAME=$id\$/\1/p" "$CONF/apps.env" 2>/dev/null | head -1) h=""
    [ -z "$n" ] || h=$(sed -n "s/^POSSESSIO_APP_${n}_HOST=//p" "$CONF/apps.env" | tail -1)
    printf '%s\n' "$h" | grep -Eqx '[A-Za-z0-9.-]+' || { say "$id tem guarda de saída e não está no apps.env: fica de fora"; continue; }
    # O endereço mudou no apps.env: sem isto o serviço não acharia a aplicação, e as respostas passariam sem leitura.
    if ! grep -Fq "\"origin\": \"https://$h\"" "$f"; then
      t="$d/.new.$$"
      { sed "s|\"origin\": \"[^\"]*\"|\"origin\": \"https://$h\"|" "$f" >"$t" && chgrp "${OWNER#*:}" "$t" && chmod 0440 "$t" && mv -f "$t" "$f"; } \
        || fail "não consegui trocar o endereço de $id na guarda de saída"
      say "guarda de saída de $id agora em $h"
    fi
    m=open; grep -qs '"enforce"' "$d/mode.json" && m=closed
    out="$out${out:+ }$id=$m"
  done
  echo "$out"
}

cmd=${1:-} svc=${2:-}
case "$cmd:$svc" in
  ensure:history|placeholders:history|placeholders:support|placeholders:ops|ensure:csp|placeholders:csp|ensure:sync|placeholders:sync|copy:sync|ensure:egress|placeholders:egress) ;;
  ensure:positive|placeholders:positive|key:positive) ;;
  *) sed -n '5,22p' "$0" | sed 's/^# \{0,1\}//'; exit 2 ;;
esac
umask 077
# A cópia do pacote roda como o usuário do contêiner (unidade possessio-sync-bundle): não precisa de root, e sem ele
# um link plantado no stateDir não alcança nada que o 65532 não leia.
if [ "$cmd" = copy ]; then sync_copy; exit; fi
if [ "$cmd" = key ]; then positive_key; exit; fi
[ "$(id -u)" = 0 ] || [ -n "${POSSESSIO_HOST_ROOT:-}" ] || fail "rode como root (sudo)"
case "$cmd" in
  ensure) "${svc}_ensure" ;;
  placeholders) "${svc}_placeholders" || fail "não consegui criar os arquivos de $svc" ;;
esac
if [ "$cmd:$svc" = placeholders:history ] && [ "${POSSESSIO_HISTORY:-$(hv POSSESSIO_HISTORY)}" = off ]; then
  history_off || fail "não consegui apagar o que a história do aparelho desligada deixou"
fi

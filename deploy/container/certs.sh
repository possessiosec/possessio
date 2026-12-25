#!/bin/sh
# Copyright 2026 Under Protection
# SPDX-License-Identifier: AGPL-3.0-only
#
# Certificados internos da pilha (BK-CR01..CR07): renova, aplica nos serviços e troca a CA interna.
#
#   sudo certs.sh renew                          # renova o que tem menos de 30 dias e aplica (timer diário)
#   sudo certs.sh renew --files                  # só os arquivos; o apply fica para depois (start.sh)
#   sudo certs.sh apply                          # recarrega ou reinicia os serviços com renovação pendente
#   certs.sh check                               # validade da CA e dos certificados; 0 em dia, 3 com aviso
#   sudo certs.sh list                           # nome e validade de cada certificado, para a tela PKI da console
#   sudo certs.sh rotate-ca --yes [--drop-old]   # CA nova, com chave nova, e todos os certificados reemitidos
#
# A chave de cada serviço nunca muda: só o certificado é assinado de novo, com o mesmo nome, por 365 dias. Por isso o pin
# do coletor, que os sensores conferem, continua valendo, e certificado velho e novo se aceitam até o último reinício.
# A CA a menos de 30 dias do fim é assinada de novo com a mesma chave, por 10 anos: sem isso a pilha pararia.
# rotate-ca troca a chave da CA. Só o coletor segue aceitando a CA antiga, por causa de sensores com certificado de cliente
# emitido por ela à mão; --drop-old tira isso (use quando a chave da CA vazou).
# Só mexe no que a CA interna do instalador ($CONF/ca) emitiu; certificado de fora (SPIRE, borda pública) só gera aviso.
set -eu
CONF=${POSSESSIO_CONFIG_DIR:-/etc/possessio}
HOST_ENV=${POSSESSIO_HOST_ENV:-$CONF/host.env}
HERE=$(cd "$(dirname "$0")" && pwd)
say() { echo "certs: $*" >&2; }
fail() { say "$1"; exit "${2:-1}"; }
hv() { [ -f "$HOST_ENV" ] && sed -n "s/^$1=//p" "$HOST_ENV" | tail -1 || true; }
PKI=${POSSESSIO_PKI_DIR:-$(hv POSSESSIO_PKI_DIR)}; PKI=${PKI:-$CONF/pki}
SEC=${POSSESSIO_SECRETS_DIR:-$(hv POSSESSIO_SECRETS_DIR)}; SEC=${SEC:-/run/possessio-secrets}
DATA=${POSSESSIO_DATA_DIR:-$(hv POSSESSIO_DATA_DIR)}; DATA=${DATA:-/srv/possessio}
CA=$CONF/ca
PENDING=$CA/.apply
JOURNAL=$CA/.rotating # troca da CA em curso: aponta para a cópia de segurança, até a troca valer em todos os serviços
RENEW_DAYS=30 WARN_DAYS=90 LEAF_DAYS=365 CA_DAYS=3650 ENROLL_DAYS=1825
WAIT=${POSSESSIO_CERTS_WAIT:-90}

# serviço | certificado instalado | chave (só para conferir o par quando o certificado está ilegível)
leaves() {
  for s in envoy waf csp egress; do echo "$s|$PKI/$s/$s.crt|$PKI/$s/$s.key"; done
  for s in gate redis collector postgres keycloak; do echo "$s|$PKI/$s/$s.crt|$SEC/$s-tls.key"; done
  echo "console|$PKI/console/console.crt|$SEC/console-telemetry.key"
  echo "telemetry|$SEC/telemetry-tls.crt|$SEC/telemetry-tls.key"
  # possessio-enroll (compose.devices.yaml): só existe com a matrícula de aparelhos ligada (devices.sh ensure)
  echo "enroll|$PKI/enroll/enroll.crt|$SEC/enroll-tls.key"
  echo "vault|$DATA/vault/vault.crt|$DATA/vault/vault.key"
}
# serviço | cópia da CA que ele confere (device-ca.crt só enquanto a CA interna ocupa o lugar da CA de aparelhos)
ca_copies() {
  for s in envoy waf csp egress gate redis collector postgres keycloak console enroll; do echo "$s|$PKI/$s/ca.crt"; done
  echo "envoy|$PKI/envoy/device-ca.crt"
  echo "telemetry|$SEC/telemetry-client-ca.crt"
  echo "vault|$DATA/vault/ca.crt"
}

readable() { openssl x509 -in "$1" -noout >/dev/null 2>&1; }
due() { ! openssl x509 -in "$1" -noout -checkend $(($2 * 86400)) >/dev/null 2>&1; } # ilegível conta como vencendo
pub() { openssl x509 -in "$1" -noout -pubkey 2>/dev/null; }
same_key() { p=$(pub "$1") && [ -n "$p" ] && [ "$p" = "$(pub "$2")" ]; }
until_() { openssl x509 -in "$1" -noout -enddate | cut -d= -f2; }
issued_by() { openssl verify -no_check_time -CAfile "$1" "$2" >/dev/null 2>&1; }
serial() { echo "0x$(openssl rand -hex 16)"; }

# replace <origem> <destino>: mesmo dono e modo. Numa pasta montada, troca atômica; em $SEC o contêiner monta o arquivo,
# então o conteúdo muda no mesmo inode. Antes, uma cópia ao lado (.x) prova que o disco cabe a chave: sem espaço, a
# escrita no mesmo inode deixaria o segredo cortado.
replace() {
  m=$(stat -c %a "$2" 2>/dev/null || stat -f %Lp "$2") || return 1
  case "$2" in
    "$SEC"/*) if ! { rm -f "$2.x" && cat "$1" >"$2.x" && rm -f "$2.x" && chmod 0600 "$2" && cat "$1" >"$2" && chmod "$m" "$2"; }; then
        rm -f "$2.x"; return 1
      fi ;;
    *) rm -f "$2.new" && cp -p "$2" "$2.new" && chmod u+w "$2.new" && cat "$1" >"$2.new" && chmod "$m" "$2.new" && mv -f "$2.new" "$2" ;;
  esac
}
mark() { echo "$1 $(date -u +%Y-%m-%dT%H:%M:%S)" >>"$PENDING"; }
swap() { mark "$1" && replace "$2" "$3" && mark "$1"; } # marca antes (queda no meio) e depois (hora certa)

paired() { k=$(openssl pkey -in "$2" -pubout 2>/dev/null) && [ -n "$k" ] && [ "$(pub "$1")" = "$k" ]; } # paired <crt> <chave>
# sign <certificado de base> <crt da CA> <chave da CA> <saída> [chave pública]: mesmo nome, mesmos usos e a mesma chave (ou a
# pública dada, para o certificado que não casa com a chave instalada); extensões refeitas,
# porque o identificador da CA antiga copiado impediria a verificação depois de uma troca de CA.
sign() {
  text=$(openssl x509 -in "$1" -noout -text) || return 1
  san=$(printf '%s\n' "$text" | sed -n '/Subject Alternative Name/{n;s/^ *//;s/IP Address:/IP:/g;s/, */,/g;p;}')
  [ -n "$san" ] || return 1
  eku=serverAuth; case "$text" in *"Client Authentication"*) eku=serverAuth,clientAuth ;; esac
  printf 'subjectAltName=%s\nextendedKeyUsage=%s\nkeyUsage=critical,digitalSignature\nbasicConstraints=critical,CA:FALSE\n' "$san" "$eku" >"$4.ext"
  # O openssl 3.0 (Ubuntu 22.04 e 24.04, Debian 12) só assina com a CA a partir de um pedido. O pedido leva o nome e uma
  # chave descartável; a chave pública do certificado entra no lugar dela, sem precisar da privada.
  name=$(openssl x509 -in "$1" -noout -subject -nameopt compat | sed 's/^subject= *//')
  case "$name" in /*) ;; *) return 1 ;; esac
  rc=1
  if { if [ -n "${5:-}" ]; then cat "$5"; else pub "$1"; fi; } >"$4.spki" && openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout /dev/null -subj "$name" -out "$4.csr" 2>/dev/null \
    && openssl x509 -req -in "$4.csr" -force_pubkey "$4.spki" -extfile "$4.ext" -CA "$2" -CAkey "$3" -set_serial "$(serial)" -days "$LEAF_DAYS" -sha384 -out "$4" 2>/dev/null; then rc=0; fi
  rm -f "$4.ext" "$4.spki" "$4.csr"
  [ "$rc" = 0 ] || return 1
  { [ -n "${5:-}" ] || same_key "$1" "$4"; } && issued_by "$2" "$4" && ! due "$4" $((LEAF_DAYS - 2))
}

extend() { # extend <crt da CA> <chave> <dias> <hash>: mesma chave e mesmo nome, validade nova
  t=$(mktemp "$1.XXXXXX") || return 1
  if openssl x509 -in "$1" -signkey "$2" "-$4" -days "$3" -set_serial "$(serial)" -out "$t" 2>/dev/null && same_key "$1" "$t" && ! due "$t" $(($3 - 2)); then
    chmod 0600 "$t" && mv -f "$t" "$1" && return 0
  fi
  rm -f "$t"; return 1
}

has_ca() { [ -s "$CA/ca.key" ] && [ -s "$CA/ca.crt" ]; }

repair() { # repair <serviço> <instalado> <chave>: certificado da CA interna refeito para a chave instalada, que é a que vale
  issued_by "$CA/ca.crt" "$2" || { say "AVISO: $2 não casa com $3 e não é da CA interna: troque você"; return 1; }
  mkdir -p "$CA/$1" || return 1
  n="$CA/$1/.new.crt"
  if ! { openssl pkey -in "$3" -pubout -out "$n.pub" 2>/dev/null \
    && sign "$2" "$CA/ca.crt" "$CA/ca.key" "$n" "$n.pub" && paired "$n" "$3" && mv -f "$n" "$CA/$1/$1.crt" && swap "$1" "$CA/$1/$1.crt" "$2"; }; then
    rm -f "$n" "$n.pub"; say "não consegui refazer o par de $1"; return 1
  fi
  rm -f "$n.pub"
  say "AVISO: certificado de $1 não casava com a chave; refeito para a chave instalada"
}

renew_leaf() { # renew_leaf <serviço> <instalado> <chave>
  [ -e "$2" ] || return 0
  if ! due "$2" "$RENEW_DAYS"; then
    # par que não casa (chave restaurada de outra cópia, edição à mão): o serviço não subiria
    if [ ! -s "$3" ] || paired "$2" "$3"; then return 0; fi
    repair "$@"; return $?
  fi
  if readable "$2" && [ -s "$3" ] && ! paired "$2" "$3"; then repair "$@"; return $?; fi
  src="$CA/$1/$1.crt" base=$2
  if readable "$2"; then
    issued_by "$CA/ca.crt" "$2" || { say "AVISO: $2 vence em $(until_ "$2") e não é da CA interna: renove você"; return 1; }
  else
    base=$src
    if [ ! -s "$3" ] || [ "$(pub "$src")" != "$(openssl pkey -in "$3" -pubout 2>/dev/null)" ]; then say "AVISO: $2 ilegível e sem cópia que case com a chave"; return 1; fi
  fi
  if due "$src" "$RENEW_DAYS" || ! same_key "$src" "$base" || ! issued_by "$CA/ca.crt" "$src"; then
    if ! mkdir -p "$CA/$1" || ! sign "$base" "$CA/ca.crt" "$CA/ca.key" "$CA/$1/.new.crt" || ! mv -f "$CA/$1/.new.crt" "$src"; then
      say "não consegui renovar $1"; return 1
    fi
  fi
  case "$1" in
    waf|csp|egress|console|telemetry|gate) replace "$src" "$2" || return 1 ;; # releem o certificado sozinhos; WAF, CSP e gate só reiniciam pela CA
    envoy) { [ -e "$2.prev" ] || cp -p "$2" "$2.prev"; } && swap "$1" "$src" "$2" || return 1 ;; # o que a borda tem em memória
    *) swap "$1" "$src" "$2" || return 1 ;;
  esac
  say "certificado de $1 renovado até $(until_ "$2"), mesma chave"
}

renew() {
  if ! has_ca; then
    leaves | { bad=0; while IFS='|' read -r s c k; do
      [ -e "$c" ] && due "$c" "$RENEW_DAYS" && { say "AVISO: certificado de $s perto do fim e sem a CA interna em $CA: renove você"; bad=1; }; done; exit "$bad"; } || return 1
    return 0
  fi
  if due "$CA/ca.crt" "$RENEW_DAYS"; then
    extend "$CA/ca.crt" "$CA/ca.key" "$CA_DAYS" sha384 || { say "não consegui estender a CA interna"; return 1; }
    say "CA interna estendida até $(until_ "$CA/ca.crt"), mesma chave"
  fi
  rc=0
  # a console avisa do fim da CA lendo esta cópia, mesmo com a telemetria desligada
  if [ -d "$PKI/console" ] && [ ! -e "$PKI/console/ca.crt" ]; then cp "$CA/ca.crt" "$PKI/console/ca.crt" && chmod 0644 "$PKI/console/ca.crt" || rc=1; fi
  ca_copies >"$CA/.list" || return 1
  while IFS='|' read -r s c; do
    if [ ! -e "$c" ] || ! due "$c" "$RENEW_DAYS"; then continue; fi
    if readable "$c" && ! same_key "$c" "$CA/ca.crt"; then say "AVISO: $c vence em $(until_ "$c") e não é a CA interna: renove você"; rc=1
    else swap "$s" "$CA/ca.crt" "$c" || rc=1; fi
  done <"$CA/.list"
  e="$CA/enroll/enroll-ca" # assina só certificado de cliente dos sensores matriculados, que eles mesmos renovam
  if [ -s "$e.key" ] && [ -s "$e.crt" ]; then
    if due "$e.crt" "$RENEW_DAYS"; then extend "$e.crt" "$e.key" "$ENROLL_DAYS" sha256 && say "CA de matrícula estendida, mesma chave" || rc=1; fi
    if [ -e "$PKI/collector/enroll-ca.crt" ] && due "$PKI/collector/enroll-ca.crt" "$RENEW_DAYS"; then swap collector "$e.crt" "$PKI/collector/enroll-ca.crt" || rc=1; fi
  fi
  leaves >"$CA/.list" || return 1
  while IFS='|' read -r s c k; do renew_leaf "$s" "$c" "$k" || rc=1; done <"$CA/.list"
  rm -f "$CA/.list"
  [ "$rc" = 0 ] || say "AVISO: renovação incompleta"
  return "$rc"
}

engine() {
  eng=docker; [ "${POSSESSIO_RUNTIME:-$(hv POSSESSIO_RUNTIME)}" = podman ] && eng=podman
  # o Docker responde texto em UTC; o Podman, uma data na hora local
  started='{{.State.StartedAt}}'; [ "$eng" = docker ] || started='{{.State.StartedAt.UTC.Format "2006-01-02T15:04:05"}}'
  command -v "$eng" >/dev/null 2>&1 || { say "$eng ausente: serviços não reiniciados"; return 1; }
}

healthy() { # healthy <contêiner>: rodando e, quando há healthcheck, saudável
  n=0
  while [ "$n" -lt "$WAIT" ]; do
    st=$("$eng" inspect -f '{{.State.Running}} {{if .State.Health}}{{.State.Health.Status}}{{else}}none{{end}}' "$1" 2>/dev/null) || st=
    case "$st" in "true healthy") return 0 ;; "true none") [ "$n" -ge 2 ] && return 0 ;; esac
    n=$((n + 1)); sleep 1
  done
  return 1
}

# apply: PostgreSQL e Vault recarregam com SIGHUP; telemetria e console releem sozinhas; os outros só leem na partida e
# reiniciam. A borda é a última e só para quando a vez dela chega. Contêiner que subiu depois da troca já leu o novo.
apply() {
  [ -s "$PENDING" ] || return 0
  engine || return 1
  "$eng" ps -q >/dev/null 2>&1 || { say "$eng não responde: aplicação fica pendente"; return 1; }
  failed=0
  for s in postgres vault redis collector keycloak enroll waf csp egress gate envoy; do
    at=$(sed -n "s/^$s //p" "$PENDING" | tail -1)
    [ -n "$at" ] || continue
    # depois de uma falha só a borda segue, e só quando o certificado dela em memória está a menos de 7 dias do fim
    if [ "$failed" = 1 ] && { [ "$s" != envoy ] || ! due "$PKI/envoy/envoy.crt.prev" 7; }; then continue; fi
    if [ "$s" = vault ]; then ids=$("$eng" ps -q --filter name=^possessio-vault\$); else ids=$("$eng" ps -q --filter "label=possessio.component=$s"); fi || return 1
    for id in $ids; do
      up=$("$eng" inspect -f "$started" "$id" 2>/dev/null | cut -c1-19)
      if [ -n "$up" ] && [ "$up" != "$at" ] && [ "$(printf '%s\n%s\n' "$at" "$up" | LC_ALL=C sort | tail -1)" = "$up" ]; then continue; fi
      case "$s" in
        postgres|vault) "$eng" kill -s HUP "$id" >/dev/null || { say "$s não recarregou"; return 1; }; say "$s recarregado" ;;
        *) if ! "$eng" restart "$id" >/dev/null || ! healthy "$id"; then
             say "ERRO: $s não voltou depois do reinício; os seguintes ficam com o certificado antigo, ainda válido"; failed=1; continue 2; fi
           say "$s reiniciado" ;;
      esac
    done
    grep -v "^$s " "$PENDING" >"$PENDING.t" || true
    mv -f "$PENDING.t" "$PENDING"
    [ "$s" != envoy ] || rm -f "$PKI/envoy/envoy.crt.prev"
  done
  [ "$failed" = 0 ] || return 1
  rm -f "$PENDING"
}

check() {
  has_ca || { echo "certificados internos sem a CA do instalador (SPIRE ou CA própria): a renovação é de quem os emite"; return 0; }
  rc=0
  if due "$CA/ca.crt" "$WARN_DAYS"; then
    echo "a CA interna vence em $(until_ "$CA/ca.crt"): troque com certs.sh rotate-ca --yes (sem isso, a validade é estendida com a mesma chave aos $RENEW_DAYS dias)"; rc=3
  else echo "CA interna válida até $(until_ "$CA/ca.crt")"; fi
  l=$(mktemp "${TMPDIR:-/tmp}/possessio-certs.XXXXXX") && leaves >"$l" || return 1
  while IFS='|' read -r s c k; do
    [ -e "$c" ] || continue
    if ! due "$c" 0; then due "$c" $((RENEW_DAYS - 5)) || continue; echo "$s vence em $(until_ "$c"): a renovação automática não rodou (certs.sh renew)"
    else echo "$s com certificado vencido ou ilegível: $c"; fi
    rc=3
  done <"$l"
  rm -f "$l"
  [ ! -e "$JOURNAL" ] || { echo "troca da CA interrompida: a próxima execução de certs.sh volta a CA anterior ($(cat "$JOURNAL"))"; rc=3; }
  l=$(mktemp "${TMPDIR:-/tmp}/possessio-certs.XXXXXX") && ca_copies >"$l" || return 1
  while IFS='|' read -r s c; do
    { [ -e "$c" ] && readable "$c"; } || continue
    if ! same_key "$c" "$CA/ca.crt" && [ "$(openssl x509 -in "$c" -noout -subject)" = "$(openssl x509 -in "$CA/ca.crt" -noout -subject)" ]; then
      echo "$s confere com uma CA interna que não é a atual: $c"; rc=3
    fi
  done <"$l"
  leaves >"$l" || return 1
  while IFS='|' read -r s c k; do
    { [ -e "$c" ] && readable "$c" && ! issued_by "$CA/ca.crt" "$c"; } || continue
    ca_copies | while IFS='|' read -r _ cc; do [ -e "$cc" ] && issued_by "$cc" "$c" && echo x; done | grep -q x \
      && { echo "$s tem certificado de uma CA interna que não é a atual: $c"; rc=3; }
  done <"$l"
  rm -f "$l"
  [ ! -s "$PENDING" ] || { echo "renovação ainda não aplicada em: $(cut -d' ' -f1 "$PENDING" | sort -u | tr '\n' ' ')(certs.sh apply)"; rc=3; }
  return "$rc"
}

# list: uma linha por certificado, com hora, para a console (support-spool.sh). Só nome, tipo e validade: nem caminho, nem chave.
list() {
  now=$(date -u +%Y-%m-%dT%H:%M:%SZ)
  { [ ! -s "$CA/ca.crt" ] || echo "internal-ca|ca|$CA/ca.crt"
    echo "devices-ca|ca|$PKI/enroll/device-ca.crt"
    echo "edge-public|public|$PKI/envoy/edge.crt"
    leaves | sed 's/^\([^|]*\)|\([^|]*\)|.*/\1|service|\2/'; } | while IFS='|' read -r s t c; do
    [ -e "$c" ] || continue
    self=no
    if ! readable "$c"; then echo "$now certificate name=$s kind=$t unreadable"; continue; fi
    [ "$t" != public ] || [ "$(openssl x509 -in "$c" -noout -subject_hash)" != "$(openssl x509 -in "$c" -noout -issuer_hash)" ] || self=yes
    echo "$now certificate name=$s kind=$t self_signed=$self not_after=\"$(until_ "$c")\""
  done
}

restore() { # restore <backup>: volta cada arquivo guardado
  while IFS='|' read -r n s f; do swap "$s" "$1/$n" "$f" || return 1; done <"$1/files"
  for f in ca.key ca.crt; do cp -p "$1/$f" "$CA/$f.new" && mv -f "$CA/$f.new" "$CA/$f" || return 1; done
}

rotate() {
  yes=0 drop=0
  for a in "$@"; do case "$a" in --yes) yes=1 ;; --drop-old) drop=1 ;; *) fail "opção desconhecida: $a" 2 ;; esac; done
  has_ca || fail "sem a CA interna em $CA: nada a trocar"
  [ ! -s "$PENDING" ] || fail "há renovação pendente: rode certs.sh apply antes"
  if [ "$yes" = 0 ]; then
    say "troca a CA interna e reemite todos os certificados. Todos os serviços reiniciam e a borda fica fora por alguns segundos, até cerca de um minuto."
    say "sensores matriculados pela console continuam valendo (o pin do coletor não muda). Para seguir: certs.sh rotate-ca --yes"
    exit 2
  fi
  W=$(mktemp -d "$CA/.rotate.XXXXXX") || return 1
  trap 'rm -rf "$W"' EXIT
  POSSESSIO_CA_DAYS=$CA_DAYS bash "$HERE/../hardening/mtls/lab-ca.sh" "$W" --ca-only >/dev/null || fail "CA nova não criada"
  B="$CA/old-$(date -u +%Y%m%d%H%M%S)"; mkdir "$B" || return 1
  : >"$W/plan"; n=0
  # tudo assinado e conferido antes de trocar qualquer arquivo
  leaves >"$W/leaves"; ca_copies >"$W/copies"
  while IFS='|' read -r s c k; do
    [ -e "$c" ] || continue
    if ! readable "$c" || ! issued_by "$CA/ca.crt" "$c"; then say "AVISO: $c não é da CA interna: fica como está"; continue; fi
    n=$((n + 1)); sign "$c" "$W/ca.crt" "$W/ca.key" "$W/$n.crt" || fail "não consegui reemitir $s: nada mudou"
    echo "$n.crt|$s|$c" >>"$W/plan"
  done <"$W/leaves"
  while IFS='|' read -r s c; do
    if [ ! -e "$c" ] || ! same_key "$c" "$CA/ca.crt"; then continue; fi
    n=$((n + 1)); cp "$W/ca.crt" "$W/$n.crt"
    [ "$s" = collector ] && [ "$drop" = 0 ] && cat "$CA/ca.crt" >>"$W/$n.crt"
    echo "$n.crt|$s|$c" >>"$W/plan"
  done <"$W/copies"
  while IFS='|' read -r n s f; do cp -p "$f" "$B/$n" || fail "cópia de segurança falhou: nada mudou"; done <"$W/plan"
  if ! cp "$W/plan" "$B/files" || ! cp -p "$CA/ca.key" "$CA/ca.crt" "$B/"; then fail "cópia de segurança falhou: nada mudou"; fi
  { echo "$B" >"$JOURNAL.t" && mv -f "$JOURNAL.t" "$JOURNAL"; } || fail "diário da troca não gravado: nada mudou"
  ok=1
  mv -f "$W/ca.key" "$CA/ca.key" && mv -f "$W/ca.crt" "$CA/ca.crt" || ok=0
  while [ "$ok" = 1 ] && IFS='|' read -r n s f; do
    swap "$s" "$W/$n" "$f" || ok=0
    case "$f" in *ca.crt) ;; *) mkdir -p "$CA/$s" && cp "$W/$n" "$CA/$s/.new.crt" && mv -f "$CA/$s/.new.crt" "$CA/$s/$s.crt" || ok=0 ;; esac
  done <"$W/plan"
  if [ "$ok" = 0 ] || ! apply; then
    say "ERRO na troca: voltando a CA anterior"
    if restore "$B" && rm -f "$JOURNAL" && apply; then fail "CA anterior de volta em todos os serviços; cópia em $B"; fi
    fail "a volta também falhou: os arquivos anteriores estão em $B; rode certs.sh apply"
  fi
  rm -f "$JOURNAL"
  say "CA interna nova até $(until_ "$CA/ca.crt"); a anterior está em $B (apague quando não precisar voltar)"
}

cmd=${1:-}; [ $# -gt 0 ] && shift
case "$cmd" in renew|apply|rotate-ca|check|list) ;; *) sed -n '7,12p' "$0" | sed 's/^# \{0,1\}//'; exit 2 ;; esac
command -v openssl >/dev/null 2>&1 || fail "openssl ausente"
# issued_by precisa de verify -no_check_time (OpenSSL 1.1.0 ou mais novo). Sem ele (LibreSSL do macOS) todo certificado
# parece de outra CA e nada se renova; melhor recusar dizendo por quê.
openssl verify -help 2>&1 | grep -q -- -no_check_time \
  || fail "o openssl daqui ($(openssl version 2>/dev/null)) não tem verify -no_check_time: use OpenSSL 1.1 ou mais novo"
umask 077
if [ "$cmd" = check ] || [ "$cmd" = list ]; then "$cmd"; exit $?; fi
[ "$(id -u)" = 0 ] || [ -n "${POSSESSIO_HOST_ROOT:-}" ] || fail "rode como root (sudo)"
mkdir -p "$CA"
# uma execução por vez: a subida da pilha e o timer podem coincidir
if command -v flock >/dev/null 2>&1; then exec 9>"$CA/.lock"; flock -w 120 9 || fail "outra execução em andamento"; fi
# Troca da CA morta no meio (kill -9, queda de energia): metade dos arquivos com a CA nova. Volta tudo à anterior
# antes de qualquer outra coisa; o apply que vem em seguida reinicia quem leu a metade nova.
if [ -e "$JOURNAL" ]; then
  B=$(cat "$JOURNAL")
  case "$B" in "$CA"/old-[0-9]*) ;; *) fail "diário da troca da CA com caminho estranho: $JOURNAL" ;; esac
  [ -s "$B/files" ] && [ -s "$B/ca.key" ] || fail "diário da troca aponta para $B, que não tem a cópia: confira à mão"
  say "AVISO: troca da CA interrompida; voltando a CA anterior de $B"
  restore "$B" || fail "a volta da troca interrompida falhou; os arquivos anteriores estão em $B"
  rm -rf "$CA"/.rotate.*; rm -f "$JOURNAL"
  [ "$cmd" = rotate-ca ] && { apply || fail "CA anterior de volta nos arquivos, ainda não em todos os serviços: rode certs.sh apply"; }
fi
case "$cmd" in
  renew)
    r=0; renew || r=1
    [ "${1:-}" = --files ] || apply || r=1
    exit "$r" ;;
  apply) apply ;;
  rotate-ca) rotate "$@" ;;
esac

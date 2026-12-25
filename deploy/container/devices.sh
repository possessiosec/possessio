#!/bin/sh
# Copyright 2026 Under Protection
# SPDX-License-Identifier: AGPL-3.0-only
#
# Matrícula de aparelhos em produção (compose-enroll fase A, BK-CD75..CD79): liga o possessio-enroll, o único escritor
# do cadastro de aparelhos que o gate só lê. Desligada por padrão. Não confundir com enroll.sh (matrícula de servidores
# legados pela console, POSSESSIO_ENROLL=1).
#
#   sudo devices.sh setup --host NOME --issuer URL --audience AUD --jwks URL \
#        [--team-id ID --bundle-id ID] [--android yes|no] [--step-up-values V1,V2]   # liga; idempotente
#   sudo devices.sh off            # desliga (POSSESSIO_ENROLL_DEVICES=off); o cadastro fica no banco
#   devices.sh check               # confere a configuração (ambiente, depois host.env) sem mexer em nada
#   sudo devices.sh ensure         # o que falta (CA de aparelhos, certificado, senha) e a conferência da chave
#   devices.sh status
#   sudo devices.sh revoke ID [--yes]   # revoga o aparelho de vez; pede confirmação
#   sudo devices.sh suspend ID          # recusa o aparelho até o resume
#   sudo devices.sh resume ID           # volta a aceitar o aparelho suspenso
#
# Tudo o que identifica o cliente (IdP, Team ID da Apple, app Android) é entrada da instalação: nada tem padrão aqui.
# O ensure, chamado pelo start.sh a cada subida com a matrícula ligada, cria só o que falta:
#   - CA de aparelhos (P-384, raiz própria, pathlen 0, 5 anos, estendida com a mesma chave a menos de 30 dias do fim):
#     $CONF/ca/devices; certificado em $PKI/enroll/device-ca.crt e, enquanto a CA interna ocupa o lugar, também em
#     $PKI/envoy/device-ca.crt (a borda valida o certificado do aparelho por ele); chave só no segredo
#     $SECRETS/enroll-device-ca.key (0400, dono 65532), montado só no possessio-enroll;
#   - certificado do possessio-enroll pela CA interna (SPIFFE .../enroll), para a borda e o PostgreSQL;
#   - senha do papel possessio_enroll ($SECRETS/postgres-enroll-password), que o start.sh aplica no banco pela entrada
#     do psql.
# Chave da CA com permissão para grupo ou outros, ou que não é arquivo comum, é recusada: o start.sh não sobe a pilha.
# A revogação é o estado do aparelho no cadastro, que o gate confere a cada chamada; não há CRL (step-ca é a fase B).
set -eu
CONF=${POSSESSIO_CONFIG_DIR:-/etc/possessio}
HOST_ENV=${POSSESSIO_HOST_ENV:-$CONF/host.env}
HERE=$(cd "$(dirname "$0")" && pwd)
OWNER=${POSSESSIO_DEVICES_OWNER:-65532:65532}
LAB_CA="$HERE/../hardening/mtls/lab-ca.sh"
CA_DAYS=1825 RENEW_DAYS=30

die() { echo "devices: $1" >&2; exit "${2:-1}"; }
say() { echo "devices: $*" >&2; }
hv() { [ -f "$HOST_ENV" ] && sed -n "s/^$1=//p" "$HOST_ENV" | tail -1 || true; }
# val <chave>: o ambiente prevalece sobre o host.env (como no start.sh)
val() { eval "v=\${$1-}"; if [ -n "$v" ]; then printf '%s' "$v"; else hv "$1"; fi; }
PKI=${POSSESSIO_PKI_DIR:-$(hv POSSESSIO_PKI_DIR)}; PKI=${PKI:-$CONF/pki}
SEC=${POSSESSIO_SECRETS_DIR:-$(hv POSSESSIO_SECRETS_DIR)}; SEC=${SEC:-/run/possessio-secrets}
CA=$CONF/ca
DCA=$CA/devices

# ok <valor> <expressão>: o valor inteiro; o grep casa por linha, então valor com quebra de linha é recusado antes
ok() { case "$1" in *"
"*) return 1 ;; esac; printf '%s' "$1" | grep -Eqx -- "$2"; }
FQDN='[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)+'
HTTPS='https://[A-Za-z0-9]([A-Za-z0-9.-]{0,252})(:[0-9]{1,5})?(/[A-Za-z0-9._~/-]*)?'

# check: a configuração da matrícula, inteira, antes de mexer em qualquer coisa. Saída 2 com o primeiro problema.
check() {
  h=$(val POSSESSIO_ENROLL_DEVICES_HOST) iss=$(val POSSESSIO_ENROLL_TOKEN_ISSUER) aud=$(val POSSESSIO_ENROLL_TOKEN_AUDIENCE)
  jwks=$(val POSSESSIO_ENROLL_JWKS_URI) team=$(val POSSESSIO_ENROLL_APPATTEST_TEAM_ID) bundle=$(val POSSESSIO_ENROLL_APPATTEST_BUNDLE_ID)
  android=$(val POSSESSIO_ENROLL_ANDROID_KEY) claim=$(val POSSESSIO_ENROLL_STEP_UP_CLAIM) values=$(val POSSESSIO_ENROLL_STEP_UP_VALUES)
  ok "$h" "$FQDN" || die "POSSESSIO_ENROLL_DEVICES_HOST inválido: '$h' (nome DNS público da matrícula, sem porta nem esquema)" 2
  ok "$iss" "$HTTPS" || die "POSSESSIO_ENROLL_TOKEN_ISSUER precisa ser uma URL https: '$iss'" 2
  ok "$aud" '[A-Za-z0-9._:/~-]{1,200}' || die "POSSESSIO_ENROLL_TOKEN_AUDIENCE inválida: '$aud'" 2
  ok "$jwks" "$HTTPS" || die "POSSESSIO_ENROLL_JWKS_URI precisa ser uma URL https: '$jwks'" 2
  if [ -n "$team$bundle" ]; then
    ok "$team" '[A-Z0-9]{10}' || die "POSSESSIO_ENROLL_APPATTEST_TEAM_ID inválido: '$team' (10 letras maiúsculas ou dígitos, do portal da Apple do cliente)" 2
    ok "$bundle" '[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)+' || die "POSSESSIO_ENROLL_APPATTEST_BUNDLE_ID inválido: '$bundle' (o bundle id do app iOS)" 2
  fi
  case "${android:-false}" in true|false) ;; *) die "POSSESSIO_ENROLL_ANDROID_KEY precisa ser true ou false: '$android'" 2 ;; esac
  [ -n "$team" ] || [ "$android" = true ] \
    || die "nenhuma plataforma: informe o Team ID e o bundle id do app iOS (App Attest) e/ou ligue a Key Attestation do Android; sem isso nenhum aparelho matricula" 2
  [ -z "$claim" ] || ok "$claim" '[A-Za-z_][A-Za-z0-9_]{0,63}' || die "POSSESSIO_ENROLL_STEP_UP_CLAIM inválido: '$claim'" 2
  [ -z "$values" ] || ok "$values" '[A-Za-z0-9._:/~-]+(,[A-Za-z0-9._:/~-]+)*' || die "POSSESSIO_ENROLL_STEP_UP_VALUES inválido: '$values'" 2
  [ -n "$values" ] || say "AVISO: POSSESSIO_ENROLL_STEP_UP_VALUES vazio: nenhuma chamada conta como passo a mais, e o primeiro aparelho de cada usuário e a revogação pelo usuário são recusados"
  return 0
}

set_env() { # set_env CHAVE valor: troca a linha (ou acrescenta) sem mexer no resto
  t="$HOST_ENV.tmp.$$"
  { [ -f "$HOST_ENV" ] && grep -v "^$1=" "$HOST_ENV" || true; echo "$1=$2"; } >"$t"
  chmod 0644 "$t"; mv "$t" "$HOST_ENV"
}

perm() { stat -c %a "$1" 2>/dev/null || stat -f %Lp "$1"; }
# exposed <arquivo>: 0 quando a chave não serve como segredo (ausente, link, pasta ou com permissão para grupo/outros)
exposed() {
  [ -f "$1" ] && [ ! -L "$1" ] || return 0
  m=$(perm "$1") || return 0
  [ "$(( 0$m & 077 ))" != 0 ]
}
due() { ! openssl x509 -in "$1" -noout -checkend $(($2 * 86400)) >/dev/null 2>&1; }
pub() { openssl x509 -in "$1" -noout -pubkey 2>/dev/null; }
keypub() { openssl pkey -in "$1" -pubout 2>/dev/null; }
put() { # put <modo> <origem> <destino>: cópia com dono do contêiner
  install -m "$1" "$2" "$3" && chown "$OWNER" "$3"
}

device_ca() {
  umask 077
  mkdir -p "$DCA"
  if [ ! -s "$DCA/device-ca.crt" ] || [ ! -s "$DCA/device-ca.key" ]; then
    openssl ecparam -name secp384r1 -genkey -noout -out "$DCA/device-ca.ec"
    openssl pkcs8 -topk8 -nocrypt -in "$DCA/device-ca.ec" -out "$DCA/device-ca.key"
    rm -f "$DCA/device-ca.ec"
    openssl req -x509 -new -key "$DCA/device-ca.key" -sha384 -days "$CA_DAYS" -subj "/CN=possessio device CA" \
      -addext "basicConstraints=critical,CA:TRUE,pathlen:0" -addext "keyUsage=critical,keyCertSign,cRLSign" \
      -addext "subjectKeyIdentifier=hash" -out "$DCA/device-ca.crt" 2>/dev/null || die "CA de aparelhos não foi criada"
    say "CA de aparelhos criada em $DCA (até $(openssl x509 -in "$DCA/device-ca.crt" -noout -enddate | cut -d= -f2))"
  elif due "$DCA/device-ca.crt" "$RENEW_DAYS"; then
    t="$DCA/.new.crt"
    if ! openssl x509 -in "$DCA/device-ca.crt" -signkey "$DCA/device-ca.key" -sha384 -days "$CA_DAYS" -set_serial "0x$(openssl rand -hex 16)" -out "$t" 2>/dev/null \
      || [ "$(pub "$t")" != "$(pub "$DCA/device-ca.crt")" ] || ! mv -f "$t" "$DCA/device-ca.crt"; then
      rm -f "$t"; die "CA de aparelhos perto do fim e não estendida"
    fi
    say "CA de aparelhos estendida, mesma chave"
  fi
  [ "$(keypub "$DCA/device-ca.key")" = "$(pub "$DCA/device-ca.crt")" ] || die "a chave em $DCA não é a do certificado da CA de aparelhos"
}

ensure() {
  check
  [ "$(id -u)" = 0 ] || [ -n "${POSSESSIO_HOST_ROOT:-}" ] || die "rode como root (sudo)"
  command -v openssl >/dev/null 2>&1 || die "openssl ausente"
  [ -s "$CA/ca.crt" ] && [ -s "$CA/ca.key" ] || die "CA interna ausente em $CA (rode o assistente antes)"
  device_ca
  install -d -m 0750 "$PKI/enroll" || die "não consegui criar $PKI/enroll"
  chown "0:${OWNER#*:}" "$PKI/enroll" 2>/dev/null || chown "$OWNER" "$PKI/enroll" # sem root (testes): o próprio usuário
  mkdir -p "$SEC"
  # chave da CA: o segredo é a cópia que o contêiner monta; já existindo, só se for a mesma chave e ainda fechada
  k="$SEC/enroll-device-ca.key"
  if [ -e "$k" ] || [ -L "$k" ]; then
    exposed "$k" && die "recusado: $k exposta (modo $(perm "$k" 2>/dev/null || echo ?), precisa ser 0400 e arquivo comum): corrija com chmod 0400 ou apague para recriar"
    [ "$(keypub "$k")" = "$(keypub "$DCA/device-ca.key")" ] || die "recusado: $k não é a chave da CA de aparelhos em $DCA"
  else
    put 0400 "$DCA/device-ca.key" "$k"
  fi
  if ! cmp -s "$DCA/device-ca.crt" "$PKI/enroll/device-ca.crt"; then put 0644 "$DCA/device-ca.crt" "$PKI/enroll/device-ca.crt"; fi
  # Borda: enquanto o arquivo for a CA interna (o assistente põe no lugar até haver CA de aparelhos), vira a de aparelhos.
  e="$PKI/envoy/device-ca.crt"
  if [ -d "$PKI/envoy" ]; then
    if [ ! -e "$e" ] || cmp -s "$e" "$CA/ca.crt"; then
      install -m 0644 "$DCA/device-ca.crt" "$e"; say "borda passa a validar o certificado do aparelho pela CA de aparelhos (recrie o envoy)"
    elif ! cmp -s "$e" "$DCA/device-ca.crt"; then
      say "AVISO: $e não é a CA de aparelhos desta máquina: a borda não aceita os certificados que o possessio-enroll emite"
    fi
  fi
  # certificado do serviço pela CA interna (borda e PostgreSQL), só se ainda não existe
  if [ ! -s "$CA/enroll/enroll.crt" ] || [ ! -s "$CA/enroll/enroll.key" ]; then
    POSSESSIO_CERT_DAYS=365 bash "$LAB_CA" "$CA" enroll >/dev/null || die "certificado do possessio-enroll não foi emitido"
  fi
  if ! cmp -s "$CA/enroll/enroll.crt" "$PKI/enroll/enroll.crt"; then put 0644 "$CA/enroll/enroll.crt" "$PKI/enroll/enroll.crt"; fi
  if ! cmp -s "$CA/ca.crt" "$PKI/enroll/ca.crt"; then put 0644 "$CA/ca.crt" "$PKI/enroll/ca.crt"; fi
  t="$SEC/enroll-tls.key"
  if [ ! -e "$t" ]; then put 0400 "$CA/enroll/enroll.key" "$t"
  elif exposed "$t"; then die "recusado: $t exposta (precisa ser 0400 e arquivo comum)"; fi
  p="$SEC/postgres-enroll-password"
  if [ ! -e "$p" ]; then
    openssl rand -hex 24 | tr -d '\n' >"$p.tmp" && put 0400 "$p.tmp" "$p" && rm -f "$p.tmp"
  elif exposed "$p"; then die "recusado: $p exposta (precisa ser 0400 e arquivo comum)"; fi
  say "matrícula de aparelhos pronta: https://$(val POSSESSIO_ENROLL_DEVICES_HOST) (CA até $(openssl x509 -in "$DCA/device-ca.crt" -noout -enddate | cut -d= -f2))"
}

setup() {
  # shellcheck disable=SC2034  # lidas por val (eval), como as do ambiente
  while [ $# -gt 0 ]; do
    case "$1" in
      --host) POSSESSIO_ENROLL_DEVICES_HOST=${2:-}; shift ;;
      --issuer) POSSESSIO_ENROLL_TOKEN_ISSUER=${2:-}; shift ;;
      --audience) POSSESSIO_ENROLL_TOKEN_AUDIENCE=${2:-}; shift ;;
      --jwks) POSSESSIO_ENROLL_JWKS_URI=${2:-}; shift ;;
      --team-id) POSSESSIO_ENROLL_APPATTEST_TEAM_ID=${2:-}; shift ;;
      --bundle-id) POSSESSIO_ENROLL_APPATTEST_BUNDLE_ID=${2:-}; shift ;;
      --android) case "${2:-}" in yes|true) POSSESSIO_ENROLL_ANDROID_KEY=true ;; no|false) POSSESSIO_ENROLL_ANDROID_KEY=false ;;
                   *) die "--android yes ou no" 2 ;; esac; shift ;;
      --step-up-values) POSSESSIO_ENROLL_STEP_UP_VALUES=${2:-}; shift ;;
      *) die "opção desconhecida: $1" 2 ;;
    esac
    shift
  done
  check
  [ "$(id -u)" = 0 ] || [ -n "${POSSESSIO_HOST_ROOT:-}" ] || die "rode como root (sudo)"
  for k in POSSESSIO_ENROLL_DEVICES_HOST POSSESSIO_ENROLL_TOKEN_ISSUER POSSESSIO_ENROLL_TOKEN_AUDIENCE POSSESSIO_ENROLL_JWKS_URI \
           POSSESSIO_ENROLL_APPATTEST_TEAM_ID POSSESSIO_ENROLL_APPATTEST_BUNDLE_ID POSSESSIO_ENROLL_ANDROID_KEY POSSESSIO_ENROLL_STEP_UP_VALUES; do
    v=$(val "$k"); if [ -n "$v" ]; then set_env "$k" "$v"; fi
  done
  set_env POSSESSIO_ENROLL_DEVICES on
  ensure
  say "ligada: rode apps.sh apply /etc/possessio/apps.env (rota da borda) e systemctl restart possessio-stack"
}

status() {
  echo "matrícula de aparelhos: $(val POSSESSIO_ENROLL_DEVICES | grep . || echo off)"
  echo "nome público: $(val POSSESSIO_ENROLL_DEVICES_HOST)"
  if [ -s "$DCA/device-ca.crt" ]; then echo "CA de aparelhos até $(openssl x509 -in "$DCA/device-ca.crt" -noout -enddate | cut -d= -f2)"
  else echo "CA de aparelhos: ainda não criada"; fi
}

# operate revoke|suspend|resume ID [--yes] (BK-CD82): pede a mudança ao possessio-enroll, pelo listener do operador no
# loopback do contêiner. Ele segue o único escritor do cadastro: mesma transação para o estado e a linha da auditoria
# encadeada, revogação dos certificados e aviso ao IdP. Repetir o comando não muda nada nem anexa outra linha.
operate() {
  op=$1 id=${2:-}; shift; [ $# -gt 0 ] && shift
  ok "$id" '[A-Za-z0-9_-]{16,64}' || die "informe o id do aparelho, como aparece na tela Aparelhos: devices.sh $op ID" 2
  yes=0
  while [ $# -gt 0 ]; do
    case "$1" in --yes) yes=1 ;; *) die "opção desconhecida: $1" 2 ;; esac
    shift
  done
  [ "$(id -u)" = 0 ] || [ -n "${POSSESSIO_HOST_ROOT:-}" ] || die "rode como root (sudo)"
  rt=$(val POSSESSIO_RUNTIME); rt=${rt:-docker}
  case "$rt" in docker|podman) ;; *) die "POSSESSIO_RUNTIME inválido: $rt" ;; esac
  c=$("$rt" ps --filter label=possessio.component=enroll --format '{{.Names}}') || die "$rt ps falhou"
  case "$c" in
    "") die "o possessio-enroll não está no ar (devices.sh status): nada mudou" ;;
    *[!A-Za-z0-9_.-]*) die "mais de um possessio-enroll no ar: nada mudou" ;;
  esac
  if [ "$op" = revoke ] && [ "$yes" != 1 ]; then
    [ -t 0 ] || die "revogar não tem volta: confirme no terminal ou use --yes"
    printf 'Revogar o aparelho %s? Não tem volta: ele precisa ser cadastrado de novo. [s/N] ' "$id" >&2
    read -r a || a=n
    case "$a" in s|S|y|Y) ;; *) die "nada mudou" ;; esac
  fi
  by=${SUDO_USER:-root}; ok "$by" '[A-Za-z0-9._@-]{1,64}' || by=root
  # Imagem anterior ao comando do operador: ela ignora os argumentos e subiria um segundo serviço no mesmo contêiner
  # (banco, varredura). A origem inválida a faz parar na primeira conferência, antes de tocar em qualquer coisa; a
  # imagem nova trata "operator" antes de ler o ambiente.
  if out=$("$rt" exec -e POSSESSIO_ENROLL_PUBLIC_ORIGIN=operator-cli "$c" /possessio-enroll operator "$op" "-device=$id" "-by=$by" "-request=cli-$(date -u +%Y%m%dT%H%M%SZ)-$$" 2>&1) \
    && [ "$out" = "ok $op $id" ]; then
    case "$op" in revoke) r="revogado" ;; suspend) r="suspenso" ;; resume) r="ativo" ;; esac
    say "aparelho $id $r, na trilha do cadastro como operator:$by (a tela Aparelhos atualiza em até 5 minutos)"
    return 0
  fi
  case "$out" in
    *POSSESSIO_ENROLL_PUBLIC_ORIGIN*) die "a imagem do possessio-enroll em uso não tem o comando do operador; atualize a instalação (update.sh) e repita: nada mudou" ;;
    *"refused DEVICE_UNKNOWN"*) die "aparelho $id não existe no cadastro: nada mudou" ;;
    *"refused DEVICE_NOT_ACTIVE"*) die "o estado atual do aparelho $id não permite $op (revogado não volta; sem atestação, só revoke): nada mudou" ;;
    *) die "o possessio-enroll não confirmou; confira o estado na tela Aparelhos e repita o comando, que é seguro repetir: $(printf '%s' "$out" | tr -d '\000-\037\177' | cut -c1-200)" ;;
  esac
}

cmd=${1:-}; [ $# -gt 0 ] && shift
case "$cmd" in
  setup) setup "$@" ;;
  off) [ "$(id -u)" = 0 ] || [ -n "${POSSESSIO_HOST_ROOT:-}" ] || die "rode como root (sudo)"
       set_env POSSESSIO_ENROLL_DEVICES off; say "desligada: rode apps.sh apply /etc/possessio/apps.env e systemctl restart possessio-stack" ;;
  check) check; say "configuração da matrícula de aparelhos válida" ;;
  ensure) ensure ;;
  status) status ;;
  revoke|suspend|resume) operate "$cmd" "$@" ;;
  -h|--help|"") sed -n '5,18p' "$0" | sed 's/^# \{0,1\}//'; [ -n "$cmd" ] ;;
  *) die "comando desconhecido: $cmd" 2 ;;
esac

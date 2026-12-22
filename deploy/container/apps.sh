#!/bin/sh
# Copyright 2026 Under Protection
# SPDX-License-Identifier: AGPL-3.0-only
#
# Aplicações protegidas da borda (S-0040 BK-CD69, S-0041 BK-CO28). Um arquivo só, apps.env, diz o que a borda
# protege: para cada aplicação, nome, endereço público, destino interno (esquema, host e porta), caminho, modo e,
# opcional, a plataforma (iis-aspnet ou php: o WAF aplica as recusas dessa plataforma em enforce, BK-WAF47, BK-WAF51).
# Opcional: POSSESSIO_APP_n_BACKEND_HOST, o Host que a aplicação recebe (padrão: o endereço público). A borda sempre
# reescreve o Host para esse nome fixo; o valor que o cliente mandou nunca chega à aplicação (BK-WAF50).
# Opcional: POSSESSIO_APP_n_RELAY=observe (padrão) | block | off, o segundo salto (relay.md, BK-RY30): um
# possessio-relay por aplicação entre a borda e o destino interno, que só repassa pedido com a marca do gate. block
# exige a aplicação em enforce e a observação registrada pelo próprio relay (possessio-relay check).
# Opcional: POSSESSIO_APP_n_BODY_LIMIT, o maior corpo da aplicação em bytes, inclusive (BK-UL01): de 1024 a 1048576,
# padrão 65536. O mesmo número vai à borda (413 pelo content-length e pelo buffer do host virtual, corpo inteiro ao
# gate), ao WAF (metadado do stream), ao relay e à rota do gate; o ouvinte segura o maior deles.
# Dele saem a configuração do gate (uma rota por aplicação) e a da borda (um host virtual e um destino por aplicação).
# O assistente de instalação escreve o primeiro apps.env; a console prepara os seguintes; quem aplica é um admin
# no servidor da proteção, com este comando. A console nunca escreve aqui.
#
#   apps.sh check  ARQ                      confere o arquivo e lista as aplicações
#   apps.sh render ARQ GATE.json ENVOY.yaml [MODELO] [RELAY.yaml]   gera as configurações (sem root); RELAY.yaml
#                                           recebe o compose dos relays, ou é apagado se nenhuma aplicação tem relay
#   sudo apps.sh apply ARQ [--yes]          mostra a diferença, gera, confere a borda, guarda a anterior, instala
#                                           em /etc/possessio e recria envoy, gate, console e os relays
#   sudo apps.sh refresh /etc/possessio/apps.env   gera de novo só a borda (lista do fornecedor atualizada) e,
#                                           se mudou, confere, guarda a anterior e recria só o envoy
#   sudo apps.sh relay-lock on|off|status ARQ  corta a saída da borda (Docker, DOCKER-USER): com relay em todas as
#                                           aplicações, só o relay alcança a rede das aplicações (BK-RY32)
#   sudo apps.sh challenge-secret           grava o segredo do Turnstile ou do reCAPTCHA (lido sem eco)
#   sudo apps.sh deceive-langs LISTA        idiomas da base falsa do engano em host.env (auto ou en,pt,...; BK-Z89)
#
# Desafio anti-robô (S-0032, BK-CH40, BK-CO32), opcional: POSSESSIO_CHALLENGE_PROVIDER=native (padrão) | turnstile |
# recaptcha-v3, POSSESSIO_CHALLENGE_WHEN=under-attack (padrão) | always, POSSESSIO_CHALLENGE_SITE_KEY (pública),
# POSSESSIO_CHALLENGE_HOSTNAME (o nome que o provedor deve confirmar) e, no reCAPTCHA, POSSESSIO_CHALLENGE_ACTION.
# O segredo nunca fica no apps.env nem passa pela console: o admin grava com challenge-secret, no servidor.
#
# IP real do cliente (S-0052, BK-BAN14), opcional: POSSESSIO_EDGE_CLIENT_IP=direct (padrão) | cloudflare | proxies.
# Com cloudflare ou proxies, só as faixas do proxy (a lista da Cloudflare atualizada por provider.sh em
# $POSSESSIO_CONFIG_DIR/providers/cloudflare-ips.txt, ou a do pacote, lib/cloudflare-ips.txt; ou POSSESSIO_EDGE_PROXY_CIDRS separadas
# por vírgula) abrem conexão na borda, e o cliente é a entrada do X-Forwarded-For a POSSESSIO_EDGE_PROXY_HOPS saltos
# da direita (1 a 3; com cloudflare, sempre 1). Só faixas IPv4: a borda escuta em 0.0.0.0; deixe a origem só com
# registro A na Cloudflare, para ela conectar por IPv4.
#
# Prova de origem (S-0052, BK-BAN19), só com cloudflare: POSSESSIO_EDGE_ORIGIN_PROOF=off (padrão) | log | require.
# Com log ou require, a borda valida o certificado que a Cloudflare apresenta (Authenticated Origin Pulls, gerado por
# cloudflare.sh) contra $POSSESSIO_PKI_DIR/envoy/cloudflare-origin-ca.crt; log registra quem chega sem ele, require
# recusa no TLS. Com cloudflare o certificado da conexão nunca é o de um aparelho e não vai ao gate.
#
# Subdomínio isca (S-0066, BK-TRAP05, BK-TRAP08), opcional: POSSESSIO_EDGE_TRAP_HOST=admin.exemplo.com.br e
# POSSESSIO_EDGE_TRAP_MODE=jail (padrão) | static. Nenhuma página aponta para esse nome: quem chega nele é robô ou
# atacante. A borda manda todo pedido desse nome direto para a jaula (serviço possessio-trap, compose.trap.yaml) ou,
# em static, responde ela mesma um "não encontrado" falso; nunca passa pelo WAF, pelo gate nem pela aplicação. Cada
# pedido vira uma linha "possessio-edge trap" no log de recusas, que o fail2ban (jail possessio-trap, ban.env)
# transforma em desafio na Cloudflare por pouco tempo. O registro DNS é criado por cloudflare.sh trap apply, depois
# deste apply.
#
# Saída: 0 ok; 1 falha; 2 uso ou arquivo inválido.
# shellcheck disable=SC2154  # variáveis vêm do arquivo pela lista de chaves (load)
set -u
HERE=$(cd "$(dirname "$0")" && pwd)
BUNDLE=$(cd "$HERE/../.." && pwd)
CONF=${POSSESSIO_CONFIG_DIR:-/etc/possessio}
PKI=${POSSESSIO_PKI_DIR:-$CONF/pki}
TEMPLATE_DEFAULT="$BUNDLE/deploy/hardening/mtls/envoy-production.yaml"

die() { echo "apps: $1" >&2; exit "${2:-1}"; }
usage() { sed -n '14,27p' "$0" | sed 's/^# \{0,1\}//' >&2; exit 2; }

# Só chaves conhecidas, nunca executa o arquivo (mesma regra das respostas do assistente, BK-CD67).
KEYS='POSSESSIO_(APPS|EDGE_(CLIENT_IP|PROXY_CIDRS|PROXY_HOPS|ORIGIN_PROOF|TRAP_HOST|TRAP_MODE|SECRET_FILES)|CHALLENGE_(PROVIDER|WHEN|SITE_KEY|HOSTNAME|ACTION)|APP_[1-9]_(NAME|HOST|BACKEND_HOST|UPSTREAM|PREFIX|MODE|OWNER|SET_AT|EXPIRES|PLATFORM|RELAY|BODY_LIMIT))'
load() {
  [ -r "$1" ] || die "arquivo $1 não encontrado" 2
  while IFS= read -r l || [ -n "$l" ]; do
    case "$l" in ''|'#'*) continue ;; esac
    k=${l%%=*}; v=${l#*=}
    printf '%s\n' "$k" | grep -Eqx "$KEYS" || die "chave desconhecida: $k" 2
    printf '%s' "$v" | grep -q '[^A-Za-z0-9.:/@_+,-]' && die "valor com caractere não permitido em $k" 2
    eval "$k=\$v"  # k casou com KEYS: nome válido; v não é avaliado
  done <"$1"
}

ok() { printf '%s' "$1" | grep -Eqx "$2"; }
ISO='[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z'
# validate: o mesmo que o assistente pergunta, mais nomes e caminhos únicos e prazo de no máximo 30 dias.
validate() {
  ok "${POSSESSIO_APPS:-}" '[1-9]' || die "POSSESSIO_APPS deve ser de 1 a 9" 2
  names=" " prefixes=" " n=1
  while [ "$n" -le "$POSSESSIO_APPS" ]; do
    eval "name=\${POSSESSIO_APP_${n}_NAME:-} host=\${POSSESSIO_APP_${n}_HOST:-} up=\${POSSESSIO_APP_${n}_UPSTREAM:-} pre=\${POSSESSIO_APP_${n}_PREFIX:-}"
    eval "mode=\${POSSESSIO_APP_${n}_MODE:-monitor} owner=\${POSSESSIO_APP_${n}_OWNER:-} set=\${POSSESSIO_APP_${n}_SET_AT:-} exp=\${POSSESSIO_APP_${n}_EXPIRES:-}"
    ok "$name" '[a-z][a-z0-9-]{0,30}' || die "aplicação $n: nome inválido" 2
    ok "$host" '[A-Za-z0-9]([A-Za-z0-9-]{0,62}\.)*[A-Za-z0-9-]{1,63}' || die "aplicação $name: endereço público inválido" 2
    eval "bh=\${POSSESSIO_APP_${n}_BACKEND_HOST:-\$host}"
    # Host da aplicação (BK-WAF50): um nome exato, sem curinga, com porta opcional de 1 a 65535.
    ok "$bh" '[A-Za-z0-9]([A-Za-z0-9-]{0,62}\.)*[A-Za-z0-9-]{1,63}(:[1-9][0-9]{0,4})?' || die "aplicação $name: Host da aplicação inválido" 2
    [ ${#bh} -le 259 ] || die "aplicação $name: Host da aplicação longo demais" 2
    case "$bh" in *:*) bp=${bh##*:}; [ "$bp" -ge 1 ] && [ "$bp" -le 65535 ] || die "aplicação $name: porta do Host da aplicação fora de 1..65535" 2 ;; esac
    ok "$up" 'https?://[A-Za-z0-9.-]+(:[0-9]{1,5})?' || die "aplicação $name: destino interno inválido (http[s]://host[:porta])" 2
    port=${up##*:}
    case "$port" in *//*) ;; *) [ "$port" -ge 1 ] && [ "$port" -le 65535 ] || die "aplicação $name: porta fora de 1..65535" 2 ;; esac
    ok "$pre" '/([A-Za-z0-9._-]+/?)*' || die "aplicação $name: caminho inválido" 2
    case "$names" in *" $name "*) die "nome $name repetido" 2 ;; esac
    # O gate escolhe a rota pelo host e depois pelo caminho: o mesmo caminho só se repete em hosts diferentes.
    hk=$(printf %s "$host" | tr "[:upper:]" "[:lower:]")$pre
    case "$prefixes" in *" $hk "*) die "caminho $pre repetido em $host: o gate escolhe a rota pelo host e pelo caminho" 2 ;; esac
    names="$names$name " prefixes="$prefixes$hk "
    case "$mode" in
      enforce) ;;
      monitor|off)
        ok "$owner" '[^ @]+@[^ @]+' || die "aplicação $name: $mode precisa de dono (e-mail)" 2
        if ! ok "$set" "$ISO" || ! ok "$exp" "$ISO"; then die "aplicação $name: $mode precisa de início e prazo (UTC)" 2; fi
        d=$(days "$set" "$exp")
        if [ "$d" -lt 1 ] || [ "$d" -gt 30 ]; then die "aplicação $name: prazo de 1 a 30 dias" 2; fi ;;
      *) die "aplicação $name: modo $mode desconhecido (enforce, monitor, off)" 2 ;;
    esac
    eval "plat=\${POSSESSIO_APP_${n}_PLATFORM:-}"
    case "$plat" in
      ''|iis-aspnet|php) ;;
      *) die "aplicação $name: plataforma $plat desconhecida (iis-aspnet, php ou vazio)" 2 ;;
    esac
    # Segundo salto (BK-RY31): block só com a rota em enforce. Em monitor ou off o gate assina a marca com checks
    # failed, e qualquer um que fale com o gate pela borda consegue uma; o relay em block recusa essas marcas.
    eval "relay=\${POSSESSIO_APP_${n}_RELAY:-observe}"
    case "$relay" in
      observe|off) ;;
      block) [ "$mode" = enforce ] || die "aplicação $name: relay em block exige MODE=enforce" 2 ;;
      *) die "aplicação $name: relay $relay desconhecido (observe, block ou off)" 2 ;;
    esac
    # Limite de corpo (BK-UL01, BK-UL02): bytes em decimal, sem zero à esquerda, de 1024 a 1048576 (o teto duro).
    eval "lim=\${POSSESSIO_APP_${n}_BODY_LIMIT:-65536}"
    ok "$lim" '[1-9][0-9]{3,6}' || die "aplicação $name: limite de corpo $lim inválido (bytes, de 1024 a 1048576)" 2
    if [ "$lim" -lt 1024 ] || [ "$lim" -gt 1048576 ]; then die "aplicação $name: limite de corpo $lim fora de 1024..1048576 bytes" 2; fi
    n=$((n + 1))
  done
  validate_clientip
  validate_challenge
  validate_trap "$names"
  case "${POSSESSIO_EDGE_SECRET_FILES:-off}" in off|jail|notfound) ;; *) die "POSSESSIO_EDGE_SECRET_FILES: off, jail ou notfound" 2 ;; esac
}

# validate_trap: o nome isca é um subdomínio exato, em minúsculas, que não é o nome de nenhuma aplicação e cujo
# primeiro rótulo não entrega a isca (a mesma regra do go/ban ValidTrapHost, BK-TRAP02).
TRAP_GIVEAWAY='trap|honey|decoy|canary|isca|armadilha|possessio|deceive|engano|jail|jaula|tarpit|bait|fake'
validate_trap() {
  th=${POSSESSIO_EDGE_TRAP_HOST:-}
  if [ -z "$th" ]; then
    [ -z "${POSSESSIO_EDGE_TRAP_MODE:-}" ] || die "POSSESSIO_EDGE_TRAP_MODE só com POSSESSIO_EDGE_TRAP_HOST" 2
    return 0
  fi
  ok "$th" '([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.){2,}[a-z]{2,63}' || die "POSSESSIO_EDGE_TRAP_HOST: um subdomínio em minúsculas, como admin.exemplo.com.br" 2
  [ ${#th} -le 253 ] || die "POSSESSIO_EDGE_TRAP_HOST longo demais" 2
  printf '%s\n' "${th%%.*}" | grep -Eq "$TRAP_GIVEAWAY" && die "POSSESSIO_EDGE_TRAP_HOST: o primeiro nome entrega a isca; use algo com cara de real (admin, staging, api-old)" 2
  n=1
  while [ "$n" -le "$POSSESSIO_APPS" ]; do
    eval "h=\$POSSESSIO_APP_${n}_HOST"
    [ "$(printf '%s' "$h" | tr '[:upper:]' '[:lower:]')" != "$th" ] || die "POSSESSIO_EDGE_TRAP_HOST é o nome da aplicação $n: a isca precisa de um nome só dela" 2
    n=$((n + 1))
  done
  case "${POSSESSIO_EDGE_TRAP_MODE:-jail}" in jail|static) ;; *) die "POSSESSIO_EDGE_TRAP_MODE: jail ou static" 2 ;; esac
}

# cidr_ok CIDR: IPv4 a.b.c.d/8..32 com octetos até 255 (a borda escuta só IPv4). Prefixo mais largo que /8 é recusado:
# confiar em meio mundo como proxy deixaria qualquer um forjar o cliente.
cidr_ok() {
  printf '%s\n' "$1" | awk -F/ '
    NF != 2 || $2 !~ /^[0-9]+$/ { exit 1 }
    $1 ~ /^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$/ { split($1, o, "."); for (i = 1; i <= 4; i++) if (o[i] > 255) exit 1; exit !($2 >= 8 && $2 <= 32) }
    { exit 1 }'
}
validate_clientip() {
  cip=${POSSESSIO_EDGE_CLIENT_IP:-direct}
  case "$cip" in
    direct) [ -z "${POSSESSIO_EDGE_PROXY_CIDRS:-}${POSSESSIO_EDGE_PROXY_HOPS:-}" ] || die "POSSESSIO_EDGE_PROXY_* só com cloudflare ou proxies" 2 ;;
    cloudflare)
      [ -z "${POSSESSIO_EDGE_PROXY_CIDRS:-}" ] || die "com cloudflare as faixas vêm de lib/cloudflare-ips.txt" 2
      case "${POSSESSIO_EDGE_PROXY_HOPS:-1}" in 1) ;; *) die "com cloudflare o salto é 1 (a Cloudflare conecta direto na borda)" 2 ;; esac ;;
    proxies)
      [ -n "${POSSESSIO_EDGE_PROXY_CIDRS:-}" ] || die "proxies precisa de POSSESSIO_EDGE_PROXY_CIDRS" 2
      ok "${POSSESSIO_EDGE_PROXY_HOPS:-1}" '[1-3]' || die "POSSESSIO_EDGE_PROXY_HOPS de 1 a 3" 2
      c=0
      for x in $(printf '%s' "$POSSESSIO_EDGE_PROXY_CIDRS" | tr ',' ' '); do
        cidr_ok "$x" || die "faixa de proxy inválida ou larga demais: $x" 2
        c=$((c + 1))
      done
      [ "$c" -ge 1 ] && [ "$c" -le 32 ] || die "de 1 a 32 faixas de proxy" 2 ;;
    *) die "POSSESSIO_EDGE_CLIENT_IP: direct, cloudflare ou proxies" 2 ;;
  esac
  case "${POSSESSIO_EDGE_ORIGIN_PROOF:-off}" in
    off) ;;
    log|require) [ "$cip" = cloudflare ] || die "POSSESSIO_EDGE_ORIGIN_PROOF só com POSSESSIO_EDGE_CLIENT_IP=cloudflare" 2 ;;
    *) die "POSSESSIO_EDGE_ORIGIN_PROOF: off, log ou require" 2 ;;
  esac
}

# validate_challenge: provedor, quando, chave pública e nome; o segredo fica em $CONF/secrets/challenge-secret.
validate_challenge() {
  case "${POSSESSIO_CHALLENGE_WHEN:-under-attack}" in under-attack|always) ;; *) die "POSSESSIO_CHALLENGE_WHEN: under-attack ou always" 2 ;; esac
  case "${POSSESSIO_CHALLENGE_PROVIDER:-native}" in
    native) [ -z "${POSSESSIO_CHALLENGE_SITE_KEY:-}${POSSESSIO_CHALLENGE_HOSTNAME:-}${POSSESSIO_CHALLENGE_ACTION:-}" ] \
      || die "POSSESSIO_CHALLENGE_SITE_KEY, _HOSTNAME e _ACTION só com turnstile ou recaptcha-v3" 2 ;;
    turnstile|recaptcha-v3)
      ok "${POSSESSIO_CHALLENGE_SITE_KEY:-}" '[A-Za-z0-9_-]{10,128}' || die "POSSESSIO_CHALLENGE_SITE_KEY inválida (a chave pública do site)" 2
      [ -z "${POSSESSIO_CHALLENGE_HOSTNAME:-}" ] || ok "$POSSESSIO_CHALLENGE_HOSTNAME" '[A-Za-z0-9]([A-Za-z0-9-]{0,62}\.)*[A-Za-z0-9-]{1,63}' \
        || die "POSSESSIO_CHALLENGE_HOSTNAME inválido" 2
      if [ "$POSSESSIO_CHALLENGE_PROVIDER" = recaptcha-v3 ]; then
        ok "${POSSESSIO_CHALLENGE_ACTION:-}" '[A-Za-z0-9_/]{1,64}' || die "reCAPTCHA precisa de POSSESSIO_CHALLENGE_ACTION" 2
      else
        [ -z "${POSSESSIO_CHALLENGE_ACTION:-}" ] || die "POSSESSIO_CHALLENGE_ACTION só com recaptcha-v3" 2
      fi ;;
    *) die "POSSESSIO_CHALLENGE_PROVIDER: native, turnstile ou recaptcha-v3" 2 ;;
  esac
}

# challenge_json: o bloco "challenge" do gate (postura lida da camada de runtime do L7, como no Compose).
challenge_json() {
  p=${POSSESSIO_CHALLENGE_PROVIDER:-native}
  host=""; [ -n "${POSSESSIO_CHALLENGE_HOSTNAME:-}" ] && host=",\"hostname\":\"$POSSESSIO_CHALLENGE_HOSTNAME\""
  ext=""
  case "$p" in
    turnstile) ext=",\"turnstile\":{\"siteKey\":\"$POSSESSIO_CHALLENGE_SITE_KEY\"$host}" ;;
    recaptcha-v3) ext=",\"recaptchaV3\":{\"siteKey\":\"$POSSESSIO_CHALLENGE_SITE_KEY\",\"action\":\"$POSSESSIO_CHALLENGE_ACTION\"$host}" ;;
  esac
  printf '{ "when": "%s", "provider": "%s", "postureRuntimeRoot": "/etc/envoy/runtime"%s }' "${POSSESSIO_CHALLENGE_WHEN:-under-attack}" "$p" "$ext"
}

# challenge_secret: lê o segredo sem eco e grava 0400 para o gate (65532), que o recebe como segredo do Compose.
challenge_secret() {
  [ "$(id -u)" = 0 ] || die "rode como root (sudo)"
  f="$CONF/secrets/challenge-secret"
  [ -d "$CONF/secrets" ] || die "$CONF/secrets não existe: este servidor ainda não foi instalado pelo assistente"
  if [ -t 0 ]; then printf 'segredo do Turnstile ou do reCAPTCHA (não aparece): ' >&2; trap 'stty echo' INT TERM; stty -echo; fi
  IFS= read -r s; rc=$?
  if [ -t 0 ]; then stty echo; echo >&2; fi
  [ "$rc" = 0 ] && [ -n "$s" ] || die "nada lido"
  printf '%s' "$s" | grep -Eqx '[A-Za-z0-9_-]{20,200}' || die "o segredo tem um formato inesperado; nada gravado"
  old=$(umask); umask 077
  if ! { printf '%s\n' "$s" >"$f.tmp" && chown 65532:65532 "$f.tmp" && chmod 0400 "$f.tmp" && mv -f "$f.tmp" "$f"; }; then die "não consegui gravar $f"; fi
  umask "$old"; s=""
  echo "apps: segredo gravado em $f (0400, conta do gate); recriando o gate"
  "$BUNDLE/deploy/hardening/compose/start.sh" --force-recreate gate || die "o gate não subiu: confira o segredo e o provedor no apps.env"
}

# deceive_langs LISTA: POSSESSIO_DECEIVE_LANGS em host.env, o mesmo formato que o assistente de instalação grava
# (BK-Z89): auto, ou códigos separados por vírgula entre os 13 idiomas. Troca a linha que existe ou acrescenta.
LANGS_RE='auto|(en|pt|es|zh|fr|ru|id|de|ja|tr|vi|it|pl)(,(en|pt|es|zh|fr|ru|id|de|ja|tr|vi|it|pl))*'
deceive_langs() {
  [ "$(id -u)" = 0 ] || die "rode como root (sudo)"
  ok "$1" "$LANGS_RE" || die "idiomas: auto ou códigos separados por vírgula (en pt es zh fr ru id de ja tr vi it pl)" 2
  h="$CONF/host.env"
  [ -f "$h" ] || die "$h não existe: este servidor ainda não foi instalado pelo assistente"
  # cópia com o mesmo dono e modo, reescrita e trocada de uma vez
  if ! cp -p "$h" "$h.tmp" || ! { grep -v '^POSSESSIO_DECEIVE_LANGS=' "$h" || true; printf 'POSSESSIO_DECEIVE_LANGS=%s\n' "$1"; } >"$h.tmp" || ! mv -f "$h.tmp" "$h"; then
    rm -f "$h.tmp"; die "não consegui gravar $h"
  fi
  echo "apps: POSSESSIO_DECEIVE_LANGS=$1 em $h; vale na próxima subida da pilha"
}

# SECRET_RE: caminhos de arquivo sensível (.git, .env, dump, backup, credencial, chave) que nenhum visitante legítimo
# pede (S-0066, BK-TRAP13). É a mesma expressão (RE2) da jaula em go/deceive/zone (SecretPathPattern), conferida por
# teste: um só lugar decide o que é caminho sensível. Não mexer sem mexer no Go.
SECRET_RE='(?i)^/(.*/)?(\.(git|svn|hg|bzr)(/.*)?|\.env(\.[a-z0-9_-]+)?|\.(aws|ssh)/.+|(id_rsa|id_dsa|id_ecdsa|id_ed25519)|\.(htpasswd|git-credentials|npmrc|pgpass|DS_Store)|\.?(wp-config|config|configuration|settings|local_settings|database|db)\.php(\.(bak|old|save|orig|swp|txt|dist|1)|~)|(backup|backups|site|www|web|db|database|dump|html|public_html|wwwroot|data|old)\.(zip|tar|tar\.gz|tgz|sql|sql\.gz))$|^/[^/]+\.sql(\.gz)?$'

# trap_cluster: o destino possessio_trap (jaula), na rede trap interna. Usado pelo subdomínio isca e pelo desvio de
# arquivos sensíveis; emitido uma vez só.
trap_cluster() {
  printf '%s' "    # Jaula do engano (S-0066): só a borda e o possessio-trap na rede trap, interna.
    - name: possessio_trap
      type: STRICT_DNS
      connect_timeout: 1s
      circuit_breakers: { thresholds: [ { max_connections: 256, max_pending_requests: 64, max_requests: 256, max_retries: 0 } ] }
      load_assignment:
        cluster_name: possessio_trap
        endpoints:
          - lb_endpoints:
              - endpoint: { address: { socket_address: { address: trap, port_value: 9195 } } }
"
}

# secret_lines: SECRET_RT é a rota de arquivo sensível injetada em cada host virtual de aplicação, antes das rotas
# dela (depois do bloco early), de modo que /.git, /.env, dump e backup nunca cheguem ao WAF, ao gate nem à aplicação.
# POSSESSIO_EDGE_SECRET_FILES=off (padrão) | jail (vai à jaula, que goteja o arquivo falso) | notfound (404 barato da
# borda). Em jail reusa o cluster possessio_trap e o cabeçalho que leva o endereço (BK-TRAP09).
secret_lines() {
  SECRET_RT="" SECRET_NEEDS_TRAP=0
  case "${POSSESSIO_EDGE_SECRET_FILES:-off}" in
    off) return 0 ;;
    notfound)
      SECRET_RT="                        # Arquivo sensível (S-0066, BK-TRAP13): não chega ao WAF, ao gate nem à aplicação.
                        - match: { safe_regex: { regex: '$SECRET_RE' } }
                          direct_response: { status: 404 }
                          typed_per_filter_config:
                            envoy.filters.http.ext_proc:
                              \"@type\": type.googleapis.com/envoy.extensions.filters.http.ext_proc.v3.ExtProcPerRoute
                              disabled: true
                            envoy.filters.http.ext_authz:
                              \"@type\": type.googleapis.com/envoy.extensions.filters.http.ext_authz.v3.ExtAuthzPerRoute
                              disabled: true
" ;;
    jail)
      SECRET_NEEDS_TRAP=1
      SECRET_RT="                        # Arquivo sensível (S-0066, BK-TRAP13): vai à jaula, que entrega um falso devagar; nunca à aplicação.
                        - match: { safe_regex: { regex: '$SECRET_RE' } }
                          route: { cluster: possessio_trap, timeout: 120s }
                          typed_per_filter_config:
                            envoy.filters.http.ext_proc:
                              \"@type\": type.googleapis.com/envoy.extensions.filters.http.ext_proc.v3.ExtProcPerRoute
                              disabled: true
                            envoy.filters.http.ext_authz:
                              \"@type\": type.googleapis.com/envoy.extensions.filters.http.ext_authz.v3.ExtAuthzPerRoute
                              disabled: true
                          request_headers_to_add:
                            - header: { key: possessio-trap-client, value: \"%DOWNSTREAM_REMOTE_ADDRESS_WITHOUT_PORT%\" }
                              append_action: OVERWRITE_IF_EXISTS_OR_ADD
" ;;
  esac
}

# trap_lines: o host virtual da isca (BK-TRAP08) e, em jail, o destino possessio_trap. Sem WAF nem gate (ext_proc
# e ext_authz desligados no host virtual), nunca um cluster de aplicação. O endereço que a borda decidiu vai à jaula
# num cabeçalho que a borda sempre reescreve (BK-TRAP09). TLOG é o filtro da linha "trap" no log de recusas.
TRAP_PAGE='<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\"><title>404 Not Found</title></head><body><h1>Not Found</h1><p>The requested URL was not found on this server.</p></body></html>'
trap_lines() {
  TRAP_VH="" TLOG='"false"'
  th=${POSSESSIO_EDGE_TRAP_HOST:-}
  [ -n "$th" ] || return 0
  TLOG="\"xds.virtual_host_name == 'possessio_trap'\""
  if [ "${POSSESSIO_EDGE_TRAP_MODE:-jail}" = jail ]; then
    act="route: { cluster: possessio_trap, timeout: 120s }"
  else
    act="direct_response: { status: 404, body: { inline_string: \"$TRAP_PAGE\" } }"
  fi
  TRAP_VH="                    # Subdomínio isca (S-0066): nenhum visitante legítimo chega aqui; vai direto à jaula.
                    - name: possessio_trap
                      domains: [\"$th\", \"$th:8443\"]
                      typed_per_filter_config:
                        envoy.filters.http.ext_proc:
                          \"@type\": type.googleapis.com/envoy.extensions.filters.http.ext_proc.v3.ExtProcPerRoute
                          disabled: true
                        envoy.filters.http.ext_authz:
                          \"@type\": type.googleapis.com/envoy.extensions.filters.http.ext_authz.v3.ExtAuthzPerRoute
                          disabled: true
                      request_headers_to_add:
                        - header: { key: possessio-trap-client, value: \"%DOWNSTREAM_REMOTE_ADDRESS_WITHOUT_PORT%\" }
                          append_action: OVERWRITE_IF_EXISTS_OR_ADD
                      routes:
$early
                        - match: { prefix: \"/\" }
                          $act
"
}

# origin_lines: exigência do certificado, CA do cliente, envio ao gate e registro de quem chega sem prova.
origin_lines() {
  REQ=false CLIENTCA=/etc/possessio/tls/device-ca.crt PEER=true OLOG='"false"'
  [ "${POSSESSIO_EDGE_CLIENT_IP:-direct}" = cloudflare ] && PEER=false
  case "${POSSESSIO_EDGE_ORIGIN_PROOF:-off}" in
    log) CLIENTCA=/etc/possessio/tls/cloudflare-origin-ca.crt OLOG='"!connection.mtls"' ;;
    require) CLIENTCA=/etc/possessio/tls/cloudflare-origin-ca.crt REQ=true ;;
  esac
}

# cf_list: faixas IPv4 da Cloudflare; a atualizada pelo provider.sh (BK-BAN25) quando existe, senão a do pacote.
# Arquivo atualizado ruim falha (nunca volta sozinho a uma lista mais antiga). Cada linha é conferida de novo
# (IPv4 /8 a /32): o arquivo decide quem pode falar pela Cloudflare.
cf_list() {
  f="$CONF/providers/cloudflare-ips.txt"
  [ -s "$f" ] || f="$HERE/lib/cloudflare-ips.txt"
  l=$(grep -Ev '^[[:space:]]*(#|$)' "$f" | grep -v ':') || return 1
  for x in $l; do cidr_ok "$x" || return 1; done
  printf '%s\n' "$l"
}

# clientip_lines: as duas linhas da borda (filter_chain_match e xff_num_trusted_hops) para o modo do arquivo.
clientip_lines() {
  cip=${POSSESSIO_EDGE_CLIENT_IP:-direct}
  case "$cip" in
    direct) MATCH='{}' HOPS=0 CFIP=""; return ;;
    cloudflare) list=$(cf_list) || die "lista da Cloudflare ausente ou inválida"; HOPS=1 CFIP=1 ;;
    proxies) list=$(printf '%s' "$POSSESSIO_EDGE_PROXY_CIDRS" | tr ',' '\n'); HOPS=${POSSESSIO_EDGE_PROXY_HOPS:-1} CFIP="" ;;
  esac
  MATCH=$(printf '%s\n' "$list" | awk -F/ 'NF == 2 { printf "%s{ address_prefix: \"%s\", prefix_len: %s }", (n++ ? ", " : ""), $1, $2 }')
  MATCH="{ direct_source_prefix_ranges: [$MATCH] }"
}
epoch() { date -u -d "$1" +%s 2>/dev/null || date -u -j -f '%Y-%m-%dT%H:%M:%SZ' "$1" +%s; }
days() { echo $(( ($(epoch "$2") - $(epoch "$1")) / 86400 )); }

render() {
  gate=$1 envoy=$2 tpl=${3:-$TEMPLATE_DEFAULT} relayc=${4:-}
  [ -r "$tpl" ] || die "modelo da borda $tpl não encontrado"
  routes="" vhosts="" clusters="" relays="" n=1 maxlim=65536
  # BK-UL01: o maior limite entre as aplicações, antes do laço; acima do padrão, toda aplicação ganha o corte no
  # ext_authz (sem corpo parcial: acima do limite é 413), porque a janela do HTTP/2 passa a ser a do maior limite e o
  # buffer do host virtual não corta o HTTP/2 (medido no Envoy 1.36).
  while [ "$n" -le "$POSSESSIO_APPS" ]; do
    eval "lim=\${POSSESSIO_APP_${n}_BODY_LIMIT:-65536}"
    [ "$lim" -gt "$maxlim" ] && maxlim=$lim
    n=$((n + 1))
  done
  n=1
  # Recusas baratas da borda (405 de método, 413 de corpo declarado acima do limite do WAF): o mesmo bloco
  # possessio-l7 early-routes do modelo vai na frente das rotas de cada aplicação (ST-745).
  early=$(awk '/# possessio-l7:begin early-routes/ { f = 1 } f { print } /# possessio-l7:end early-routes/ { exit }' "$tpl")
  [ -n "$early" ] || die "modelo da borda $tpl sem o bloco possessio-l7 early-routes"
  secret_lines
  # Chaves dos baldes de tokens (vhost) e teto de concorrência do destino (backend-breakers): os mesmos blocos do
  # modelo em cada host virtual e em cada destino de aplicação (S-0029).
  vhostl7=$(awk '/# possessio-l7:begin vhost/ { f = 1 } f { print } /# possessio-l7:end vhost/ { exit }' "$tpl")
  [ -n "$vhostl7" ] || die "modelo da borda $tpl sem o bloco possessio-l7 vhost"
  breakers=$(awk '/# possessio-l7:begin backend-breakers/ { f = 1 } f { print } /# possessio-l7:end backend-breakers/ { exit }' "$tpl")
  [ -n "$breakers" ] || die "modelo da borda $tpl sem o bloco possessio-l7 backend-breakers"
  while [ "$n" -le "$POSSESSIO_APPS" ]; do
    eval "name=\$POSSESSIO_APP_${n}_NAME host=\$POSSESSIO_APP_${n}_HOST up=\$POSSESSIO_APP_${n}_UPSTREAM pre=\$POSSESSIO_APP_${n}_PREFIX"
    eval "mode=\${POSSESSIO_APP_${n}_MODE:-monitor} owner=\${POSSESSIO_APP_${n}_OWNER:-} set=\${POSSESSIO_APP_${n}_SET_AT:-} exp=\${POSSESSIO_APP_${n}_EXPIRES:-}"
    eval "bh=\${POSSESSIO_APP_${n}_BACKEND_HOST:-\$host}"
    scheme=${up%%://*}; hp=${up#*://}; uh=${hp%%:*}; up_port=${hp##*:}
    [ "$up_port" = "$hp" ] && { [ "$scheme" = https ] && up_port=443 || up_port=80; }
    eval "plat=\${POSSESSIO_APP_${n}_PLATFORM:-}"
    eval "lim=\${POSSESSIO_APP_${n}_BODY_LIMIT:-65536}"
    m="${pre%/}/**"
    extra=""
    # Plataforma (BK-WAF47) e limite de corpo (BK-UL05): metadados do stream de ext_proc deste host virtual, que o
    # cliente não alcança. Limite fora do padrão (BK-UL01): o ext_authz manda ao gate o corpo inteiro até ele.
    meta="" perfil="" vlim="" elim=""
    [ -n "$plat" ] && meta="{ key: x-possessio-platform, value: $plat }"
    if [ "$lim" != 65536 ]; then
      meta="$meta${meta:+, }{ key: x-possessio-body-limit, value: \"$lim\" }"
      vlim="per_request_buffer_limit_bytes: $lim" elim="start: $((lim + 1)),"
    fi
    if [ -n "$meta" ]; then
      perfil="                      typed_per_filter_config:
                        envoy.filters.http.ext_proc:
                          \"@type\": type.googleapis.com/envoy.extensions.filters.http.ext_proc.v3.ExtProcPerRoute
                          overrides:
                            grpc_initial_metadata: [ $meta ]
"
    fi
    if [ "$maxlim" != 65536 ]; then
      [ -n "$perfil" ] || perfil="                      typed_per_filter_config:
"
      perfil="$perfil                        envoy.filters.http.ext_authz:
                          \"@type\": type.googleapis.com/envoy.extensions.filters.http.ext_authz.v3.ExtAuthzPerRoute
                          check_settings:
                            with_request_body: { max_request_bytes: $lim, allow_partial_message: false, pack_as_bytes: true }
"
    fi
    vh7=$vhostl7 early7=$early
    if [ -n "$vlim" ]; then
      vh7=$(printf '%s\n' "$vhostl7" | sed "s/per_request_buffer_limit_bytes: 65536/$vlim/")
      early7=$(printf '%s\n' "$early" | sed "s/start: 65537,/$elim/")
    fi
    [ "$mode" = enforce ] || extra=",\"mode\":\"$mode\",\"owner\":\"$owner\",\"setAt\":\"$set\",\"expiresAt\":\"$exp\""
    [ "$lim" = 65536 ] || extra="$extra,\"bodyLimit\":$lim"
    routes="$routes${routes:+,}
    {\"id\":\"$name\",\"match\":\"$m\",\"origin\":\"https://$host\",\"backend\":\"$name\",\"require\":\"dpop\"$extra}"
    vhosts="$vhosts                    - name: $name
                      domains: [\"$host\", \"$host:8443\"]
$vh7
$perfil                      routes:
$early7
$SECRET_RT                        - match: { prefix: \"/\" }
                          route: { cluster: app_$name, host_rewrite_literal: \"$bh\" }
"
    eval "relay=\${POSSESSIO_APP_${n}_RELAY:-observe}"
    tls=""
    if [ "$relay" != off ]; then
      # A borda fala com o relay da aplicação (HTTP/1.1 na rede interna relay); o relay fala com o destino.
      # $(...) tira a quebra final do serviço: sem a quebra explícita o próximo colaria no "deploy:" deste.
      relays="$relays${relays:+
}$(relay_service "$name" "$relay" "$up" "$host" "$([ "$lim" = 65536 ] || echo "$lim")")"
      uh=relay-$name up_port=8080 scheme=http
    fi
    [ "$scheme" = https ] && tls="      transport_socket:
        name: envoy.transport_sockets.tls
        typed_config:
          \"@type\": type.googleapis.com/envoy.extensions.transport_sockets.tls.v3.UpstreamTlsContext
          sni: $uh
"
    # Só HTTP/1.1 até a aplicação, sem HTTP/2, HTTP/3 nem negociação por ALPN (BK-WAF42).
    clusters="$clusters    - name: app_$name
      type: STRICT_DNS
      connect_timeout: 1s
$breakers
      load_assignment:
        cluster_name: app_$name
        endpoints:
          - lb_endpoints:
              - endpoint: { address: { socket_address: { address: $uh, port_value: $up_port } } }
$tls"
    n=$((n + 1))
  done
  trap_lines
  vhosts="$vhosts$TRAP_VH"
  # O cluster da jaula entra uma vez quando a isca está em jail ou quando o desvio de arquivos sensíveis está em jail.
  trapjail=0
  { [ -n "${POSSESSIO_EDGE_TRAP_HOST:-}" ] && [ "${POSSESSIO_EDGE_TRAP_MODE:-jail}" = jail ]; } && trapjail=1
  if [ "$trapjail" = 1 ] || [ "${SECRET_NEEDS_TRAP:-0}" = 1 ]; then
    clusters="$clusters$(trap_cluster)"
  fi
  cat >"$gate" <<JSON
{
  "gate": { "issuer": "https://gate.internal", "assertionLifetimeSeconds": 30 },
  "token": { "issuer": "https://login.internal/realms/possessio", "audience": "api", "jwks": { "keys": [] } },
  "dpop": { "maxAgeSeconds": 300, "skewSeconds": 60 },
  "callers": [ { "id": "edge-envoy", "edge": true } ],
  "edge": { "certificateSource": "xfcc" },
  "challenge": $(challenge_json),
  "defaultOrigin": "https://$POSSESSIO_APP_1_HOST",
  "routes": [$routes
  ]
}
JSON
  if [ -n "$relayc" ]; then
    if [ -n "$relays" ]; then relay_compose "$relays" >"$relayc"; else rm -f "$relayc"; fi
  fi
  clientip_lines
  origin_lines
  # HTTP/2 (BK-UL06): a janela de cada stream é o maior limite (o Envoy corta o corpo do HTTP/2 nela), e o número de
  # streams por conexão cai para que streams vezes janela fique em até 8 MiB por conexão, com no mínimo 8.
  streams=100
  if [ "$maxlim" -gt 65536 ]; then
    streams=$((8388608 / maxlim)); [ "$streams" -gt 100 ] && streams=100; [ "$streams" -lt 8 ] && streams=8
  fi
  VH=$vhosts CL=$clusters MAXLIM=$maxlim STREAMS=$streams MATCH=$MATCH HOPS=$HOPS CFIP=$CFIP REQ=$REQ CLIENTCA=$CLIENTCA PEER=$PEER OLOG=$OLOG TLOG=$TLOG awk '
    # BK-UL01: o ouvinte segura o maior corpo entre as aplicações; cada host virtual corta no próprio limite.
    /per_connection_buffer_limit_bytes: 65536$/ { sub(/65536$/, ENVIRON["MAXLIM"]) }
    /^ *initial_stream_window_size: 65536$/ { sub(/65536$/, ENVIRON["MAXLIM"]) }
    /^ *max_concurrent_streams: 100$/ { sub(/100$/, ENVIRON["STREAMS"]) }
    /# possessio:clientip-match/ { sub(/filter_chain_match: .*/, "filter_chain_match: " ENVIRON["MATCH"] "  # possessio:clientip-match") }
    # Cloudflare: o cliente vem do CF-Connecting-IP (só as faixas dela conectam); o Envoy não aceita a extensão junto
    # com use_remote_address nem xff_num_trusted_hops.
    /# possessio:clientip-remote/ && ENVIRON["CFIP"] != "" { sub(/use_remote_address: .*/, "use_remote_address: false  # possessio:clientip-remote") }
    /# possessio:clientip-hops/ && ENVIRON["CFIP"] != "" {
      ind = $0; sub(/[^ ].*/, "", ind)
      print ind "original_ip_detection_extensions:  # possessio:clientip-hops"
      print ind "  - name: envoy.http.original_ip_detection.custom_header"
      print ind "    typed_config:"
      print ind "      \"@type\": type.googleapis.com/envoy.extensions.http.original_ip_detection.custom_header.v3.CustomHeaderConfig"
      print ind "      header_name: cf-connecting-ip"
      next
    }
    /# possessio:clientip-hops/ { sub(/xff_num_trusted_hops: .*/, "xff_num_trusted_hops: " ENVIRON["HOPS"] "  # possessio:clientip-hops") }
    /# possessio:origin-require/ { sub(/require_client_certificate: .*/, "require_client_certificate: " ENVIRON["REQ"] "  # possessio:origin-require") }
    /# possessio:client-ca/ { sub(/trusted_ca: .*/, "trusted_ca: { filename: " ENVIRON["CLIENTCA"] " }  # possessio:client-ca") }
    /# possessio:peer-cert/ { sub(/include_peer_certificate: .*/, "include_peer_certificate: " ENVIRON["PEER"] "  # possessio:peer-cert") }
    /# possessio:origin-log/ { sub(/expression: .*/, "expression: " ENVIRON["OLOG"] "  # possessio:origin-log") }
    /# possessio:trap-log/ { sub(/expression: .*/, "expression: " ENVIRON["TLOG"] "  # possessio:trap-log") }
    /# possessio:routes-begin/ { print; printf "                  virtual_hosts:\n%s", ENVIRON["VH"]; skip = 1; next }
    /# possessio:routes-end/ { skip = 0 }
    /# possessio:backends-begin/ { print; printf "%s", ENVIRON["CL"]; skip = 1; next }
    /# possessio:backends-end/ { skip = 0 }
    !skip { print }' "$tpl" >"$envoy"
}

# relay_service NOME MODO DESTINO HOST [LIMITE]: o serviço relay-NOME do compose.relay.yaml (BK-RY30): imagem do gate (mesma
# assinatura e digest), entrypoint /possessio-relay, seccomp e AppArmor próprios (BK-RY40), redes relay (só a borda
# o chama) e legacy (só ele sai para as aplicações), JWKS público do gate e observação persistente.
relay_service() {
  # As aspas dentro de ${5:+...} num here-doc somem: o argumento opcional vai montado antes.
  bl=""; [ -z "${5:-}" ] || bl=", \"-body-limit\", \"$5\""
  cat <<SVC
  relay-$1:
    image: \${POSSESSIO_GATE_IMAGE:?referência registry/possessio/gate@sha256:... assinada}
    user: "65532:65532"
    read_only: true
    cap_drop: [ALL]
    security_opt: ["no-new-privileges:true", "seccomp=\${POSSESSIO_SECCOMP_DIR:-/etc/possessio/seccomp}/possessio-relay.json", "\${POSSESSIO_SECOPT_RELAY:-apparmor=possessio-relay}"]
    restart: unless-stopped
    logging: { driver: json-file, options: { max-size: "10m", max-file: "5" } }
    labels: { possessio.component: relay, possessio.app: $1 }
    entrypoint: ["/possessio-relay", "serve", "-mode", "$2", "-upstream", "$3", "-origin", "https://$4", "-audience", "$1", "-issuer", "https://gate.internal", "-jwks", "/etc/possessio/relay/gate-jwks.json", "-observation", "/var/lib/possessio-relay/$1.json", "-listen", "0.0.0.0:8080", "-health", "0.0.0.0:9006"$bl]
    networks: [relay, legacy]
    volumes:
      - \${POSSESSIO_CONFIG_DIR:-/etc/possessio}/relay/gate-jwks.json:/etc/possessio/relay/gate-jwks.json:ro
      - \${POSSESSIO_DATA_DIR:-/srv/possessio}/relay:/var/lib/possessio-relay
    deploy: { resources: { limits: { cpus: "1", memory: 64M, pids: 64 } } }
SVC
}

relay_compose() {
  cat <<YAML
# Gerado por deploy/container/apps.sh (relay.md, BK-RY30); não edite: apps.sh apply reescreve. start.sh soma este
# arquivo ao compose de produção quando ele existe.
services:
$1
  envoy:
    networks: [relay]
networks:
  # Interna: só a borda e os relays. A borda não está em legacy; o relay não está em edge, core nem kms.
  relay: { internal: true }
  # Saída dos relays para as aplicações; apps.sh relay-lock on corta a saída da borda pela public.
  legacy: {}
YAML
}

# relay_names: os serviços relay-NOME do arquivo, separados por espaço.
relay_names() {
  out="" n=1
  while [ "$n" -le "$POSSESSIO_APPS" ]; do
    eval "r=\${POSSESSIO_APP_${n}_RELAY:-observe} nm=\$POSSESSIO_APP_${n}_NAME"
    [ "$r" = off ] || out="$out relay-$nm"
    n=$((n + 1))
  done
  printf '%s' "${out# }"
}

# relay_lock on|off|status (BK-RY32): o relay só protege a aplicação se a borda não alcançar a aplicação por outro
# caminho. Envoy e relay saem do servidor pelo mesmo IP, então a cerca (possessio-fence) e a trava de entrada do
# Shirudo no servidor legado não os distinguem: a separação é aqui, cortando conexão nova que sai da rede public
# (a da borda) para fora dela. As respostas aos clientes seguem (conntrack). Só Docker (cadeia DOCKER-USER).
relay_lock() {
  op=$1
  bridge=$(${POSSESSIO_DOCKER:-docker} network ls -q --filter label=com.docker.compose.network=public 2>/dev/null | head -1)
  [ -n "$bridge" ] || die "rede public do compose não encontrada (a pilha está de pé? Podman não tem DOCKER-USER)"
  br="br-$(printf '%.12s' "$bridge")"
  rule="-i $br ! -o $br -m conntrack --ctstate NEW -m comment --comment possessio-relay-lock -j DROP"
  ipt=${POSSESSIO_IPTABLES:-iptables}
  # shellcheck disable=SC2086  # rule é uma lista de argumentos montada aqui
  case "$op" in
    status) if $ipt -C DOCKER-USER $rule 2>/dev/null; then echo "relay-lock: ligado ($br)"; else echo "relay-lock: desligado ($br)"; fi ;;
    on)
      [ -z "$(relay_off_apps)" ] || die "relay-lock exige relay em todas as aplicações; sem relay: $(relay_off_apps)"
      $ipt -C DOCKER-USER $rule 2>/dev/null || $ipt -I DOCKER-USER 1 $rule || die "iptables recusou a regra"
      echo "relay-lock: ligado; a borda ($br) não abre conexão para fora da rede public" ;;
    off) while $ipt -C DOCKER-USER $rule 2>/dev/null; do $ipt -D DOCKER-USER $rule || break; done; echo "relay-lock: desligado" ;;
    *) usage ;;
  esac
}

# relay_check NOME HOST: possessio-relay check no contêiner do relay da aplicação, sobre a observação gravada.
relay_check() {
  img=${POSSESSIO_GATE_IMAGE:-$(sed -n 's/^POSSESSIO_GATE_IMAGE=//p' "$BUNDLE/release.env" 2>/dev/null | head -1)}
  [ -n "$img" ] || { echo "apps: sem POSSESSIO_GATE_IMAGE (release.env)" >&2; return 1; }
  ${POSSESSIO_DOCKER:-docker} run --rm --network none --read-only --cap-drop ALL --security-opt no-new-privileges:true \
    -v "${POSSESSIO_DATA_DIR:-/srv/possessio}/relay:/var/lib/possessio-relay:ro" --entrypoint /possessio-relay \
    "$img" check -observation "/var/lib/possessio-relay/$1.json" \
    -origin "https://$2" -audience "$1" -issuer https://gate.internal
}

relay_off_apps() {
  out="" n=1
  while [ "$n" -le "$POSSESSIO_APPS" ]; do
    eval "r=\${POSSESSIO_APP_${n}_RELAY:-observe} nm=\$POSSESSIO_APP_${n}_NAME"
    [ "$r" = off ] && out="$out $nm"
    n=$((n + 1))
  done
  printf '%s' "${out# }"
}

# edge_cert_split: a borda lê o certificado público de edge.crt e apresenta envoy.crt (CA interna) ao WAF e ao gate.
# Instalações de antes da separação tinham o público gravado por cima do envoy.crt: copia o que está lá para edge.crt e
# devolve ao envoy.crt o certificado da CA interna, quando ela está no host. Roda antes de instalar uma borda gerada.
edge_cert_split() {
  d="$PKI/envoy" ca="${POSSESSIO_CA_DIR:-$CONF/ca}/envoy"
  if [ -f "$d/edge.crt" ] || [ ! -f "$d/envoy.crt" ] || [ ! -f "$d/envoy.key" ]; then return 0; fi
  if ! cp -p "$d/envoy.crt" "$d/edge.crt" || ! cp -p "$d/envoy.key" "$d/edge.key"; then
    die "não consegui separar o certificado público em $d/edge.crt"
  fi
  if [ -f "$ca/envoy.crt" ] && [ -f "$ca/envoy.key" ]; then
    if ! install -m 0644 "$ca/envoy.crt" "$d/envoy.crt" || ! install -m 0440 -o 0 -g 65532 "$ca/envoy.key" "$d/envoy.key"; then
      die "não consegui devolver o certificado interno a $d/envoy.crt"
    fi
  fi
  echo "apps: certificado público da borda separado em $d/edge.crt"
}

list() {
  n=1
  while [ "$n" -le "$POSSESSIO_APPS" ]; do
    eval "printf '  %-16s %-32s -> %-32s %-12s %-8s relay=%-8s %s\n' \"\$POSSESSIO_APP_${n}_NAME\" \"https://\$POSSESSIO_APP_${n}_HOST\" \"\$POSSESSIO_APP_${n}_UPSTREAM\" \"\$POSSESSIO_APP_${n}_PREFIX\" \"\${POSSESSIO_APP_${n}_MODE:-monitor}\" \"\${POSSESSIO_APP_${n}_RELAY:-observe}\" \"\${POSSESSIO_APP_${n}_PLATFORM:-}\""
    n=$((n + 1))
  done
  [ -z "${POSSESSIO_EDGE_TRAP_HOST:-}" ] || printf '  %-16s %-32s -> %s\n' "(isca)" "https://$POSSESSIO_EDGE_TRAP_HOST" "${POSSESSIO_EDGE_TRAP_MODE:-jail}"
}

# trap_service: POSSESSIO_TRAP em host.env (on com a isca em jail, off sem), lido pelo start.sh para somar ou não o
# compose.trap.yaml. Mesmo jeito do deceive-langs: troca a linha ou acrescenta, com o mesmo dono e modo.
trap_service() {
  h="$CONF/host.env" want=off
  [ -n "${POSSESSIO_EDGE_TRAP_HOST:-}" ] && [ "${POSSESSIO_EDGE_TRAP_MODE:-jail}" = jail ] && want=on
  [ "${POSSESSIO_EDGE_SECRET_FILES:-off}" = jail ] && want=on
  [ -f "$h" ] || { [ "$want" = off ] && return 0; die "$h não existe: este servidor ainda não foi instalado pelo assistente"; }
  if [ "$want" = on ]; then
    # estado da jaula (chave de engano e indicadores): só a conta dos serviços (65532), criado uma vez
    d="${POSSESSIO_DATA_DIR:-/srv/possessio}/trap"
    if [ ! -d "$d" ]; then
      install -d -m 0700 -o 65532 -g 65532 "$d" || die "não consegui criar $d"
    fi
  fi
  cur=$(sed -n 's/^POSSESSIO_TRAP=//p' "$h" | tail -1)
  [ "${cur:-off}" = "$want" ] && return 0
  if ! cp -p "$h" "$h.tmp" || ! { grep -v '^POSSESSIO_TRAP=' "$h" || true; printf 'POSSESSIO_TRAP=%s\n' "$want"; } >"$h.tmp" || ! mv -f "$h.tmp" "$h"; then
    rm -f "$h.tmp"; die "não consegui gravar POSSESSIO_TRAP em $h"
  fi
  echo "apps: POSSESSIO_TRAP=$want em $h"
}

cmd=${1:-}
[ "$cmd" = challenge-secret ] && { challenge_secret; exit 0; }
[ "$cmd" = deceive-langs ] && { [ $# -eq 2 ] || usage; deceive_langs "$2"; exit 0; }
[ $# -ge 2 ] || usage
file=$2
case "$cmd" in
  check) load "$file"; validate; echo "apps: $POSSESSIO_APPS aplicação(ões) válidas"; list ;;
  render) [ $# -ge 4 ] || usage; load "$file"; validate; render "$3" "$4" "${5:-}" "${6:-}" ;;
  relay-lock)
    [ "$(id -u)" = 0 ] || [ "$file" = status ] || die "rode como root (sudo)"
    op=$file; file=${3:-}; [ -n "$file" ] || usage
    load "$file"; validate; relay_lock "$op" ;;
  apply)
    [ "$(id -u)" = 0 ] || die "rode como root (sudo)"
    yes=0; [ "${3:-}" = --yes ] && yes=1
    load "$file"; validate
    tmp=$(mktemp -d "${TMPDIR:-/tmp}/possessio-apps.XXXXXX"); trap 'rm -rf "$tmp"' EXIT
    # Cópia do arquivo lido: quem edita o próprio $CONF/apps.env e aplica nele não esbarra no install (mesmo arquivo).
    cp "$file" "$tmp/apps.env" || die "não consegui ler $file"
    render "$tmp/possessio-gate.json" "$tmp/envoy.yaml" "" "$tmp/compose.relay.yaml"
    "$BUNDLE/deploy/hardening/check-edge-tls.sh" - <"$tmp/envoy.yaml" >"$tmp/check.log" 2>&1 || { cat "$tmp/check.log" >&2; die "a borda gerada não passou no check-edge-tls"; }
    relays=$(relay_names)
    echo "== o que muda em $CONF/apps.env"
    if [ -f "$CONF/apps.env" ]; then diff -u "$CONF/apps.env" "$file" || true; else echo "(primeiro arquivo)"; fi
    list
    if [ "$yes" != 1 ]; then
      printf 'aplicar e recriar envoy, gate e console? [s/N] ' >&2; read -r a </dev/tty || a=n
      case "$a" in s|S|y|Y) ;; *) die "nada mudou" ;; esac
    fi
    [ -d "$CONF" ] || die "$CONF não existe: este servidor ainda não foi instalado pelo assistente"
    if [ "${POSSESSIO_EDGE_ORIGIN_PROOF:-off}" != off ] && [ ! -s "$PKI/envoy/cloudflare-origin-ca.crt" ]; then
      die "sem $PKI/envoy/cloudflare-origin-ca.crt: rode antes cloudflare.sh origin-proof apply (a borda recusaria a Cloudflare)"
    fi
    # block só com observação que baste (BK-RY23): o próprio relay confere o arquivo que gravou em observe.
    n=1
    while [ "$n" -le "$POSSESSIO_APPS" ]; do
      eval "r=\${POSSESSIO_APP_${n}_RELAY:-observe} nm=\$POSSESSIO_APP_${n}_NAME h=\$POSSESSIO_APP_${n}_HOST"
      if [ "$r" = block ]; then
        ${POSSESSIO_RELAY_CHECK:-relay_check} "$nm" "$h" || die "aplicação $nm: relay em block recusado; deixe em observe até a observação bastar (possessio-relay check)"
      fi
      n=$((n + 1))
    done
    for f in apps.env possessio-gate.json envoy.yaml compose.relay.yaml; do
      if [ -f "$CONF/$f" ]; then cp -p "$CONF/$f" "$CONF/$f.prev" || die "não consegui guardar $CONF/$f.prev; nada mudou"; fi
    done
    edge_cert_split
    if ! install -m 0644 "$tmp/apps.env" "$CONF/apps.env" || ! install -m 0644 "$tmp/possessio-gate.json" "$CONF/possessio-gate.json" \
      || ! install -m 0644 "$tmp/envoy.yaml" "$CONF/envoy.yaml"; then die "falha ao instalar em $CONF; a anterior está em $CONF/*.prev"; fi
    trap_service
    if [ -n "$relays" ]; then
      install -m 0644 "$tmp/compose.relay.yaml" "$CONF/compose.relay.yaml" || die "falha ao instalar $CONF/compose.relay.yaml"
      install -d -m 0700 -o 65532 -g 65532 "${POSSESSIO_DATA_DIR:-/srv/possessio}/relay" || die "falha ao criar o diretório de observação dos relays"
      install -d -m 0755 "$CONF/relay" || die "falha ao criar $CONF/relay"
    else
      rm -f "$CONF/compose.relay.yaml"
    fi
    start="$BUNDLE/deploy/hardening/compose/start.sh"
    svc="envoy gate console"
    [ "$(sed -n 's/^POSSESSIO_TRAP=//p' "$CONF/host.env" 2>/dev/null | tail -1)" = on ] && svc="trap $svc"
    # shellcheck disable=SC2086  # svc é uma lista de serviços
    "$start" --force-recreate $svc || die "$svc: algum não subiu; a configuração anterior está em $CONF/*.prev"
    if [ -n "$relays" ]; then
      # JWKS público do gate, só a pública (BK-RY33): o relay confere a marca e nunca a assina.
      if ! "$start" --gate-jwks >"$tmp/gate-jwks.json" || ! grep -q '"kty":"EC"' "$tmp/gate-jwks.json"; then
        die "não consegui o JWKS do gate; os relays não sobem sem ele"
      fi
      install -m 0644 "$tmp/gate-jwks.json" "$CONF/relay/gate-jwks.json" || die "falha ao instalar o JWKS do gate"
      # shellcheck disable=SC2086  # relays é uma lista de nomes de serviço
      "$start" --force-recreate $relays envoy || die "relays não subiram; a configuração anterior está em $CONF/*.prev"
      [ -n "$(relay_off_apps)" ] || echo "apps: relay em todas as aplicações; corte a saída da borda com: sudo apps.sh relay-lock on $CONF/apps.env"
    fi
    echo "apps: aplicado; anterior guardada em $CONF/*.prev"
    # Cloudflare na frente (BK-BAN25): lista oficial atualizada agora e todo dia; sem ela, o timer sai.
    if [ "${POSSESSIO_EDGE_CLIENT_IP:-direct}" = cloudflare ]; then
      sh "$HERE/provider.sh" update || echo "apps: aviso: a lista da Cloudflare não foi atualizada agora; a borda usa a do pacote" >&2
      if [ -d /run/systemd/system ]; then sh "$HERE/provider.sh" timer on || true; fi
    elif [ -f "${POSSESSIO_SYSTEMD_DIR:-/etc/systemd/system}/possessio-provider.timer" ]; then
      sh "$HERE/provider.sh" timer off || true
    fi ;;
  refresh)
    [ "$(id -u)" = 0 ] || die "rode como root (sudo)"
    load "$file"; validate
    tmp=$(mktemp -d "${TMPDIR:-/tmp}/possessio-apps.XXXXXX"); trap 'rm -rf "$tmp"' EXIT
    render "$tmp/possessio-gate.json" "$tmp/envoy.yaml"
    if cmp -s "$tmp/envoy.yaml" "$CONF/envoy.yaml"; then echo "apps: borda sem mudança"; exit 0; fi
    "$BUNDLE/deploy/hardening/check-edge-tls.sh" - <"$tmp/envoy.yaml" >"$tmp/check.log" 2>&1 || { cat "$tmp/check.log" >&2; die "a borda gerada não passou no check-edge-tls; nada mudou"; }
    diff -u "$CONF/envoy.yaml" "$tmp/envoy.yaml" | grep '^[-+] .*clientip' || true
    if [ -f "$CONF/envoy.yaml" ]; then cp -p "$CONF/envoy.yaml" "$CONF/envoy.yaml.prev" || die "não consegui guardar $CONF/envoy.yaml.prev"; fi
    edge_cert_split
    install -m 0644 "$tmp/envoy.yaml" "$CONF/envoy.yaml" || die "falha ao instalar $CONF/envoy.yaml"
    ${POSSESSIO_EDGE_RESTART:-"$BUNDLE/deploy/hardening/compose/start.sh" --force-recreate envoy} \
      || { cp -p "$CONF/envoy.yaml.prev" "$CONF/envoy.yaml"; die "o envoy não subiu com a borda nova; a anterior voltou"; }
    echo "apps: borda atualizada (anterior em $CONF/envoy.yaml.prev)" ;;
  *) usage ;;
esac

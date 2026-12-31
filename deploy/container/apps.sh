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
# Opcional: POSSESSIO_APP_n_WEBSOCKET=on | off (padrão), WebSocket da aplicação (l7-dos.md §11, BK-WS01..WS04): o
# upgrade só numa rota dela (GET sem corpo com upgrade: websocket), destino próprio com teto de 256 conexões, 60 s de
# inatividade, 1 h por conexão, handshake passando pelo WAF (só cabeçalhos) e pelo gate. Os quadros depois do 101 não
# passam pelo WAF nem pelo gate.
# Opcional: POSSESSIO_APP_n_IDLE_TIMEOUT, segundos de 5 a 60 (padrão 15), prazo de inatividade e de resposta da rota
# da aplicação, para long polling (BK-WS05).
# Opcional: POSSESSIO_APP_n_EXTRA_METHODS=PUT,PATCH,DELETE (um, dois ou os três), os métodos que esta aplicação usa além
# de GET, HEAD, POST e OPTIONS; sem ela, o WAF recusa os três (regra 911100 do CRS, BK-WAF72). O conteúdo segue
# inspecionado. Vai ao WAF como metadado do stream desta aplicação.
# Dele saem a configuração do gate (uma rota por aplicação) e a da borda (um host virtual e um destino por aplicação).
# O assistente de instalação escreve o primeiro apps.env; a console prepara os seguintes; quem aplica é um admin
# no servidor da proteção, com este comando. A console nunca escreve aqui.
#
#   apps.sh check  ARQ                      confere o arquivo e lista as aplicações
#   apps.sh render ARQ GATE.json ENVOY.yaml [MODELO] [RELAY.yaml]   gera as configurações (sem root); RELAY.yaml
#                                           recebe o compose dos relays, ou é apagado se nenhuma aplicação tem relay
#   sudo apps.sh apply ARQ [--yes] [--allow-demote]  mostra a diferença, gera, confere a borda, guarda a anterior,
#                                           instala em /etc/possessio e recria envoy, gate, console e os relays; rota em
#                                           bloqueio que voltaria para observação só com --allow-demote (BK-CD89)
#   sudo apps.sh promote APP|--all [--yes|--force]  põe a aplicação em bloqueio agora (BK-CD81): mostra quantos
#                                           pedidos a observação deixou passar e o bloqueio recusaria, e segue pelo
#                                           apply. Com menos de POSSESSIO_PROMOTE_MIN_REQUESTS (1000) pedidos da rota no
#                                           log do gate, avisa; --yes recusa, --force promove assim mesmo
#   sudo apps.sh demote APP|--all [--days N] [--owner EMAIL] [--yes]   volta a aplicação para observação, com dono e
#                                           prazo (14 dias, no máximo 30). --print nos dois só mostra o arquivo novo,
#                                           sem root e sem mudar nada
#   sudo apps.sh undo [--yes]               desfaz o último promote ou demote: volta o apps.env de antes, byte a byte
#                                           (modo, dono e prazo de cada aplicação), se ninguém o mudou depois
#   sudo apps.sh refresh /etc/possessio/apps.env   gera de novo só a borda (lista do fornecedor atualizada) e,
#                                           se mudou, confere, guarda a anterior e recria só o envoy
#   sudo apps.sh csp-edge [--check] off|open|closed [APP=open|closed ...]  põe ou tira o filtro do possessio-csp na
#                                           borda (BK-CP73), com o modo de cada host virtual; 0 sem mudança, 10 se mudou
#                                           (--check: mudaria, sem escrever). O start.sh chama e recria o envoy
#   sudo apps.sh egress-edge [--check] [APP=open|closed ...]  põe a guarda de saída (S-0038) só nessas aplicações; sem
#                                           nenhuma, tira. Mesmas saídas do csp-edge. O start.sh chama e recria o envoy
#   sudo apps.sh relay-lock on|off|status ARQ  corta a saída da borda (Docker, DOCKER-USER): com relay em todas as
#                                           aplicações, só o relay alcança a rede das aplicações (BK-RY32)
#   sudo apps.sh host-fw ARQ [--apply]      aplicação neste host: mostra (ou aplica) a regra do firewall que libera só a
#                                           rede dos contêineres para a porta dela (BK-CD73)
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
# Fornecedor atrás dos proxies (BK-PM39), só com proxies: POSSESSIO_EDGE_PROVIDER=cloudflare quando quem conecta nesses
# proxies é a Cloudflare (um túnel, um balanceador atrás dela). O modelo positivo do WAF passa a tratar os cabeçalhos que
# a Cloudflare acrescenta como dela, e não do cliente; com POSSESSIO_EDGE_CLIENT_IP=cloudflare já é assim. Sem a
# declaração eles seguem desconhecidos.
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
usage() { sed -n '29,56p' "$0" | sed 's/^# \{0,1\}//' >&2; exit 2; }

# Teto de aplicações (BK-CD92): POSSESSIO_APPS_MAX, o mesmo número de go/applimit.
# shellcheck disable=SC1091  # lib/apps-max.sh: POSSESSIO_APPS_MAX, apps_index_ok
. "$HERE/lib/apps-max.sh"
# Só chaves conhecidas, nunca executa o arquivo (mesma regra das respostas do assistente, BK-CD67).
KEYS='POSSESSIO_(APPS|EDGE_(CLIENT_IP|PROXY_CIDRS|PROXY_HOPS|PROVIDER|ORIGIN_PROOF|TRAP_HOST|TRAP_MODE|SECRET_FILES)|CHALLENGE_(PROVIDER|WHEN|SITE_KEY|HOSTNAME|ACTION)|APP_[1-9][0-9]{0,2}_(NAME|HOST|BACKEND_HOST|UPSTREAM|PREFIX|MODE|OWNER|SET_AT|EXPIRES|PLATFORM|RELAY|BODY_LIMIT|WEBSOCKET|IDLE_TIMEOUT|EXTRA_METHODS))'
load() {
  [ -r "$1" ] || die "arquivo $1 não encontrado" 2
  # Confere todas as chaves e valores de uma vez (um grep e um awk, não dois por linha: com 128 aplicações são mais
  # de mil linhas); depois só atribui.
  body=$(grep -Ev '^(#|$)' "$1")
  bk=$(printf '%s\n' "$body" | sed 's/=.*//' | grep -nEvx "$KEYS" | head -1)
  [ -z "$bk" ] || die "chave desconhecida: ${bk#*:}" 2
  bv=$(printf '%s\n' "$body" | awk '{ k = $0; sub(/=.*/, "", k); v = substr($0, length(k) + 2); if (v ~ /[^A-Za-z0-9.:\/@_+,-]/) { print k; exit } }')
  [ -z "$bv" ] || die "valor com caractere não permitido em $bv" 2
  while IFS= read -r l; do
    [ -n "$l" ] || continue
    k=${l%%=*}
    # shellcheck disable=SC2034  # v é lido pelo eval abaixo
    v=${l#*=}
    case "$k" in ''|*[!A-Z0-9_]*) die "chave desconhecida: $k" 2 ;; esac  # já conferida acima; de novo, sem custo
    case "$k" in POSSESSIO_APP_[1-9]*) ki=${k#POSSESSIO_APP_}; ki=${ki%%_*}; [ "$ki" -le "$POSSESSIO_APPS_MAX" ] || die "chave $k: índice acima do teto de $POSSESSIO_APPS_MAX aplicações" 2 ;; esac
    eval "$k=\$v"  # k casou com KEYS: nome válido; v não é avaliado
  done <<EOF
$body
EOF
}

ok() { printf '%s' "$1" | grep -Eqx "$2"; }
ISO='[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z'
# validate: o mesmo que o assistente pergunta, mais nomes e caminhos únicos e prazo de no máximo 30 dias.
validate() {
  ok "${POSSESSIO_APPS:-}" "$APPS_COUNT_RE" || die "POSSESSIO_APPS deve ser de 1 a $POSSESSIO_APPS_MAX (veio ${POSSESSIO_APPS:-vazio})" 2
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
    # WebSocket (BK-WS01) e prazo de inatividade (BK-WS05): só on/off; segundos inteiros de 5 a 60, sem zero à esquerda.
    eval "ws=\${POSSESSIO_APP_${n}_WEBSOCKET:-off} idle=\${POSSESSIO_APP_${n}_IDLE_TIMEOUT:-15}"
    case "$ws" in on|off) ;; *) die "aplicação $name: WEBSOCKET $ws inválido (on ou off)" 2 ;; esac
    if ! ok "$idle" '[1-9][0-9]?' || [ "$idle" -lt 5 ] || [ "$idle" -gt 60 ]; then
      die "aplicação $name: IDLE_TIMEOUT $idle inválido (segundos, de 5 a 60)" 2
    fi
    # Métodos além dos quatro de toda aplicação (BK-WAF72, BK-WAF73): só estes três, cada um uma vez.
    eval "mts=\${POSSESSIO_APP_${n}_EXTRA_METHODS:-}"
    if [ -n "$mts" ]; then
      ok "$mts" '(PUT|PATCH|DELETE)(,(PUT|PATCH|DELETE)){0,2}' && [ -z "$(printf '%s\n' "$mts" | tr ',' '\n' | sort | uniq -d)" ] ||
        die "aplicação $name: EXTRA_METHODS $mts inválido (PUT, PATCH e DELETE, separados por vírgula, sem repetir)" 2
    fi
    n=$((n + 1))
  done
  validate_clientip
  validate_challenge
  validate_trap "$names"
  # Com a jaula já de pé pela isca, a procura por .env e .git nas aplicações também vai para ela, salvo escolha
  # escrita no arquivo (BK-TRAP24). A mesma regra está na console (EdgeClient.secretFiles).
  if [ -z "${POSSESSIO_EDGE_SECRET_FILES:-}" ] && [ -n "${POSSESSIO_EDGE_TRAP_HOST:-}" ] && [ "${POSSESSIO_EDGE_TRAP_MODE:-jail}" = jail ]; then
    POSSESSIO_EDGE_SECRET_FILES=jail
  fi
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
  case "${POSSESSIO_EDGE_PROVIDER:-}" in
    '') ;;
    cloudflare) [ "$cip" != direct ] || die "POSSESSIO_EDGE_PROVIDER só com proxies (com clientes diretos qualquer um poria os cabeçalhos)" 2 ;;
    *) die "POSSESSIO_EDGE_PROVIDER: só cloudflare" 2 ;;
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
# teste: um só lugar decide o que é caminho sensível. Não mexer sem mexer no Go. Com a isca em jail o desvio vale
# também em observação (BK-TRAP24), então só entra o que nenhuma página real serve: .env só com sufixo de ambiente
# ou de cópia (nunca .env.js, .env.json), backup e dump só na raiz ou numa pasta backup/dump/db/sql da raiz (nunca
# /datasets/data.zip).
SECRET_RE='(?i)^/((.*/)?(\.(git|svn|hg|bzr)(/.*)?|\.env(rc|(\.(local|dev|development|prod|production|stage|staging|test|example|sample|dist|bak|backup|old|save))*)|\.(aws|ssh)/.+|(id_rsa|id_dsa|id_ecdsa|id_ed25519)|\.(htpasswd|git-credentials|npmrc|pgpass|DS_Store)|\.?(wp-config|config|configuration|settings|local_settings|database|db)\.php(\.(bak|old|save|orig|swp|txt|dist|1)|~))|((backups?|dumps?|db|sql)/)?((backup|backups|site|www|web|db|database|dump|html|public_html|wwwroot|data|old)\.(zip|tar|tar\.gz|tgz)|[^/]+\.sql(\.gz)?))$'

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
# borda). Sem a chave e com a isca em jail, vale jail (validate, BK-TRAP24). Em jail reusa o cluster possessio_trap e o cabeçalho que leva o endereço (BK-TRAP09).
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

# enroll_lines: com a matrícula de aparelhos ligada (POSSESSIO_ENROLL_DEVICES=on no ambiente ou no host.env, BK-CD78),
# o host virtual do nome público da matrícula e o destino possessio_enroll na rede devices, interna. Sem o gate (quem
# chega aqui ainda não tem aparelho no cadastro: o possessio-enroll confere token, prova DPoP e atestação), com o WAF,
# os limites de taxa e as recusas baratas de todo host virtual, e só /v1/. A borda apaga o X-Possessio-Device-Cert que
# o cliente mandar e escreve o certificado que ela mesma validou no TLS (vazio sem certificado); o possessio-enroll só
# aceita esse cabeçalho de quem apresenta o certificado interno do Envoy e o confere de novo contra a CA de aparelhos.
hostenv() { sed -n "s/^$1=//p" "${POSSESSIO_HOST_ENV:-$CONF/host.env}" 2>/dev/null | tail -1; }
enroll_lines() {
  ENROLL_VH="" ENROLL_CL=""
  dv=${POSSESSIO_ENROLL_DEVICES:-$(hostenv POSSESSIO_ENROLL_DEVICES)}
  case "${dv:-off}" in
    off) return 0 ;;
    on) ;;
    *) die "POSSESSIO_ENROLL_DEVICES desconhecido: $dv (use on ou off)" 2 ;;
  esac
  dh=${POSSESSIO_ENROLL_DEVICES_HOST:-$(hostenv POSSESSIO_ENROLL_DEVICES_HOST)}
  ok "$dh" '[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)+' \
    || die "POSSESSIO_ENROLL_DEVICES_HOST inválido: '$dh' (devices.sh setup)" 2
  n=1
  while [ "$n" -le "$POSSESSIO_APPS" ]; do
    eval "h=\$POSSESSIO_APP_${n}_HOST"
    [ "$h" != "$dh" ] || die "POSSESSIO_ENROLL_DEVICES_HOST igual ao endereço da aplicação $n ($dh): a matrícula precisa de um nome próprio" 2
    n=$((n + 1))
  done
  [ "${POSSESSIO_EDGE_TRAP_HOST:-}" != "$dh" ] || die "POSSESSIO_ENROLL_DEVICES_HOST igual ao subdomínio isca ($dh)" 2
  ENROLL_VH="                    # Matrícula de aparelhos (compose-enroll fase A, BK-CD78): sem o gate, com o WAF e os limites.
                    - name: possessio_enroll
                      domains: [\"$dh\", \"$dh:8443\"]
$vhostl7
                      typed_per_filter_config:
                        envoy.filters.http.ext_authz:
                          \"@type\": type.googleapis.com/envoy.extensions.filters.http.ext_authz.v3.ExtAuthzPerRoute
                          disabled: true
                      routes:
$early
                        - match: { prefix: \"/v1/\" }
                          route: { cluster: possessio_enroll, timeout: 15s }
                          request_headers_to_remove: [x-possessio-device-cert]
                          request_headers_to_add:
                            - header: { key: x-possessio-device-cert, value: \"%DOWNSTREAM_PEER_CERT%\" }
                              append_action: OVERWRITE_IF_EXISTS_OR_ADD
                        - match: { prefix: \"/\" }
                          direct_response: { status: 404 }
"
  ENROLL_CL="    # Matrícula de aparelhos (BK-CD78): só a borda e o possessio-enroll na rede devices, interna; mTLS pela CA interna.
    - name: possessio_enroll
      type: STRICT_DNS
      connect_timeout: 1s
      circuit_breakers: { thresholds: [ { max_connections: 256, max_pending_requests: 64, max_requests: 256, max_retries: 0 } ] }
      load_assignment:
        cluster_name: possessio_enroll
        endpoints:
          - lb_endpoints:
              - endpoint: { address: { socket_address: { address: enroll, port_value: 9443 } } }
      transport_socket:
        name: envoy.transport_sockets.tls
        typed_config:
          \"@type\": type.googleapis.com/envoy.extensions.transport_sockets.tls.v3.UpstreamTlsContext
          sni: enroll
          common_tls_context:
            tls_params: { tls_minimum_protocol_version: TLSv1_3, tls_maximum_protocol_version: TLSv1_3, ecdh_curves: [X25519MLKEM768] }
            tls_certificates:
              - certificate_chain: { filename: /etc/possessio/tls/envoy.crt }
                private_key: { filename: /etc/possessio/tls/envoy.key }
            validation_context:
              trusted_ca: { filename: /etc/possessio/tls/ca.crt }
              match_typed_subject_alt_names:
                - san_type: URI
                  matcher: { exact: \"spiffe://example.org/possessio/enroll\" }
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
    # Métodos declarados (BK-WAF72): o mesmo caminho.
    eval "mts=\${POSSESSIO_APP_${n}_EXTRA_METHODS:-}"
    [ -z "$mts" ] || meta="$meta${meta:+, }{ key: x-possessio-methods, value: \"$mts\" }"
    # Fornecedor na frente (BK-PM39): só quando a cadeia de filtros só aceita as faixas dele, ou as dos proxies e o
    # operador declarou quem está atrás deles.
    if [ "${POSSESSIO_EDGE_CLIENT_IP:-direct}" = cloudflare ] || [ "${POSSESSIO_EDGE_PROVIDER:-}" = cloudflare ]; then
      meta="$meta${meta:+, }{ key: x-possessio-provider, value: cloudflare }"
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
    # Prazo de inatividade (BK-WS05): fora do padrão (15 s, o do gerenciador e o da rota do Envoy), vira prazo de resposta
    # e de inatividade da rota da aplicação; as outras rotas e o gerenciador ficam como estão.
    eval "ws=\${POSSESSIO_APP_${n}_WEBSOCKET:-off} idle=\${POSSESSIO_APP_${n}_IDLE_TIMEOUT:-15}"
    rto=""
    [ "$idle" = 15 ] || rto=", timeout: ${idle}s, idle_timeout: ${idle}s"
    # WebSocket (BK-WS01..WS04): o upgrade só nesta rota, nunca no gerenciador de conexões. Só GET sem corpo com
    # upgrade: websocket; o WAF vê os cabeçalhos do handshake (sem corpo, com o metadado que diz isso) e o gate também;
    # destino próprio, sem prazo de resposta, 60 s de inatividade, 1 h por conexão e balde de handshake por endereço.
    wsrt=""
    if [ "$ws" = on ]; then
      wsrt="                        # possessio:websocket-route (BK-WS01..WS04)
                        - match: { prefix: \"/\", headers: [ { name: \":method\", string_match: { exact: GET } }, { name: upgrade, string_match: { exact: websocket, ignore_case: true } }, { name: content-length, present_match: true, invert_match: true }, { name: transfer-encoding, present_match: true, invert_match: true } ] }
                          route:
                            cluster: app_${name}_ws
                            host_rewrite_literal: \"$bh\"
                            timeout: 0s
                            idle_timeout: 60s
                            max_stream_duration: { max_stream_duration: 3600s }
                            upgrade_configs: [ { upgrade_type: websocket, enabled: true } ]
                          typed_per_filter_config:
                            envoy.filters.http.ext_proc:
                              \"@type\": type.googleapis.com/envoy.extensions.filters.http.ext_proc.v3.ExtProcPerRoute
                              overrides:
                                processing_mode: { request_header_mode: SEND, request_body_mode: NONE, request_trailer_mode: SKIP, response_header_mode: SKIP, response_body_mode: NONE, response_trailer_mode: SKIP }
                                grpc_initial_metadata: [ $meta${meta:+, }{ key: x-possessio-upgrade, value: websocket } ]
                            possessio.l7.limit:
                              \"@type\": type.googleapis.com/envoy.extensions.filters.http.local_ratelimit.v3.LocalRateLimit
                              stat_prefix: possessio_ws_handshake
                              stage: 0
                              vh_rate_limits: INCLUDE
                              filter_enabled: { default_value: { numerator: 100, denominator: HUNDRED } }
                              filter_enforced: { default_value: { numerator: 100, denominator: HUNDRED } }
                              always_consume_default_token_bucket: false
                              max_dynamic_descriptors: 20000
                              token_bucket: { max_tokens: 200, tokens_per_fill: 100, fill_interval: 1s }
                              descriptors:
                              - entries: [ { key: remote_address } ]
                                token_bucket: { max_tokens: 10, tokens_per_fill: 1, fill_interval: 1s }
"
    fi
    routes="$routes${routes:+,}
    {\"id\":\"$name\",\"match\":\"$m\",\"origin\":\"https://$host\",\"backend\":\"$name\",\"require\":\"dpop\"$extra}"
    vhosts="$vhosts                    - name: $name
                      domains: [\"$host\", \"$host:8443\"]
$vh7
$perfil                      routes:
$early7
$SECRET_RT$wsrt                        - match: { prefix: \"/\" }
                          route: { cluster: app_$name, host_rewrite_literal: \"$bh\"$rto }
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
    # BK-WS04: destino só dos WebSockets da aplicação, no mesmo endereço; conexões longas não tomam o teto HTTP dela, e
    # o excesso é 503 só para WebSocket novo.
    [ "$ws" = on ] && clusters="$clusters    - name: app_${name}_ws
      type: STRICT_DNS
      connect_timeout: 1s
      circuit_breakers:
        thresholds:
        - priority: DEFAULT
          max_connections: 256
          max_pending_requests: 64
          max_requests: 256
          max_retries: 0
          track_remaining: true
      per_connection_buffer_limit_bytes: 32768
      load_assignment:
        cluster_name: app_${name}_ws
        endpoints:
          - lb_endpoints:
              - endpoint: { address: { socket_address: { address: $uh, port_value: $up_port } } }
$tls"
    n=$((n + 1))
  done
  trap_lines
  vhosts="$vhosts$TRAP_VH"
  enroll_lines
  vhosts="$vhosts$ENROLL_VH" clusters="$clusters$ENROLL_CL"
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
  # Hosts virtuais e destinos vão por arquivo, não pelo ambiente: com muitas aplicações passam de 128 KiB, o teto de uma
  # variável de ambiente no Linux (MAX_ARG_STRLEN), e o awk nem começaria (E2BIG).
  # Sem a quebra final (o destino da jaula vem de $(...)), a linha seguinte do modelo continua colada, como sempre foi.
  { printf '%s' "$vhosts" >"$envoy.vh" && printf '%s' "$clusters" >"$envoy.cl"; } || die "não consegui escrever ao lado de $envoy"
  vhnl=0 clnl=0
  case "$vhosts" in *"
") vhnl=1 ;; esac
  case "$clusters" in *"
") clnl=1 ;; esac
  VHF=$envoy.vh CLF=$envoy.cl VHNL=$vhnl CLNL=$clnl MAXLIM=$maxlim STREAMS=$streams MATCH=$MATCH HOPS=$HOPS CFIP=$CFIP REQ=$REQ CLIENTCA=$CLIENTCA PEER=$PEER OLOG=$OLOG TLOG=$TLOG awk '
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
    # cat_file ARQ NL: o arquivo como está; sem quebra final (NL 0), a última linha fica sem ela.
    function cat_file(f, nl,   l, prev, have) {
      while ((getline l < f) > 0) { if (have) print prev; prev = l; have = 1 }
      close(f)
      if (have) printf "%s%s", prev, (nl ? "\n" : "")
    }
    /# possessio:routes-begin/ { print; printf "                  virtual_hosts:\n"; cat_file(ENVIRON["VHF"], ENVIRON["VHNL"]); skip = 1; next }
    /# possessio:routes-end/ { skip = 0 }
    /# possessio:backends-begin/ { print; cat_file(ENVIRON["CLF"], ENVIRON["CLNL"]); skip = 1; next }
    /# possessio:backends-end/ { skip = 0 }
    !skip { print }' "$tpl" >"$envoy"
  rc=$?
  rm -f "$envoy.vh" "$envoy.cl"
  [ "$rc" = 0 ] || die "não consegui gerar $envoy"
}

# JSON lido caractere a caractere: o host não tem jq. Texto que não é JSON termina o awk com 1.
JSON_AWK='
  function ws() { while (p <= n && index(" \t\r\n", substr(s, p, 1))) p++ }
  function str(  b, c) { # a string que começa em p, com as aspas
    b = p; if (substr(s, p, 1) != "\"") return ""
    for (p++; p <= n; p++) { c = substr(s, p, 1); if (c == "\\") p++; else if (c == "\"") { p++; return substr(s, b, p - b) } }
    return ""
  }
  function val(  b, c, d, st) { # o valor que começa em p, até a vírgula ou a chave deste nível
    b = p; d = 0
    while (p <= n) {
      c = substr(s, p, 1)
      if (c == "\"") { if (str() == "") return ""; continue }
      if (c == "{" || c == "[") st[++d] = c
      else if (c == "}" || c == "]") { if (d == 0) break; if ((c == "}") != (st[d] == "{")) return ""; d-- }
      else if (c == "," && d == 0) break
      p++
    }
    if (d) return ""
    c = substr(s, b, p - b); sub(/[ \t\r\n]+$/, "", c); return c
  }
  function obj(t, V, K,   k, v, c, m) { # V[chave] = valor; K[1..] = chaves na ordem; devolve quantas, ou sai com 1
    s = t; n = length(s); p = 1; m = 0; ws(); if (substr(s, p++, 1) != "{") exit 1
    for (;;) {
      ws(); k = str(); if (k == "" || k in V) exit 1
      ws(); if (substr(s, p++, 1) != ":") exit 1
      ws(); v = val(); if (v == "") exit 1
      V[k] = v; K[++m] = k; c = substr(s, p++, 1)
      if (c == "}") break
      if (c != ",") exit 1
    }
    ws(); if (p <= n) exit 1
    return m
  }
  function arr(t, A,   v, c, m) { # A[1..] = itens
    s = t; n = length(s); p = 1; m = 0; if (substr(s, p++, 1) != "[") exit 1
    ws(); if (substr(s, p, 1) == "]") return 0
    for (;;) {
      ws(); v = val(); if (v == "") exit 1
      A[++m] = v; c = substr(s, p++, 1)
      if (c == "]") break
      if (c != ",") exit 1
    }
    return m
  }
  function file(f,   t, l) { t = ""; while ((getline l < f) > 0) t = t l "\n"; return t }
'

# route_modes GATE.json: "id modo" de cada rota, uma por linha; rota sem "mode" é enforce, como o gate a lê.
route_modes() {
  awk "$JSON_AWK"'
    function plain(t) { return substr(t, 2, length(t) - 2) }
    BEGIN {
      obj(file(ARGV[1]), O, OK); if (!("\"routes\"" in O)) exit
      x = arr(O["\"routes\""], B)
      for (i = 1; i <= x; i++) { split("", V); split("", K); obj(B[i], V, K); print plain(V["\"id\""]), ("\"mode\"" in V) ? plain(V["\"mode\""]) : "enforce" }
    }' "$1"
}

# keep_gate ARQ: no gate.json recém-gerado, só rotas, origem padrão e desafio são do apps.env; o resto que o arquivo em
# uso já diz (emissor e chaves do provedor de identidade, chamadores, cadastro de passkeys) fica, e as rotas que o
# operador acrescentou à mão também (BK-CD88). Arquivo ilegível é recusado.
keep_gate() {
  cur="$CONF/possessio-gate.json"; [ -s "$cur" ] || return 0
  if ! awk "$JSON_AWK"'
    function warn(t) { print "apps: aviso: " t > "/dev/stderr" }
    function routes(new, old,   A, B, V, K, i, x, m, id, now, out) { # as geradas, mais as que o operador pôs à mão
      out = substr(new, 1, length(new) - 1); sub(/[ \t\r\n]+$/, "", out)
      m = arr(new, A)
      for (i = 1; i <= m; i++) { split("", V); split("", K); obj(A[i], V, K); now[V["\"id\""]] = 1 }
      x = arr(old, B)
      for (i = 1; i <= x; i++) {
        split("", V); split("", K); obj(B[i], V, K); id = V["\"id\""]
        if (id in was) continue # gerada; o modo dela é assunto da trava do apply (BK-CD89)
        if ((id in now) || (("\"backend\"" in V) && !(V["\"backend\""] in now))) { warn("a rota " id ", posta à mão, saiu: a aplicação dela mudou"); continue }
        out = out ",\n    " B[i]
      }
      return out "\n  ]"
    }
    BEGIN {
      a = obj(file(ARGV[1]), G, GK); b = obj(file(ARGV[2]), O, OK); own["\"routes\""] = own["\"defaultOrigin\""] = own["\"challenge\""] = 1
      # As aplicações do apps.env em uso dizem quais rotas foram geradas e quais são do operador. Índice de 1 a 3
      # dígitos (BK-CD92), sem intervalo na expressão: o mawk antigo não tem.
      while ((getline l < ARGV[3]) > 0) if (match(l, /^POSSESSIO_APP_[1-9][0-9]*_NAME=/)) was["\"" substr(l, RLENGTH + 1) "\""] = 1
      if ("\"routes\"" in O) G["\"routes\""] = routes(G["\"routes\""], O["\"routes\""])
      out = "{"
      for (i = 1; i <= a; i++) { k = GK[i]; out = out (i > 1 ? "," : "") "\n  " k ": " (!(k in own) && k in O ? O[k] : G[k]) }
      for (i = 1; i <= b; i++) { k = OK[i]; if (!(k in G)) out = out ",\n  " k ": " O[k] }
      print out "\n}"
    }' "$1" "$cur" "$CONF/apps.env" >"$1.keep"; then
    rm -f "$1.keep"; die "$cur não é um JSON que eu consiga ler; corrija-o (ou tire-o do lugar para gerar um novo). Nada mudou"
  fi
  mv -f "$1.keep" "$1"
}

# csp_edge MODO ARQ ["APP=MODO ..."]: a borda de ARQ com o filtro do possessio-csp (BK-CP70, BK-CP73) em MODO, na saída
# padrão. Só mexe nos trechos possessio-csp:begin/end, então serve também para uma borda gerada por versão anterior: tira
# os que houver e, se MODO não é off, põe o endereço de relatórios em cada host virtual, o filtro entre o WAF e o gate e
# o destino. open = sem o serviço a página passa (só observação: não há proteção a perder); closed = 503, como o WAF.
# Cada APP=MODO vale no host virtual APP (ExtProcPerRoute, overrides.failure_mode_allow): a aplicação que barra fica
# closed sem levar as outras junto quando o serviço cai. Lê o arquivo duas vezes: a primeira só vê quais hosts virtuais
# já têm typed_per_filter_config (um segundo, no mesmo mapa, seria chave repetida).
csp_edge() {
  MODE=$1 APPS=${3:-} awk '
    function put(ind, s,   n, L, i) { n = split(s, L, "\n"); for (i = 1; i <= n; i++) print ind L[i] }
    function vh(md, p) { return p "possessio.csp:\n" p "  \"@type\": " q "filters.http.ext_proc.v3.ExtProcPerRoute\n" p "  overrides: { failure_mode_allow: " (md == "open" ? "true" : "false") " }" }
    BEGIN {
      m = ENVIRON["MODE"]; q = "type.googleapis.com/envoy.extensions."
      n = split(ENVIRON["APPS"], A, " "); for (i = 1; i <= n; i++) { split(A[i], kv, "="); want[kv[1]] = kv[2] }
      bucket = "\n      stat_prefix: possessio_csp_report\n      token_bucket: { max_tokens: 400, tokens_per_fill: 200, fill_interval: 1s }\n      filter_enabled: { default_value: { numerator: 100, denominator: HUNDRED } }\n      filter_enforced: { default_value: { numerator: 100, denominator: HUNDRED } }"
      route = "# possessio-csp:begin route\n# BK-CP21: relatórios do navegador. O possessio-csp responde; nada chega ao WAF, ao gate nem à aplicação, e o balde\n# é da rota: relatório não gasta o limite por IP de quem navega.\n" \
        "- match: { path: \"/__possessio/csp-report\" }\n  direct_response: { status: 404 }\n  per_request_buffer_limit_bytes: 16384\n  typed_per_filter_config:\n" \
        "    envoy.filters.http.ext_proc:\n      \"@type\": " q "filters.http.ext_proc.v3.ExtProcPerRoute\n      disabled: true\n" \
        "    envoy.filters.http.ext_authz:\n      \"@type\": " q "filters.http.ext_authz.v3.ExtAuthzPerRoute\n      disabled: true\n" \
        "    possessio.l7.limit:\n      \"@type\": " q "filters.http.local_ratelimit.v3.LocalRateLimit" bucket "\n" \
        "    possessio.l7.limit_paranoia:\n      \"@type\": " q "filters.http.local_ratelimit.v3.LocalRateLimit" bucket "\n# possessio-csp:end route"
      filter = "# possessio-csp:begin filter\n# S-0054, BK-CP70..CP73: " (m == "open" ? "só observação, sem o serviço a página passa" : "há política em vigor, sem o serviço é 503") "\n" \
        "- name: possessio.csp\n  typed_config:\n    \"@type\": " q "filters.http.ext_proc.v3.ExternalProcessor\n" \
        "    grpc_service:\n      envoy_grpc: { cluster_name: possessio_csp }\n      timeout: 0.25s\n" \
        "    failure_mode_allow: " (m == "open" ? "true" : "false") "\n    status_on_error: { code: ServiceUnavailable }\n    message_timeout: 0.5s\n    allow_mode_override: true\n" \
        "    mutation_rules: { allow_all_routing: false, allow_envoy: false, disallow_system: true, disallow_is_error: true }\n    processing_mode:\n" \
        "      request_header_mode: SEND\n      request_body_mode: NONE\n      request_trailer_mode: SKIP\n      response_header_mode: SEND\n      response_body_mode: NONE\n      response_trailer_mode: SKIP\n# possessio-csp:end filter"
      cluster = "# possessio-csp:begin cluster\n- name: possessio_csp\n  type: STRICT_DNS\n  connect_timeout: 0.25s\n  lb_policy: ROUND_ROBIN\n  round_robin_lb_config:\n    slow_start_config: { slow_start_window: 20s, min_weight_percent: { value: 5 } }\n  common_lb_config: { ignore_new_hosts_until_first_hc: true }\n  health_checks:\n    - { timeout: 1s, interval: 1s, no_traffic_interval: 1s, unhealthy_threshold: 2, healthy_threshold: 1, grpc_health_check: {} }\n  circuit_breakers:\n    thresholds:\n    - priority: DEFAULT\n      max_connections: 64\n      max_pending_requests: 256\n      max_requests: 2560\n" \
        "  typed_extension_protocol_options:\n    envoy.extensions.upstreams.http.v3.HttpProtocolOptions:\n      \"@type\": " q "upstreams.http.v3.HttpProtocolOptions\n      explicit_http_config: { http2_protocol_options: {} }\n" \
        "  transport_socket:\n    name: envoy.transport_sockets.tls\n    typed_config:\n      \"@type\": " q "transport_sockets.tls.v3.UpstreamTlsContext\n      sni: csp\n      common_tls_context:\n        alpn_protocols: [h2]\n" \
        "        tls_params: { tls_minimum_protocol_version: TLSv1_3, tls_maximum_protocol_version: TLSv1_3, ecdh_curves: [X25519MLKEM768] }\n" \
        "        tls_certificates:\n          - certificate_chain: { filename: /etc/possessio/tls/envoy.crt }\n            private_key: { filename: /etc/possessio/tls/envoy.key }\n" \
        "        validation_context:\n          trusted_ca: { filename: /etc/possessio/tls/ca.crt }\n          match_typed_subject_alt_names:\n            - san_type: URI\n              matcher: { exact: \"spiffe://example.org/possessio/csp\" }\n" \
        "  load_assignment:\n    cluster_name: possessio_csp\n    endpoints:\n      - lb_endpoints:\n          - endpoint: { address: { socket_address: { address: csp, port_value: 9193 } } }\n# possessio-csp:end cluster"
    }
    /^ *# possessio-csp:begin / { skip = 1 }
    skip { if (/^ *# possessio-csp:end /) skip = 0; next }
    { ind = $0; sub(/[^ ].*/, "", ind) }
    # host virtual corrente: o "- name:" logo antes de "domains:"; termina numa linha menos indentada que o "- name:"
    /^ *[^ #]/ && cur != "" && length(ind) < vind - 2 { cur = "" }
    /^ *- name: / { last = $3 }
    /^ *domains: / { cur = last; vind = length(ind) }
    NR == FNR { if (cur != "" && length(ind) == vind && /^ *typed_per_filter_config:/) own[cur] = 1; next }
    FNR == 1 { cur = ""; last = "" }
    m != "off" && /^ *- name: envoy\.filters\.http\.ext_authz$/ { put(ind, filter); f++ }
    m != "off" && /^ *- name: possessio_waf$/ { put(ind, cluster); c++ }
    { print }
    m != "off" && /# possessio-l7:end early-routes$/ { put(ind, route); r++ }
    m != "off" && /^ *domains: / && (cur in want) && !own[cur] { put(ind, "# possessio-csp:begin vhost " cur " " want[cur] "\ntyped_per_filter_config:\n" vh(want[cur], "  ") "\n# possessio-csp:end vhost") }
    m != "off" && /^ *typed_per_filter_config:/ && length(ind) == vind && (cur in want) && own[cur] { put(ind "  ", "# possessio-csp:begin vhost " cur " " want[cur] "\n" vh(want[cur], "") "\n# possessio-csp:end vhost") }
    END { if (skip || (m != "off" && (f != 1 || c != 1 || !r))) exit 1 }' "$2" "$2"
}

# csp_mode ARQ: como o filtro está nessa borda (off, open ou closed)
csp_mode() {
  [ -f "$1" ] || { echo off; return; }
  awk '/# possessio-csp:begin filter/ { f = 1; m = "closed" } f && /failure_mode_allow: true/ { m = "open" } /# possessio-csp:end filter/ { f = 0 } END { print m ? m : "off" }' "$1"
}

# csp_apps ARQ: o modo de cada host virtual que o filtro tem nessa borda, "APP=MODO ..."
csp_apps() {
  [ -f "$1" ] || return 0
  awk '/^ *# possessio-csp:begin vhost / { printf "%s%s=%s", s, $4, $5; s = " " }' "$1"
}

# keep_csp ARQ: a borda recém-gerada leva o filtro como ele está na instalada; quem o põe ou tira é o start.sh.
keep_csp() {
  m=$(csp_mode "$CONF/envoy.yaml"); [ "$m" = off ] && return 0
  if csp_edge "$m" "$1" "$(csp_apps "$CONF/envoy.yaml")" >"$1.csp"; then mv -f "$1.csp" "$1"
  else die "não consegui manter o filtro do possessio-csp na borda gerada"; fi
}

# swap_edge ARQ NOVO QUEM: troca a borda instalada em ARQ e sai com 10; igual sai com 0; com $check, só diz.
swap_edge() {
  cmp -s "$2" "$1" && exit 0
  [ -z "$check" ] || exit 10
  "$BUNDLE/deploy/hardening/check-edge-tls.sh" - <"$2" >"$tmp/check.log" 2>&1 || { cat "$tmp/check.log" >&2; die "a borda com $3 não passou no check-edge-tls; nada mudou"; }
  # Marca antes de trocar o arquivo: se a recriação do Envoy falhar depois, o próximo start.sh ainda recria (o arquivo
  # já estará igual e o comando sairia 0). Quem tira a marca é o start.sh, depois do Envoy recriado.
  : >"$CONF/envoy-recreate.pending" || die "não consegui marcar a recriação do Envoy em $CONF"
  if ! { cp -p "$1" "$1.csp-prev" && install -m 0644 "$2" "$1"; }; then die "falha ao instalar $1"; fi
  exit 10
}

# egress_edge ARQ "APP=open|closed ...": a borda com a guarda de saída (S-0038, BK-QC10, BK-QC18) só no host virtual dessas
# aplicações; lista vazia a tira. São dois filtros, os dois desligados (disabled), e cada host virtual liga um: open (só
# observação) liga o possessio.egress_observe, com observability_mode (o Envoy manda a cópia de cada pedaço sem esperar
# resposta e ignora o que o serviço disser) e failure_mode_allow: true; closed (alguma relação em bloqueio) liga o
# possessio.egress, síncrono, message_timeout 0.5s e 503 sem o serviço. Cada um manda o seu modo no initial_metadata
# (x-possessio-egress-mode: observe ou enforce), e é só ele que diz ao serviço se pode recusar. Ficam depois do ext_authz, para ver o contexto que
# o gate assinou. O síncrono pede o corpo pela resposta de cada troca (mode_override), nunca BUFFERED, que responderia 500 a
# uma página maior que o buffer; o de observação manda pedido e resposta em STREAMED, o único modo de corpo que ele aceita,
# e o serviço só guarda o formulário de login e a resposta coberta. Roda sobre um arquivo sem o bloco da guarda: quem mexe
# no possessio-csp tira este antes.
egress_edge() {
  APPS=${2:-} awk '
    function put(ind, s,   n, L, i) { n = split(s, L, "\n"); for (i = 1; i <= n; i++) print ind L[i] }
    function vh(md, p) { return p (md == "open" ? "possessio.egress_observe" : "possessio.egress") ":\n" p "  \"@type\": " q "filters.http.ext_proc.v3.ExtProcPerRoute\n" p "  overrides: { failure_mode_allow: " (md == "open" ? "true" : "false") " }" }
    # BK-WS07: na rota de WebSocket da aplicação a guarda de saída fica desligada (os quadros depois do 101 não são
    # inspecionados, ST-1300); a rota é mais específica que o host virtual, então vence o que ele liga.
    function wsoff(p) { return p "possessio.egress: { \"@type\": " q "filters.http.ext_proc.v3.ExtProcPerRoute, disabled: true }\n" p "possessio.egress_observe: { \"@type\": " q "filters.http.ext_proc.v3.ExtProcPerRoute, disabled: true }" }
    BEGIN {
      q = "type.googleapis.com/envoy.extensions."
      n = split(ENVIRON["APPS"], A, " "); for (i = 1; i <= n; i++) { split(A[i], kv, "="); want[kv[1]] = kv[2] }
      on = n > 0
      om = "request_header_mode: SEND, response_header_mode: SEND, request_trailer_mode: SKIP, response_trailer_mode: SKIP"
      filter = "# possessio-egress:begin filter\n# S-0038, BK-QC13: desligado aqui, ligado no host virtual de cada aplicação com guarda de saída.\n" \
        "- name: possessio.egress\n  disabled: true\n  typed_config:\n    \"@type\": " q "filters.http.ext_proc.v3.ExternalProcessor\n" \
        "    grpc_service:\n      envoy_grpc: { cluster_name: possessio_egress }\n      initial_metadata: [ { key: x-possessio-egress-mode, value: enforce } ]\n" \
        "    failure_mode_allow: false\n    status_on_error: { code: ServiceUnavailable }\n    message_timeout: 0.5s\n    allow_mode_override: true\n    allowed_override_modes:\n" \
        "    - { " om ", request_body_mode: BUFFERED_PARTIAL, response_body_mode: NONE }\n" \
        "    - { " om ", request_body_mode: NONE, response_body_mode: STREAMED }\n" \
        "    - { " om ", request_body_mode: NONE, response_body_mode: BUFFERED_PARTIAL }\n" \
        "    mutation_rules: { allow_all_routing: false, allow_envoy: false, disallow_system: true, disallow_is_error: true, allow_expression: { regex: \"^accept-encoding$\" } }\n    processing_mode:\n" \
        "      request_header_mode: SEND\n      request_body_mode: NONE\n      request_trailer_mode: SKIP\n      response_header_mode: SEND\n      response_body_mode: NONE\n      response_trailer_mode: SKIP\n" \
        "# S-0038, BK-QC18: a observação não espera o serviço; message_timeout não vale aqui, deferred_close_timeout segura o stream.\n" \
        "- name: possessio.egress_observe\n  disabled: true\n  typed_config:\n    \"@type\": " q "filters.http.ext_proc.v3.ExternalProcessor\n" \
        "    grpc_service:\n      envoy_grpc: { cluster_name: possessio_egress }\n      initial_metadata: [ { key: x-possessio-egress-mode, value: observe } ]\n" \
        "    failure_mode_allow: true\n    observability_mode: true\n    deferred_close_timeout: 5s\n    processing_mode:\n" \
        "      request_header_mode: SEND\n      request_body_mode: STREAMED\n      request_trailer_mode: SKIP\n      response_header_mode: SEND\n      response_body_mode: STREAMED\n      response_trailer_mode: SKIP\n# possessio-egress:end filter"
      cluster = "# possessio-egress:begin cluster\n- name: possessio_egress\n  type: STRICT_DNS\n  connect_timeout: 0.25s\n  circuit_breakers:\n    thresholds:\n    - priority: DEFAULT\n      max_connections: 64\n      max_pending_requests: 256\n      max_requests: 2560\n" \
        "  typed_extension_protocol_options:\n    envoy.extensions.upstreams.http.v3.HttpProtocolOptions:\n      \"@type\": " q "upstreams.http.v3.HttpProtocolOptions\n      explicit_http_config: { http2_protocol_options: {} }\n" \
        "  transport_socket:\n    name: envoy.transport_sockets.tls\n    typed_config:\n      \"@type\": " q "transport_sockets.tls.v3.UpstreamTlsContext\n      sni: egress\n      common_tls_context:\n        alpn_protocols: [h2]\n" \
        "        tls_params: { tls_minimum_protocol_version: TLSv1_3, tls_maximum_protocol_version: TLSv1_3, ecdh_curves: [X25519MLKEM768] }\n" \
        "        tls_certificates:\n          - certificate_chain: { filename: /etc/possessio/tls/envoy.crt }\n            private_key: { filename: /etc/possessio/tls/envoy.key }\n" \
        "        validation_context:\n          trusted_ca: { filename: /etc/possessio/tls/ca.crt }\n          match_typed_subject_alt_names:\n            - san_type: URI\n              matcher: { exact: \"spiffe://example.org/possessio/egress\" }\n" \
        "  load_assignment:\n    cluster_name: possessio_egress\n    endpoints:\n      - lb_endpoints:\n          - endpoint: { address: { socket_address: { address: egress, port_value: 9193 } } }\n# possessio-egress:end cluster"
    }
    /^ *# possessio-egress:begin / { skip = 1 }
    skip { if (/^ *# possessio-egress:end /) skip = 0; next }
    { ind = $0; sub(/[^ ].*/, "", ind) }
    # host virtual corrente, como no csp_edge
    /^ *[^ #]/ && cur != "" && length(ind) < vind - 2 { cur = "" }
    /^ *- name: / { last = $3 }
    /^ *domains: / { cur = last; vind = length(ind) }
    NR == FNR { if (cur != "" && length(ind) == vind && /^ *typed_per_filter_config:/) own[cur] = 1; next }
    FNR == 1 { cur = ""; last = "" }
    on && /^ *- name: possessio_waf$/ { put(ind, cluster); c++ }
    { print }
    on && /# possessio-l7:end post-auth$/ { put(ind, filter); f++ }
    on && /^ *domains: / && (cur in want) && !own[cur] { put(ind, "# possessio-egress:begin vhost " cur " " want[cur] "\ntyped_per_filter_config:\n" vh(want[cur], "  ") "\n# possessio-egress:end vhost"); v++ }
    on && /^ *typed_per_filter_config:/ && length(ind) == vind && (cur in want) && own[cur] { put(ind "  ", "# possessio-egress:begin vhost " cur " " want[cur] "\n" vh(want[cur], "") "\n# possessio-egress:end vhost"); v++ }
    on && /# possessio:websocket-route/ && (cur in want) { ws = cur }
    on && ws != "" && /^ *typed_per_filter_config:/ && length(ind) > vind { put(ind "  ", "# possessio-egress:begin wsroute " ws "\n" wsoff("") "\n# possessio-egress:end wsroute"); print "apps: AVISO, aplicação " ws ": a guarda de saída fica desligada na rota de WebSocket; os quadros depois do 101 não passam por ela (BK-WS07)" >"/dev/stderr"; ws = "" }
    END { if (skip || ws != "" || (on && (f != 1 || c != 1 || v != n))) exit 1 }' "$1" "$1"
}

# egress_apps ARQ: as aplicações com guarda de saída nessa borda, "APP=MODO ..."
egress_apps() {
  [ -f "$1" ] || return 0
  awk '/^ *# possessio-egress:begin vhost / { printf "%s%s=%s", s, $4, $5; s = " " }' "$1"
}

# keep_egress ARQ: como o keep_csp, para as aplicações que a borda gerada ainda tem.
keep_egress() {
  e="" d=$(sed -n 's/^ *- name: //p' "$1")
  for a in $(egress_apps "$CONF/envoy.yaml"); do printf '%s\n' "$d" | grep -Fqx "${a%%=*}" && e="$e${e:+ }$a"; done
  [ -n "$e" ] || return 0
  if egress_edge "$1" "$e" >"$1.egress"; then mv -f "$1.egress" "$1"
  else die "não consegui manter a guarda de saída na borda gerada"; fi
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

# Aplicação no próprio host da proteção (BK-CD73, ST-1150): o firewall que o instalador liga (ufw ou firewalld,
# entrada negada) recusa o que chega das redes dos contêineres, e a borda devolve 502 sem dizer por quê. host_fw acha
# as aplicações cujo destino é este host, mostra a regra que libera só a rede por onde a aplicação sai (a do relay, ou
# a da borda sem relay) para aquela porta e, em apply, aplica essa regra e diz o que fez. POSSESSIO_HOST_FW=off em
# host.env (ou no ambiente) só avisa, sem mexer no firewall. 127.0.0.1 nunca é o host: dentro do contêiner é ele mesmo.
# local_addrs: endereços deste host, um por linha: interfaces e gateways das redes Docker.
local_addrs() {
  hostname -I 2>/dev/null | tr ' ' '\n'
  for id in $(docker network ls -q 2>/dev/null); do
    docker network inspect -f '{{range .IPAM.Config}}{{.Gateway}} {{end}}' "$id" 2>/dev/null | tr ' ' '\n'
  done
}

# container_nets NOME RELAY: faixas IPv4 das redes não internas dos contêineres que saem para a aplicação.
container_nets() {
  if [ "$2" = off ]; then set -- --filter label=possessio.component=envoy
  else set -- --filter label=possessio.component=relay --filter "label=possessio.app=$1"; fi
  for c in $(docker ps -q "$@" 2>/dev/null); do
    for id in $(docker inspect -f '{{range .NetworkSettings.Networks}}{{.NetworkID}} {{end}}' "$c" 2>/dev/null); do
      docker network inspect -f '{{if not .Internal}}{{range .IPAM.Config}}{{.Subnet}} {{end}}{{end}}' "$id" 2>/dev/null | tr ' ' '\n'
    done
  done | grep -E '^[0-9]{1,3}(\.[0-9]{1,3}){3}/[0-9]{1,2}$' | sort -u
}

# fw_rule FW FAIXA PORTA NOME: a regra exata, como o admin a digitaria.
fw_rule() {
  case "$1" in
    ufw) echo "ufw allow proto tcp from $2 to any port $3 comment possessio-app-$4" ;;
    firewalld) echo "firewall-cmd --permanent --add-rich-rule='rule family=\"ipv4\" source address=\"$2\" port port=\"$3\" protocol=\"tcp\" accept' && firewall-cmd --reload" ;;
  esac
}

fw_allow() {
  case "$1" in
    ufw) ufw allow proto tcp from "$2" to any port "$3" comment "possessio-app-$4" >/dev/null ;;
    firewalld) firewall-cmd --permanent --add-rich-rule="rule family=\"ipv4\" source address=\"$2\" port port=\"$3\" protocol=\"tcp\" accept" >/dev/null && firewall-cmd --reload >/dev/null ;;
  esac
}

# host_fw show|apply: avisa (e em apply libera) cada aplicação cujo destino é este host. Nunca falha o apply.
host_fw() {
  fw=""
  if command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -q '^Status: active'; then fw=ufw
  elif command -v firewall-cmd >/dev/null 2>&1 && [ "$(firewall-cmd --state 2>/dev/null)" = running ]; then fw=firewalld; fi
  hfw=${POSSESSIO_HOST_FW:-$(sed -n 's/^POSSESSIO_HOST_FW=//p' "$CONF/host.env" 2>/dev/null | tail -1)}
  addrs=" $(local_addrs | grep . | tr '\n' ' ') $(hostname 2>/dev/null) $(hostname -f 2>/dev/null) host.docker.internal "
  n=1
  while [ "$n" -le "$POSSESSIO_APPS" ]; do
    eval "nm=\$POSSESSIO_APP_${n}_NAME up=\$POSSESSIO_APP_${n}_UPSTREAM r=\${POSSESSIO_APP_${n}_RELAY:-observe}"
    n=$((n + 1))
    rest=${up#*://}
    case "$rest" in
      *:*) h=${rest%:*} p=${rest##*:} ;;
      *) h=$rest; case "$up" in https:*) p=443 ;; *) p=80 ;; esac ;;
    esac
    case "$h" in
      127.*|localhost)
        echo "apps: aviso: $nm aponta para $h, que dentro do contêiner é o próprio contêiner (a borda devolve 502): use o IP deste host na rede dos contêineres e faça a aplicação escutar nele" >&2
        continue ;;
    esac
    ip=$h
    case "$h" in *[!0-9.]*) ip=$(getent ahostsv4 "$h" 2>/dev/null | awk 'NR == 1 { print $1 }') ;; esac
    case "$addrs" in *" $h "*|*" ${ip:-$h} "*) ;; *) continue ;; esac
    [ -n "$fw" ] || continue
    nets=$(container_nets "$nm" "$r")
    if [ -z "$nets" ]; then
      echo "apps: aviso: $nm aponta para este host ($h:$p) e o $fw nega entrada; não achei a rede dos contêineres (a pilha está de pé?): libere a porta $p/tcp só para ela" >&2
      continue
    fi
    for net in $nets; do
      if [ "$1" = apply ] && [ "$hfw" != off ]; then
        if fw_allow "$fw" "$net" "$p" "$nm"; then
          echo "apps: $nm aponta para este host ($h:$p): liberei no $fw só a rede dos contêineres $net para a porta $p/tcp ($(fw_rule "$fw" "$net" "$p" "$nm"))"
          continue
        fi
        echo "apps: aviso: $nm: o $fw recusou a regra; aplique à mão:" >&2
      else
        echo "apps: aviso: $nm aponta para este host ($h:$p) e o $fw nega entrada vinda dos contêineres (a borda devolveria 502); libere só a rede dos contêineres para essa porta:" >&2
      fi
      echo "  sudo $(fw_rule "$fw" "$net" "$p" "$nm")" >&2
    done
  done
  return 0
}

# stale SERVIÇO CAMINHO...: 0 quando o contêiner no ar é mais velho que algum dos caminhos, ou quando não dá para saber.
# Vale também para o arquivo editado à mão e para um apply que parou no meio (BK-CD90).
stale() {
  svc_id=$(docker ps -q --filter "label=com.docker.compose.service=$1" 2>/dev/null | head -1); shift
  [ -n "$svc_id" ] && since=$(docker inspect -f '{{.State.StartedAt}}' "$svc_id" 2>/dev/null) && [ -n "$since" ] || return 0
  since=$(date -d "$since" +%s 2>/dev/null) || return 0
  for path in "$@"; do
    [ -e "$path" ] || continue
    newer=$(find "$path" -newerct "@$since" 2>/dev/null) && [ -z "$newer" ] || return 0
  done
  return 1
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

# BK-WS07: aplicação com WebSocket e guarda de saída: a rota de WebSocket fica sem a guarda (egress_edge), e o check diz.
ws_notice() {
  n=1
  while [ "$n" -le "$POSSESSIO_APPS" ]; do
    eval "w=\${POSSESSIO_APP_${n}_WEBSOCKET:-off} a=\$POSSESSIO_APP_${n}_NAME"
    [ "$w" != on ] || echo "apps: AVISO, aplicação $a: WebSocket ligado; com a guarda de saída (S-0038), a rota de WebSocket fica sem ela e os quadros depois do 101 não são inspecionados (BK-WS07)" >&2
    n=$((n + 1))
  done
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

# Troca de modo (BK-CD81): promote põe em enforce, demote volta para monitor. Parte do apps.env em vigor, muda só as
# linhas de modo da aplicação pedida e segue pelo apply, com a diferença na tela e a versão anterior guardada.
in_days() { date -u -d "+$1 days" +%Y-%m-%dT%H:%M:%SZ 2>/dev/null || date -u -v+"$1"d +%Y-%m-%dT%H:%M:%SZ; }
# Quantos pedidos da rota a observação deixou passar e o bloqueio recusaria, no log de decisões do gate.
would_refuse() {
  log="${POSSESSIO_DATA_DIR:-$(hostenv POSSESSIO_DATA_DIR)}"; log="${log:-/srv/possessio}/gate-log/decisions.log"
  [ -r "$log" ] || return 1
  awk -v r="\"route\":\"$1\"" 'index($0, r) { t++; if (index($0, "\"decision\":\"monitor-allow\"")) m++ } END { print m + 0, t + 0 }' "$log"
}
mode_change() { # <promote|demote> <aplicação|--all> [opções]; mc_*: o validate usa os nomes curtos
  act=$1; target=$2; shift 2
  mc_yes="" mc_print=0 mc_owner="" mc_days=14 mc_force=0
  while [ $# -gt 0 ]; do
    case "$1" in
      --yes) mc_yes=--yes ;;
      --force) [ "$act" = promote ] || usage; mc_force=1 mc_yes=--yes ;;
      --print) mc_print=1 ;;
      --days) [ "$act" = demote ] && [ $# -ge 2 ] || usage; mc_days=$2; shift ;;
      --owner) [ "$act" = demote ] && [ $# -ge 2 ] || usage; mc_owner=$2; shift ;;
      *) usage ;;
    esac
    shift
  done
  [ "$target" = --all ] || ok "$target" '[a-z][a-z0-9-]{0,30}' || usage
  if ! ok "$mc_days" '[1-9][0-9]?' || [ "$mc_days" -gt 30 ]; then die "prazo de 1 a 30 dias" 2; fi
  [ -z "$mc_owner" ] || ok "$mc_owner" '[A-Za-z0-9._+-]+@[A-Za-z0-9.-]+' || die "dono inválido (e-mail)" 2
  [ "$mc_print" = 1 ] || [ "$(id -u)" = 0 ] || [ -n "${POSSESSIO_APPS_APPLY:-}" ] || die "rode como root (sudo)"
  # Mínimo de pedidos observados na rota antes de bloquear sem --force; 0 desliga o mínimo, sem mudar o pacote.
  mc_min=${POSSESSIO_PROMOTE_MIN_REQUESTS:-1000}
  ok "$mc_min" '0|[1-9][0-9]{0,8}' || die "POSSESSIO_PROMOTE_MIN_REQUESTS deve ser um número" 2
  cur="$CONF/apps.env"
  load "$cur"; validate
  tmp=$(mktemp -d "${TMPDIR:-/tmp}/possessio-mode.XXXXXX"); trap 'rm -rf "$tmp"' EXIT
  cp "$cur" "$tmp/apps.env" || die "não li $cur"
  found=0 changed="" few="" n=1
  while [ "$n" -le "$POSSESSIO_APPS" ]; do
    eval "nm=\$POSSESSIO_APP_${n}_NAME m=\${POSSESSIO_APP_${n}_MODE:-monitor} ow=\${POSSESSIO_APP_${n}_OWNER:-} rl=\${POSSESSIO_APP_${n}_RELAY:-observe}"
    if [ "$target" = --all ] || [ "$target" = "$nm" ]; then
      found=1
      if [ "$act" = promote ] && [ "$m" != enforce ]; then
        set_keys "$n" MODE=enforce; changed="$changed $nm"
        if [ "$mc_print" = 0 ]; then
          if c=$(would_refuse "$nm"); then echo "$nm: ${c% *} de ${c#* } pedidos no log do gate passaram só por estar em observação; em bloqueio seriam recusados"
          else c="0 0"; echo "$nm: sem log de decisões do gate para dizer quantos pedidos seriam recusados"; fi
          [ "${c#* }" -ge "$mc_min" ] || few="$few $nm(${c#* })"
        fi
      elif [ "$act" = demote ] && [ "$m" = enforce ]; then
        [ -n "${mc_owner:-$ow}" ] || die "aplicação $nm: observação precisa de dono (--owner EMAIL)" 2
        # O segundo salto só bloqueia com a rota em bloqueio (BK-RY31): volta junto para a observação.
        [ "$rl" = block ] && set_keys "$n" RELAY=observe
        set_keys "$n" MODE=monitor "OWNER=${mc_owner:-$ow}" "SET_AT=$(in_days 0)" "EXPIRES=$(in_days "$mc_days")"; changed="$changed $nm"
      fi
    fi
    n=$((n + 1))
  done
  [ "$found" = 1 ] || die "não há aplicação $target em $cur" 2
  if [ "$mc_print" = 1 ]; then cat "$tmp/apps.env"; return 0; fi
  if [ -z "$changed" ]; then echo "apps: nada a mudar"; return 0; fi
  if [ -n "$few" ]; then
    echo "apps: ATENÇÃO: observação curta demais para saber o que o bloqueio recusa:$few pedidos no log do gate; o mínimo é $mc_min"
    if [ "$mc_force" = 1 ]; then echo "apps: --force: promovendo assim mesmo"
    elif [ -n "$mc_yes" ]; then die "nada mudou; espere mais pedidos ou use --force para promover assim mesmo" 1
    fi
  fi
  cp "$cur" "$tmp/before" || die "não li $cur"
  # O próprio demote é o afrouxamento pedido (BK-CD89); o promote só aperta.
  run_apply "$tmp/apps.env" $mc_yes --allow-demote || return 1
  # A volta (undo) é o arquivo de antes, byte a byte, e só vale enquanto o apps.env for o que este comando instalou.
  if ! install -m 0600 "$tmp/before" "$CONF/$UNDO" || ! install -m 0600 "$tmp/apps.env" "$CONF/$UNDO.after"; then
    rm -f "$CONF/$UNDO" "$CONF/$UNDO.after"
    echo "apps: aviso: não guardei a volta em $CONF/$UNDO; a versão anterior está em $CONF/apps.env.prev" >&2
  fi
  for nm in $changed; do
    if [ "$act" = promote ]; then echo "apps: $nm em bloqueio"
    else echo "apps: $nm em observação por $mc_days dia(s); depois disso volta ao bloqueio sozinha"; fi
  done
  echo "apps: para voltar exatamente ao que era: sudo $HERE/apps.sh undo"
}
# run_apply ARQ [--yes]: segue pelo apply deste script (POSSESSIO_APPS_APPLY troca o comando, só nos testes).
run_apply() {
  if [ -n "${POSSESSIO_APPS_APPLY:-}" ]; then "$POSSESSIO_APPS_APPLY" apply "$@"; else sh "$HERE/apps.sh" apply "$@"; fi
}
# undo [--yes]: volta o apps.env de antes do último promote ou demote, byte a byte, pelo apply.
UNDO=apps.env.undo
mode_undo() {
  u_yes=""
  for a in "$@"; do case "$a" in --yes) u_yes=--yes ;; *) usage ;; esac; done
  [ "$(id -u)" = 0 ] || [ -n "${POSSESSIO_APPS_APPLY:-}" ] || die "rode como root (sudo)"
  cur="$CONF/apps.env"
  if [ ! -f "$CONF/$UNDO" ] || [ ! -f "$CONF/$UNDO.after" ]; then echo "apps: nada a desfazer"; return 0; fi
  if cmp -s "$cur" "$CONF/$UNDO"; then
    rm -f "$CONF/$UNDO" "$CONF/$UNDO.after"; echo "apps: nada a desfazer (o apps.env já é o de antes)"; return 0
  fi
  cmp -s "$cur" "$CONF/$UNDO.after" || die "o apps.env mudou depois do último promote ou demote; a volta desfaria também essa mudança. Compare com $CONF/$UNDO e aplique à mão" 1
  load "$CONF/$UNDO"; validate
  tmp=$(mktemp -d "${TMPDIR:-/tmp}/possessio-mode.XXXXXX"); trap 'rm -rf "$tmp"' EXIT
  cp "$CONF/$UNDO" "$tmp/apps.env" || die "não li $CONF/$UNDO"
  run_apply "$tmp/apps.env" $u_yes --allow-demote || return 1  # desfazer um promote afrouxa de propósito (BK-CD89)
  cmp -s "$cur" "$tmp/apps.env" || die "o apply terminou, mas o apps.env não ficou igual ao de antes; a volta continua em $CONF/$UNDO" 1
  rm -f "$CONF/$UNDO" "$CONF/$UNDO.after"
  echo "apps: apps.env de volta ao que era antes do último promote ou demote"
}
# set_keys <n> CHAVE=valor...: troca a linha no lugar, ou acrescenta depois do nome da aplicação.
set_keys() {
  p="POSSESSIO_APP_$1_"; shift
  for kv in "$@"; do
    awk -v p="$p" -v k="${kv%%=*}" -v v="${kv#*=}" '
      { line[NR] = $0; if (index($0, p k "=") == 1) has = 1 }
      END { for (i = 1; i <= NR; i++) {
        if (index(line[i], p k "=") == 1) { print p k "=" v; continue }
        print line[i]; if (!has && index(line[i], p "NAME=") == 1) print p k "=" v } }' "$tmp/apps.env" >"$tmp/next" || die "não consegui preparar o arquivo novo"
    mv -f "$tmp/next" "$tmp/apps.env" || die "não consegui preparar o arquivo novo"
  done
}

cmd=${1:-}
case "$cmd" in
  promote|demote) [ $# -ge 2 ] || usage; mode_change "$@"; exit $? ;;
  undo) shift; mode_undo "$@"; exit $? ;;
esac
[ "$cmd" = challenge-secret ] && { challenge_secret; exit 0; }
[ "$cmd" = deceive-langs ] && { [ $# -eq 2 ] || usage; deceive_langs "$2"; exit 0; }
[ $# -ge 2 ] || [ "$cmd" = egress-edge ] || usage  # egress-edge sem aplicação tira o filtro
file=${2:-}
case "$cmd" in
  check) load "$file"; validate; echo "apps: $POSSESSIO_APPS aplicação(ões) válidas"; list; ws_notice ;;
  render) [ $# -ge 4 ] || usage; load "$file"; validate; render "$3" "$4" "${5:-}" "${6:-}" ;;
  csp-edge)
    shift; check=""; [ "${1:-}" = --check ] && { check=1; shift; }
    m=${1:-} f="${POSSESSIO_ENVOY_CONFIG:-$CONF/envoy.yaml}"; shift || true
    case "$m" in off|open|closed) ;; *) usage ;; esac
    for a in "$@"; do printf '%s\n' "$a" | grep -Eqx '[a-z0-9][a-z0-9._-]*=(open|closed)' || die "aplicação fora do formato id=open|closed: $a"; done
    [ "$(id -u)" = 0 ] || [ -n "${POSSESSIO_HOST_ROOT:-}" ] || die "rode como root (sudo)"
    [ "$(csp_mode "$f")" = "$m" ] && [ "$m" = off ] && exit 0
    tmp=$(mktemp -d "${TMPDIR:-/tmp}/possessio-apps.XXXXXX"); trap 'rm -rf "$tmp"' EXIT
    # O bloco da guarda de saída pode estar dentro do da CSP: sai antes e volta depois, como estava.
    { egress_edge "$f" "" >"$tmp/bare.yaml" && csp_edge "$m" "$tmp/bare.yaml" "$*" >"$tmp/csp.yaml" \
      && egress_edge "$tmp/csp.yaml" "$(egress_apps "$f")" >"$tmp/envoy.yaml"; } || die "a borda em $f não tem onde pôr o possessio-csp; gere de novo com apps.sh apply"
    swap_edge "$f" "$tmp/envoy.yaml" "o possessio-csp" ;;
  egress-edge)
    shift; check=""; [ "${1:-}" = --check ] && { check=1; shift; }
    f="${POSSESSIO_ENVOY_CONFIG:-$CONF/envoy.yaml}"
    for a in "$@"; do printf '%s\n' "$a" | grep -Eqx '[a-z][a-z0-9-]*=(open|closed)' || die "aplicação fora do formato nome=open|closed: $a"; done
    [ "$(id -u)" = 0 ] || [ -n "${POSSESSIO_HOST_ROOT:-}" ] || die "rode como root (sudo)"
    [ $# -gt 0 ] || [ -n "$(egress_apps "$f")" ] || exit 0
    tmp=$(mktemp -d "${TMPDIR:-/tmp}/possessio-apps.XXXXXX"); trap 'rm -rf "$tmp"' EXIT
    egress_edge "$f" "$*" >"$tmp/envoy.yaml" || die "a borda em $f não tem onde pôr a guarda de saída para: $*"
    swap_edge "$f" "$tmp/envoy.yaml" "a guarda de saída" ;;
  relay-lock)
    [ "$(id -u)" = 0 ] || [ "$file" = status ] || die "rode como root (sudo)"
    op=$file; file=${3:-}; [ -n "$file" ] || usage
    load "$file"; validate; relay_lock "$op" ;;
  keep-gate) [ $# = 3 ] || usage; keep_gate "$3" ;;
  apply)
    [ "$(id -u)" = 0 ] || die "rode como root (sudo)"
    yes=0 allow_demote=0
    for a in "${3:-}" "${4:-}"; do
      case "$a" in --yes) yes=1 ;; --allow-demote) allow_demote=1 ;; "") ;; *) usage ;; esac
    done
    load "$file"; validate
    tmp=$(mktemp -d "${TMPDIR:-/tmp}/possessio-apps.XXXXXX"); trap 'rm -rf "$tmp"' EXIT
    # Cópia do arquivo lido: quem edita o próprio $CONF/apps.env e aplica nele não esbarra no install (mesmo arquivo).
    cp "$file" "$tmp/apps.env" || die "não consegui ler $file"
    render "$tmp/possessio-gate.json" "$tmp/envoy.yaml" "" "$tmp/compose.relay.yaml"
    keep_csp "$tmp/envoy.yaml"
    keep_egress "$tmp/envoy.yaml"
    keep_gate "$tmp/possessio-gate.json"
    # Afrouxar não acontece por engano (BK-CD89): rota em bloqueio no gate em uso que este apply voltaria para observação
    # para aqui, com o nome e o comando de demote; só segue com --allow-demote (o demote e o undo o passam). Apertar segue.
    if [ "$allow_demote" != 1 ] && [ -s "$CONF/possessio-gate.json" ]; then
      loose=$(route_modes "$CONF/possessio-gate.json" | while read -r id m; do
        [ "$m" = enforce ] || continue
        [ "$(route_modes "$tmp/possessio-gate.json" | awk -v i="$id" '$1 == i { print $2 }')" = monitor ] && printf ' %s' "$id"
      done)
      if [ -n "$loose" ]; then
        for id in $loose; do echo "apps: a rota $id está em bloqueio (enforce) no gate em uso, e este apply a voltaria para observação (monitor)" >&2; done
        die "nada mudou. Para afrouxar de propósito, com dono e prazo: sudo $HERE/apps.sh demote$loose --owner '<seu-e-mail>'; ou repita este apply com --allow-demote" 1
      fi
    fi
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
      # Igual não é copiado: a .prev continua a versão de antes, que a troca do Envoy também consulta.
      if [ -f "$CONF/$f" ] && ! cmp -s "$tmp/$f" "$CONF/$f"; then cp -p "$CONF/$f" "$CONF/$f.prev" || die "não consegui guardar $CONF/$f.prev; nada mudou"; fi
    done
    # Marca a borda nova antes de gravá-la: com a cópia .prev, diz à troca qual o Envoy no ar leu. Sem isso ela não sabe se ele
    # conhece a página, e o gate seria trocado no lugar, com erros (BK-OP67). Borda igual não é regravada.
    cmp -s "$tmp/envoy.yaml" "$CONF/envoy.yaml" || : >"$CONF/envoy-recreate.pending" || die "não consegui marcar a troca do Envoy em $CONF; nada mudou"
    edge_cert_split
    for f in apps.env possessio-gate.json envoy.yaml; do
      cmp -s "$tmp/$f" "$CONF/$f" || install -m 0644 "$tmp/$f" "$CONF/$f" || die "falha ao instalar em $CONF; a anterior está em $CONF/*.prev"
    done
    trap_service
    if [ -n "$relays" ]; then
      install -m 0644 "$tmp/compose.relay.yaml" "$CONF/compose.relay.yaml" || die "falha ao instalar $CONF/compose.relay.yaml"
      install -d -m 0700 -o 65532 -g 65532 "${POSSESSIO_DATA_DIR:-/srv/possessio}/relay" || die "falha ao criar o diretório de observação dos relays"
      install -d -m 0755 "$CONF/relay" || die "falha ao criar $CONF/relay"
    else
      rm -f "$CONF/compose.relay.yaml"
    fi
    start="$BUNDLE/deploy/hardening/compose/start.sh"
    # Fora do caminho do pedido, console, jaula e matrícula são sempre recriadas. Gate e Envoy, só quando leram um arquivo
    # mais velho que o de agora; sem mudança, o start.sh ainda troca o que o Compose vê diferente (BK-CD90).
    svc=console same=""
    if stale gate "$CONF/possessio-gate.json" "$CONF/keys"; then svc="gate $svc"; else same=gate; fi
    if [ -e "$CONF/envoy-recreate.pending" ] || stale envoy "$CONF/envoy.yaml" "$PKI/envoy"; then svc="envoy $svc"; else same="envoy $same"; fi
    [ "$(sed -n 's/^POSSESSIO_TRAP=//p' "$CONF/host.env" 2>/dev/null | tail -1)" = on ] && svc="trap $svc"
    [ "$(hostenv POSSESSIO_ENROLL_DEVICES)" = on ] && svc="enroll $svc"
    # shellcheck disable=SC2086  # svc e same são listas de serviços
    if ! "$start" --force-recreate $svc || { [ -n "$same" ] && ! "$start" $same; }; then die "$svc $same: algum não subiu; a configuração anterior está em $CONF/*.prev"; fi
    if [ -n "$relays" ]; then
      # JWKS público do gate, só a pública (BK-RY33): o relay confere a marca e nunca a assina.
      if ! "$start" --gate-jwks >"$tmp/gate-jwks.json" || ! grep -q '"kty":"EC"' "$tmp/gate-jwks.json"; then
        die "não consegui o JWKS do gate; os relays não sobem sem ele"
      fi
      cmp -s "$tmp/gate-jwks.json" "$CONF/relay/gate-jwks.json" || install -m 0644 "$tmp/gate-jwks.json" "$CONF/relay/gate-jwks.json" || die "falha ao instalar o JWKS do gate"
      # Relay com JWKS novo é recriado; o que mudou de modo ou destino, o start.sh vê pelo Compose. A borda acha pelo nome.
      svc=""
      for r in $relays; do ! stale "$r" "$CONF/relay/gate-jwks.json" || svc="$svc $r"; done
      # shellcheck disable=SC2086  # svc e relays são listas de nomes de serviço
      if { [ -n "$svc" ] && ! "$start" --force-recreate $svc; } || ! "$start" $relays envoy; then die "relays não subiram; a configuração anterior está em $CONF/*.prev"; fi
      [ -n "$(relay_off_apps)" ] || echo "apps: relay em todas as aplicações; corte a saída da borda com: sudo apps.sh relay-lock on $CONF/apps.env"
    fi
    echo "apps: aplicado; anterior guardada em $CONF/*.prev"
    host_fw apply
    # Cloudflare na frente (BK-BAN25): lista oficial atualizada agora e todo dia; sem ela, o timer sai.
    if [ "${POSSESSIO_EDGE_CLIENT_IP:-direct}" = cloudflare ]; then
      sh "$HERE/provider.sh" update || echo "apps: aviso: a lista da Cloudflare não foi atualizada agora; a borda usa a do pacote" >&2
      if [ -d /run/systemd/system ]; then sh "$HERE/provider.sh" timer on || true; fi
    elif [ -f "${POSSESSIO_SYSTEMD_DIR:-/etc/systemd/system}/possessio-provider.timer" ]; then
      sh "$HERE/provider.sh" timer off || true
    fi ;;
  host-fw)
    [ "${3:-}" != --apply ] || [ "$(id -u)" = 0 ] || die "rode como root (sudo)"
    load "$file"; validate
    if [ "${3:-}" = --apply ]; then host_fw apply; else host_fw show; fi ;;
  refresh)
    [ "$(id -u)" = 0 ] || die "rode como root (sudo)"
    load "$file"; validate
    tmp=$(mktemp -d "${TMPDIR:-/tmp}/possessio-apps.XXXXXX"); trap 'rm -rf "$tmp"' EXIT
    render "$tmp/possessio-gate.json" "$tmp/envoy.yaml"
    keep_csp "$tmp/envoy.yaml"
    keep_egress "$tmp/envoy.yaml"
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

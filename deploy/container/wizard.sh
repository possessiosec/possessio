#!/bin/sh
# Copyright 2026 Under Protection
# SPDX-License-Identifier: AGPL-3.0-only
#
# Instalação guiada da máquina da proteção (S-0040, BK-CD60..CD69). Faz, nesta ordem e com progresso visível:
#   1 confere host e pacote   2 atualiza o SO   3 reinicia se preciso (e retoma)   4 endurece o SO
#   5 pergunta o que proteger  6 prepara o runtime  7 gera PKI, segredos e configuração  8 verifica e sobe  9 resumo
# e termina com o link de uso único para o primeiro administrador cadastrar a passkey na console.
# Interativo com TTY; sem TTY, com --plain ou com --answers ARQ, roda sem perguntas (respostas do arquivo ou padrão).
#
#   sudo deploy/container/wizard.sh [--answers ARQ] [--plain] [--yes] [--reboot]
#
# Saída: 0 instalado; 1 falha; 2 uso; 3 reinício pendente (rode o mesmo comando depois do boot: ele retoma).
# shellcheck disable=SC2016,SC2154,SC2034,SC2153
set -u
# sudo no RHEL e derivados (secure_path) não inclui /usr/local/bin, onde ficam cosign e docker-compose.
if [ "$(id -u)" = 0 ] && [ -z "${POSSESSIO_HOST_ROOT:-}" ]; then PATH="/usr/local/sbin:/usr/local/bin:$PATH"; export PATH; fi
HERE=$(cd "$(dirname "$0")" && pwd)
BUNDLE=$(cd "$HERE/../.." && pwd)
HARD="$BUNDLE/deploy/hardening"
. "$HERE/lib/ui.sh"
RISK_TEXT_FILE="$HERE/software-kms-risk.txt"
. "$HERE/lib/software-risk.sh"
. "$HERE/lib/upgrade.sh"
. "$HERE/lib/apps-max.sh"

answers="" yes=0 allow_reboot=0
while [ $# -gt 0 ]; do
  case "$1" in
    --answers) answers=${2:-}; shift ;;
    --plain) UI_PLAIN=1 ;;
    --yes) yes=1 ;;
    --reboot) allow_reboot=1 ;;
    -h|--help) sed -n '5,13p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) echo "wizard: argumento desconhecido: $1" >&2; exit 2 ;;
  esac
  shift
done
[ "$(id -u)" = 0 ] || { echo "wizard: rode como root (sudo)" >&2; exit 1; }

STATE_DIR=/var/lib/possessio-install
mkdir -p "$STATE_DIR" && chmod 0700 "$STATE_DIR"
UI_LOG=/var/log/possessio-install.log
touch "$UI_LOG" && chmod 0600 "$UI_LOG"
ui_init
# Interativo quando há terminal: a saída num TTY e /dev/tty abrível (vale também para curl ... | sudo sh).
if [ -t 1 ] && [ -z "$answers" ] && [ "$yes" = 0 ] && [ "${UI_PLAIN:-0}" != 1 ] && (: </dev/tty) 2>/dev/null; then UI_INTERACTIVE=1; fi
done_step() { grep -qx "$1" "$STATE_DIR/state" 2>/dev/null; }
mark() { done_step "$1" || echo "$1" >>"$STATE_DIR/state"; }
# back: numa atualização, até a troca começar, a versão que continua no ar; parar antes disso volta a apontar para ela.
back=""
die() { [ -z "$back" ] || ln -sfn "$back" /opt/possessio/current; ui_err "$1"; ui_info "registro completo: $UI_LOG"; exit "${2:-1}"; }
TOTAL=9

# Respostas: só chaves conhecidas, sem executar o arquivo (BK-CD67). Valem também as salvas de uma rodada anterior.
ANS_KEYS='POSSESSIO_(APPS|APP_[1-9][0-9]{0,2}_(NAME|HOST|UPSTREAM|PREFIX|WEBSOCKET)|TLS|TLS_CERT|TLS_KEY|MODE_OWNER|MODE_DAYS|KMS|KMS_REF|ACCEPT_SOFTWARE_KEY|RISK_BY|IDP|SSH_PORT|AUTO_REBOOT|SIGNER_ISSUER|SIGNER_IDENTITY|TRUST_POLICY|ACCEPT_NO_LSM|DECEIVE_LANGS|COLLECTOR_URL|EDGE_CLIENT_IP|EDGE_PROXY_CIDRS|EDGE_PROXY_HOPS|OPENAI_KEY_FILE|ENROLL_DEVICES|ENROLL_DEVICES_HOST|ENROLL_TOKEN_ISSUER|ENROLL_TOKEN_AUDIENCE|ENROLL_JWKS_URI|ENROLL_APPATTEST_TEAM_ID|ENROLL_APPATTEST_BUNDLE_ID|ENROLL_ANDROID_KEY|ENROLL_STEP_UP_VALUES)'
load_answers() {
  [ -f "$1" ] || return 0
  while IFS= read -r l || [ -n "$l" ]; do
    case "$l" in ''|'#'*) continue ;; esac
    k=${l%%=*}; v=${l#*=}
    printf '%s\n' "$k" | grep -Eqx "$ANS_KEYS" || { ui_warn "chave ignorada em $1: $k"; continue; }
    eval "[ -n \"\${$k:-}\" ]" || export "$k=$v"
  done <"$1"
}
[ -n "$answers" ] && { [ -r "$answers" ] || die "arquivo de respostas $answers não encontrado" 2; load_answers "$answers"; }
load_answers "$STATE_DIR/answers.env"
[ "${POSSESSIO_AUTO_REBOOT:-}" = yes ] && allow_reboot=1
# Sem terminal, as respostas são conferidas agora, antes de qualquer mudança no host: valor fora das opções avisa, e o
# KMS virtual (o padrão) sem o aceite do risco para aqui, em vez de parar na etapa 5 minutos depois (simulador de
# operador). As chaves e os valores estão em docs/self-install.md, seção Answers file.
if [ "$UI_INTERACTIVE" != 1 ]; then
  ui_check_choice POSSESSIO_TLS files selfsigned
  ui_check_choice POSSESSIO_KMS cloud local vault
  ui_check_choice POSSESSIO_IDP none keycloak
  ui_check_choice POSSESSIO_EDGE_CLIENT_IP direct cloudflare proxies
  if [ "${POSSESSIO_KMS:-local}" = local ]; then
    risk_precheck vault-local /etc/possessio/risk/software-risk.json || die "nada foi mudado neste host" 2
  fi
  # Matrícula de aparelhos (BK-CD79): IdP e plataformas do cliente conferidos aqui, antes de mudar o host.
  ui_check_choice POSSESSIO_ENROLL_DEVICES off on || die "POSSESSIO_ENROLL_DEVICES precisa ser on ou off; nada foi mudado neste host" 2
  if [ "${POSSESSIO_ENROLL_DEVICES:-off}" = on ]; then
    sh "$HERE/devices.sh" check || die "matrícula de aparelhos: resposta inválida acima; nada foi mudado neste host" 2
  fi
fi
# Chave da OpenAI por arquivo (BK-LLM44): o arquivo de respostas leva só o caminho, nunca a chave.
ADV_KEY=/etc/possessio/secrets/advisor-api-key
if [ -n "${POSSESSIO_OPENAI_KEY_FILE:-}" ] && [ ! -s "$ADV_KEY" ] && [ ! -r "$POSSESSIO_OPENAI_KEY_FILE" ]; then
  die "POSSESSIO_OPENAI_KEY_FILE: não consigo ler $POSSESSIO_OPENAI_KEY_FILE; nada foi mudado neste host" 2
fi

ui_banner "instalação da máquina da proteção · $(sed -n 's/^POSSESSIO_VERSION=//p' "$BUNDLE/release.env" 2>/dev/null | head -1)"
ui_info "registro desta instalação: $UI_LOG"
[ "$UI_INTERACTIVE" = 1 ] || ui_info "modo não interativo: respostas do arquivo ou o padrão de cada pergunta"
# Contexto do comando de entrada (identidade do assinante e digest do pacote conferido): guardado já na primeira
# rodada, porque o reinício da etapa 3 vem antes do arquivo de respostas, e o assistente retomado pelo comando que ele
# mesmo imprime não recebe essas variáveis. Sem elas, o verify.sh recusa as imagens na etapa 8. Só vale para o mesmo
# pacote: outro pacote passa de novo pelo comando de entrada.
ENTRY="$STATE_DIR/entry.env"
if [ -n "${POSSESSIO_RELEASE_DIGEST:-}" ]; then
  { env | grep -E '^POSSESSIO_(SIGNER_IDENTITY|SIGNER_ISSUER|RELEASE_DIGEST)=' | sort; echo "POSSESSIO_ENTRY_BUNDLE=$BUNDLE"; } >"$ENTRY"
  chmod 0600 "$ENTRY"
elif [ -f "$ENTRY" ] && grep -qx "POSSESSIO_ENTRY_BUNDLE=$BUNDLE" "$ENTRY"; then
  while IFS= read -r l || [ -n "$l" ]; do
    k=${l%%=*}; v=${l#*=}
    case "$k" in POSSESSIO_SIGNER_IDENTITY|POSSESSIO_SIGNER_ISSUER|POSSESSIO_RELEASE_DIGEST) eval "[ -n \"\${$k:-}\" ]" || export "$k=$v" ;; esac
  done <"$ENTRY"
  ui_info "retomando com a identidade do assinante e o digest do pacote conferidos na primeira rodada"
fi

# Acesso SSH, antes de qualquer mudança no host (atualização, reinício, Docker, hardening).
# Porta: o firewall fecha todas as outras e o sshd passa a ouvir só nela. Padrão = a porta em que o sshd ouve agora
# (sshd -T), nunca um 22 suposto; sem terminal vale o padrão ou POSSESSIO_SSH_PORT do arquivo de respostas.
ssh_now=$(sshd -T 2>/dev/null | awk '$1 == "port" { print $2; exit }')
ui_ask POSSESSIO_SSH_PORT "porta do SSH desta máquina (o firewall fecha todas as outras)" "${ssh_now:-22}" '[0-9]{1,5}'
export POSSESSIO_SSH_PORT
ssh_port=$POSSESSIO_SSH_PORT
# Conta de entrada: o hardening grava PermitRootLogin no e, se alguma conta tem authorized_keys, desliga a senha.
# Precisa sobrar uma conta que não é root, está em sudo, wheel ou admin e consegue entrar depois: com chave própria
# quando a senha vai ser desligada; com senha só quando ninguém tem chave.
# Imagens de nuvem dão sudo pelo sudoers.d sem grupo (Oracle 9: cloud-user em 90-cloud-init-users): vale também o sudo -l,
# só com uma linha que libera tudo, como qualquer usuário: (ALL) ou (ALL : ALL), etiquetas como NOPASSWD: e a lista ALL
# sozinha. Comando restrito, negação com "!" ou outro item na lista não fazem da conta uma conta de administração.
is_admin() {
  id -nG "$1" 2>/dev/null | tr ' ' '\n' | grep -Eqx 'sudo|wheel|admin' && return 0
  sudo -n -l -U "$1" 2>/dev/null | grep -Eq '^[[:space:]]*\(ALL( ?: ?ALL)?\)( [A-Z_]+:)* ALL[[:space:]]*$'
}
keys_anywhere=0
for d in /root /home/*; do [ -s "$d/.ssh/authorized_keys" ] && keys_anywhere=1; done
admin_user=""
for c in "${SUDO_USER:-}" /home/*; do
  u=${c##*/}
  if [ -z "$u" ] || [ "$u" = root ] || [ "$u" = '*' ] || ! is_admin "$u"; then continue; fi
  h=$(getent passwd "$u" 2>/dev/null | cut -d: -f6)
  if [ -n "$h" ] && [ -s "$h/.ssh/authorized_keys" ]; then admin_user=$u; break; fi
  [ "$keys_anywhere" = 0 ] && [ "$u" = "${SUDO_USER:-}" ] && { admin_user=$u; break; }
done
if [ -z "$admin_user" ] && ! done_step hardened; then
  if [ "$keys_anywhere" = 1 ]; then
    die "o hardening desliga o login SSH como root e a senha do SSH, e nenhuma conta com sudo tem chave em ~/.ssh/authorized_keys. Ponha a sua chave numa conta com sudo, entre por ela e rode o mesmo comando com sudo; nada foi mudado neste host"
  else
    die "o hardening desliga o login SSH como root, e não há outra conta com sudo para entrar depois. Crie um usuário com sudo e a sua chave em ~/.ssh/authorized_keys, entre por ele e rode o mesmo comando com sudo; nada foi mudado neste host"
  fi
fi

# ------------------------------------------------------------------ 1. host e pacote
ui_step 1 $TOTAL "Conferir o pacote e o que este host consegue aplicar"
if [ -f "$BUNDLE/SHA256SUMS" ]; then
  (cd "$BUNDLE" && sha256sum -c --quiet SHA256SUMS >>"$UI_LOG" 2>&1) || die "SHA256SUMS do pacote não confere: arquivo alterado depois da assinatura"
  ui_ok "arquivos do pacote conferidos com SHA256SUMS"
fi
out=$(POSSESSIO_SKIP_HOST_PREPARE=1 sh "$HERE/install.sh" check ${POSSESSIO_ACCEPT_NO_LSM:+--accept-no-lsm} --install-cosign 2>&1)
printf '%s\n' "$out" >>"$UI_LOG"
for id in arch os kernel runtime compose lsm; do
  l=$(printf '%s\n' "$out" | grep -E "^  \[[^]]*\] $id " | head -1 | sed -E 's/^  \[[^]]*\] [^ ]+ +//')
  [ -n "$l" ] && ui_info "$id: $l"
done
# O que o hardening da etapa 4 resolve não bloqueia aqui: Docker sem selinux-enabled (o daemon.json da suíte liga).
blocks=$(printf '%s\n' "$out" | grep -E '^  \[BLOQ \]' | grep -Ev '\] (secrets|config|pki|release|signer|cosign) ' | grep -v 'selinux-enabled' || true)
# Sem Docker num sistema coberto, a etapa 4 instala o Docker Engine do repositório oficial: runtime e Compose não bloqueiam.
if sh "$HERE/docker-install.sh" can-install >/dev/null 2>&1; then
  blocks=$(printf '%s\n' "$blocks" | grep -Ev '\] (runtime|compose) ' || true)
  ui_info "Docker: não encontrado; será instalado do repositório oficial do Docker na etapa 4"
elif sh "$HERE/docker-install.sh" can-start >/dev/null 2>&1; then
  # Docker instalado com o serviço parado: a etapa 4 liga (systemctl enable --now docker) em vez de recusar aqui.
  blocks=$(printf '%s\n' "$blocks" | grep -Ev '\] (runtime|compose) ' || true)
  ui_info "Docker: instalado, mas o serviço está parado; será ligado na etapa 4"
fi
# Sem base protegida num host que cumpre os requisitos mínimos, a etapa 4 instala o Tetragon (S-0053). Sem cumprir,
# o bloqueio fica e a lista diz cada requisito não atingido.
if sh "$HERE/base-install.sh" can-install >/dev/null 2>&1; then
  blocks=$(printf '%s\n' "$blocks" | grep -Ev '\] base ' || true)
  ui_info "base protegida: sem Shirudo nem Tetragon; o Tetragon será instalado da release oficial na etapa 4"
fi
# fail2ban obrigatório: instalável ou parado, a etapa 4 instala e liga, com a jail do SSH na porta escolhida.
if sh "$HERE/fail2ban-install.sh" can-install >/dev/null 2>&1 || command -v fail2ban-client >/dev/null 2>&1; then
  blocks=$(printf '%s\n' "$blocks" | grep -Ev '\] fail2ban(\.sshd)? ' || true)
  command -v fail2ban-client >/dev/null 2>&1 || ui_info "fail2ban: não encontrado; será instalado (pacote da distribuição) na etapa 4"
fi
if [ -n "$blocks" ]; then printf '%s\n' "$blocks" | sed 's/^  \[BLOQ \] */    /' >&2; die "este host não pode receber a pilha ainda (itens acima)"; fi
ui_ok "host aceito (CPU, distribuição, runtime, LSM e seccomp)"

# Instalação que já existe (BK-CD87): daqui em diante é uma atualização, e a configuração fica.
over=0 prev_ver=$(up_version)
if up_installed; then
  over=1; ui_info "este host já tem o Possessio${prev_ver:+ $prev_ver}: atualização; aplicações, configuração do gate, modos e certificados ficam"
fi
up_wants || die "não consegui corrigir a unidade possessio-stack; nada foi mudado neste host"

# ------------------------------------------------------------------ 2. atualizações
ui_step 2 $TOTAL "Aplicar todas as atualizações do sistema"
apt_progress() { # apt com Status-Fd: a barra segue o dpkg de verdade
  export DEBIAN_FRONTEND=noninteractive
  ui_run "lista de pacotes atualizada" apt-get update -q || return 1
  n=$(apt-get -s dist-upgrade 2>/dev/null | grep -c '^Inst ' || true)
  [ "$n" -gt 0 ] || { ui_ok "nenhuma atualização pendente"; return 0; }
  ui_info "$n pacote(s) para atualizar"
  fifo="$STATE_DIR/apt.fifo"; rm -f "$fifo"; mkfifo "$fifo"
  apt-get -y -q -o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold -o APT::Status-Fd=3 \
    dist-upgrade >>"$UI_LOG" 2>&1 3>"$fifo" &
  pid=$!
  while IFS=: read -r kind pkg pct msg; do
    case "$kind" in dlstatus|pmstatus) p=${pct%%.*}; ui_bar "${p:-0}" 100 "${pkg:-pacotes}" ;; esac
  done <"$fifo"
  wait "$pid"; rc=$?; rm -f "$fifo"; ui_bar_done
  if [ "$rc" = 0 ]; then ui_ok "$n pacote(s) atualizado(s)"; else ui_err "apt-get dist-upgrade falhou (código $rc)"; return 1; fi
  ui_run "pacotes sem uso removidos" apt-get -y -q autoremove --purge
}
if command -v apt-get >/dev/null 2>&1; then apt_progress || die "atualização falhou"
else
  # saída 3 = atualizou e pede reinício: a etapa 3 cuida disso, não é erro da atualização.
  # shellcheck disable=SC2329  # chamada pelo ui_run abaixo
  hp_update() { sh "$HERE/host-prepare.sh" update; r=$?; [ "$r" = 3 ] && return 0; return "$r"; }
  ui_run "atualizações aplicadas" hp_update || die "atualização falhou"
fi
mark updated

# ------------------------------------------------------------------ 3. reinício
ui_step 3 $TOTAL "Reiniciar, se o kernel ou bibliotecas base mudaram"
why=$(sh "$HERE/host-prepare.sh" status 2>/dev/null | sed -n 's/^block|host.reboot|//p')
if [ -n "$why" ]; then
  ui_warn "$why"
  cmd="sudo $BUNDLE/deploy/container/wizard.sh${answers:+ --answers $answers}"
  if [ "$allow_reboot" = 1 ] || ui_confirm "reiniciar agora? depois do boot, rode o mesmo comando e a instalação continua daqui" s; then
    if [ "$allow_reboot" = 1 ] || [ "$UI_INTERACTIVE" = 1 ]; then
      ui_info "depois do boot: $cmd"
      ui_log "reinício pedido pelo instalador"
      sleep 3; systemctl reboot; exit 3
    fi
  fi
  ui_info "reinicie quando puder e rode de novo: $cmd"
  exit 3
fi
ui_ok "nenhum reinício pendente"

# ------------------------------------------------------------------ 4. hardening
ui_step 4 $TOTAL "Endurecer o sistema operacional"
# Docker Engine antes do hardening, que endurece o daemon.json dele. Docker existente só é conferido, nunca trocado.
ui_run "Docker Engine (repositório oficial do Docker, chave conferida)" sh "$HERE/docker-install.sh" ensure \
  || die "Docker Engine não ficou pronto (motivo no registro: $UI_LOG)"
# Base protegida antes do hardening (o kptr_restrict da linha de base depende de haver Tetragon). Requisito mínimo
# não atingido: o ui_run mostra a lista do base-install.sh e o assistente para.
ui_run "base protegida (Shirudo presente, ou Tetragon da release oficial com SHA-256 fixado)" sh "$HERE/base-install.sh" ensure \
  || die "a base protegida não ficou pronta; os requisitos não atingidos estão acima (registro: $UI_LOG)"
total=24 i=0
fifo="$STATE_DIR/harden.fifo"; rm -f "$fifo"; mkfifo "$fifo"
# Porta nova: a atual (sshd -T) segue aberta até o administrador entrar pela nova (aviso no fim).
ssh_keep=""; [ -n "${ssh_now:-}" ] && [ "$ssh_now" != "$ssh_port" ] && ssh_keep=$ssh_now
sh "$HERE/host-prepare.sh" harden --ssh-port "$ssh_port" ${ssh_keep:+--ssh-keep-port "$ssh_keep"} --allow-port 9443 >"$fifo" 2>>"$UI_LOG" &
pid=$!
while IFS= read -r l; do
  printf '%s\n' "$l" >>"$UI_LOG"
  case "$l" in "  - "*) i=$((i + 1)); ui_bar "$i" "$total" "$(printf '%s' "${l#  - }" | cut -c1-18)" ;; esac
done <"$fifo"
wait "$pid"; rc=$?; rm -f "$fifo"; ui_bar_done
[ "$rc" = 0 ] || die "hardening falhou (código $rc)"
base=$(sh "$HERE/host-prepare.sh" status 2>/dev/null)
bad=$(printf '%s\n' "$base" | grep '^block|' || true)
[ -z "$bad" ] || { printf '%s\n' "$bad" | sed 's/^block|/    /' >&2; die "a linha de base não ficou em vigor"; }
printf '%s\n' "$base" | grep '^ok|host\.' | cut -d'|' -f3 | while IFS= read -r l; do ui_ok "$l"; done
# fail2ban obrigatório, depois do hardening: a jail do SSH pega a porta escolhida (a antiga também, enquanto aberta).
ui_run "fail2ban com a jail do SSH (pacote da distribuição)" sh "$HERE/fail2ban-install.sh" ensure \
  || die "o fail2ban não ficou pronto; os requisitos não atingidos estão acima (registro: $UI_LOG)"
mark hardened

# ------------------------------------------------------------------ 5. perguntas
ui_step 5 $TOTAL "O que proteger"
ui_ask POSSESSIO_APPS "quantas aplicações passam por esta borda (1 a $POSSESSIO_APPS_MAX)" 1 "$APPS_COUNT_RE"
# Do arquivo de respostas o número chega sem a pergunta: confere antes de perguntar por cada aplicação (BK-CD92).
printf '%s' "$POSSESSIO_APPS" | grep -Eqx "$APPS_COUNT_RE" || die "POSSESSIO_APPS deve ser de 1 a $POSSESSIO_APPS_MAX (veio $POSSESSIO_APPS)" 2
n=1
while [ "$n" -le "$POSSESSIO_APPS" ]; do
  ui_info "aplicação $n"
  ui_ask "POSSESSIO_APP_${n}_NAME" "  nome curto (letras, números, hífen)" "app$n" '[a-z][a-z0-9-]{0,30}'
  ui_ask "POSSESSIO_APP_${n}_HOST" "  endereço público (nome DNS que os clientes usam)" "app$n.example.com" '[A-Za-z0-9.-]+'
  ui_ask "POSSESSIO_APP_${n}_UPSTREAM" "  destino interno (http[s]://host:porta do servidor legado)" "http://10.0.0.10:80" 'https?://[A-Za-z0-9.-]+(:[0-9]{1,5})?'
  ui_ask "POSSESSIO_APP_${n}_PREFIX" "  caminho que o gate protege (o gate escolhe a rota pelo caminho)" "/" '/[A-Za-z0-9._/-]*'
  # WebSocket (BK-WS06): desligado por padrão; os quadros depois do handshake não passam pelo WAF nem pelo gate.
  ui_ask "POSSESSIO_APP_${n}_WEBSOCKET" "  a aplicação usa WebSocket, como socket.io ou SignalR (on/off)" off 'on|off'
  n=$((n + 1))
done
# IP real do cliente (S-0052, BK-BAN14): quem conecta na borda. Atrás de um proxy, só as faixas dele conectam e o
# cliente sai do X-Forwarded-For; o fail2ban bloqueia esse endereço, não o do proxy.
ui_choose POSSESSIO_EDGE_CLIENT_IP "quem conecta na borda (para saber o endereço real do cliente)" direct \
  "direct:os clientes conectam direto nesta borda (padrão)" \
  "cloudflare:a Cloudflare na frente: só as faixas dela conectam; o cliente vem do X-Forwarded-For" \
  "proxies:outro proxy ou balanceador na frente (faixas IPv4 e saltos do X-Forwarded-For)"
if [ "$POSSESSIO_EDGE_CLIENT_IP" = proxies ]; then
  ui_ask POSSESSIO_EDGE_PROXY_CIDRS "  faixas IPv4 do proxy, separadas por vírgula" "" '[0-9][0-9./,]*'
  ui_ask POSSESSIO_EDGE_PROXY_HOPS "  saltos do X-Forwarded-For contados da direita (1 a 3)" 1 '[1-3]'
fi
ui_choose POSSESSIO_TLS "certificado TLS público da borda" selfsigned \
  "files:tenho os arquivos (cadeia e chave PEM)" "selfsigned:autoassinado, só para teste (os clientes vão alertar)"
if [ "$POSSESSIO_TLS" = files ]; then
  ui_ask POSSESSIO_TLS_CERT "  caminho da cadeia PEM" "/root/edge.crt" '/.+'
  ui_ask POSSESSIO_TLS_KEY "  caminho da chave PEM" "/root/edge.key" '/.+'
  [ -r "$POSSESSIO_TLS_CERT" ] && [ -r "$POSSESSIO_TLS_KEY" ] || die "certificado ou chave não encontrados"
fi
ui_info "a proteção começa em monitor: registra o que bloquearia, sem bloquear, com dono e prazo (no máximo 30 dias)"
ui_ask POSSESSIO_MODE_OWNER "  e-mail do dono do período em monitor" "seguranca@example.com" '[^ @]+@[^ @]+'
ui_ask POSSESSIO_MODE_DAYS "  dias em monitor antes de exigir decisão (1 a 30)" 14 '([1-9]|[12][0-9]|30)'
# S-0045: KMS ou HSM de nuvem é o recomendado; o Vault local é um KMS virtual (chave em software nesta máquina) e só
# segue com o aceite de risco registrado (quem e quando), que a console mostra num aviso fixo e grava na trilha.
ui_choose POSSESSIO_KMS "onde fica a chave que assina as asserções do gate" local \
  "cloud:KMS ou HSM de nuvem (AWS, Google Cloud, OCI, Azure), chave já criada; RECOMENDADO" \
  "local:Vault local nesta máquina: KMS VIRTUAL, chave em software, NÃO RECOMENDADO EM PRODUÇÃO" \
  "vault:Vault da empresa (endereço e token pelo Vault Agent)"
ui_choose POSSESSIO_IDP "login dos usuários" none  "none:login interno: passkey validada pelo próprio gate, sem serviço extra (padrão)" "keycloak:Keycloak da suíte (mais um serviço, cerca de 2 GiB)"
# Matrícula de aparelhos (compose-enroll fase A, BK-CD79): desligada por padrão. Ligada, o possessio-enroll emite o
# certificado do aparelho por uma CA de aparelhos desta máquina. Tudo o que é do cliente (IdP, Team ID da Apple, app
# Android) é pergunta, nunca padrão; devices.sh check confere as respostas antes de seguir.
ui_choose POSSESSIO_ENROLL_DEVICES "matrícula de aparelhos (app móvel com a chave presa ao aparelho)" off \
  "off:desligada (padrão)" "on:ligada: o possessio-enroll emite o certificado de cada aparelho (precisa do IdP do cliente)"
ui_check_choice POSSESSIO_ENROLL_DEVICES off on || die "POSSESSIO_ENROLL_DEVICES precisa ser on ou off" 2
if [ "$POSSESSIO_ENROLL_DEVICES" = on ]; then
  ui_ask POSSESSIO_ENROLL_DEVICES_HOST "  nome público da matrícula (DNS próprio, diferente das aplicações)" "" '[A-Za-z0-9.-]+\.[A-Za-z0-9-]+'
  ui_ask POSSESSIO_ENROLL_TOKEN_ISSUER "  emissor (iss) do token do IdP do cliente, https" "" 'https://[^ ]+'
  ui_ask POSSESSIO_ENROLL_TOKEN_AUDIENCE "  audiência (aud) do token" "" '[A-Za-z0-9._:/~-]+'
  ui_ask POSSESSIO_ENROLL_JWKS_URI "  JWKS do IdP do cliente, https" "" 'https://[^ ]+'
  ui_ask POSSESSIO_ENROLL_APPATTEST_TEAM_ID "  Team ID da Apple do app iOS (vazio: sem iOS)" "" '([A-Z0-9]{10})?'
  [ -z "$POSSESSIO_ENROLL_APPATTEST_TEAM_ID" ] || ui_ask POSSESSIO_ENROLL_APPATTEST_BUNDLE_ID "  bundle id do app iOS" "" '[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)+'
  ui_choose POSSESSIO_ENROLL_ANDROID_KEY "  Key Attestation do Android" false "true:ligada (app Android)" "false:desligada (sem Android)"
  ui_ask POSSESSIO_ENROLL_STEP_UP_VALUES "  valores do acr que contam como passo a mais, separados por vírgula" "" '[A-Za-z0-9._:/~,-]*'
  export POSSESSIO_ENROLL_DEVICES POSSESSIO_ENROLL_DEVICES_HOST POSSESSIO_ENROLL_TOKEN_ISSUER POSSESSIO_ENROLL_TOKEN_AUDIENCE POSSESSIO_ENROLL_JWKS_URI \
    POSSESSIO_ENROLL_APPATTEST_TEAM_ID POSSESSIO_ENROLL_APPATTEST_BUNDLE_ID POSSESSIO_ENROLL_ANDROID_KEY POSSESSIO_ENROLL_STEP_UP_VALUES
  sh "$HERE/devices.sh" check || die "matrícula de aparelhos: resposta inválida acima" 2
fi
ui_info "idiomas em que as aplicações nomeiam rotas e tabelas (a base falsa do engano fala o mesmo idioma)"
ui_info "  en pt es zh(pinyin) fr ru id(e malaio) de ja(romaji) tr vi it pl; auto = detectar sozinho entre os 13"
ui_ask POSSESSIO_DECEIVE_LANGS "  idiomas, separados por vírgula" "auto" 'auto|(en|pt|es|zh|fr|ru|id|de|ja|tr|vi|it|pl)(,(en|pt|es|zh|fr|ru|id|de|ja|tr|vi|it|pl))*'
case "$POSSESSIO_KMS" in
  local)
    risk_ask vault-local gate-assertion /etc/possessio/risk/software-risk.json \
      || die "sem o aceite do risco o KMS virtual não é usado; rode de novo e escolha cloud, ou aceite o risco" 2 ;;
  cloud)
    ui_info "crie a chave pelo plano do provedor (docker run --rm --entrypoint /possessio-keys <imagem do gate> plan --provider aws|gcp|oci|azure --tier hsm --purpose gate-assertion)"
    ui_info "as credenciais do provedor vão em arquivo dentro de /etc/possessio/secrets (token-file=, credentials-file=, api-key-file=), nunca em variável"
    ui_ask POSSESSIO_KMS_REF "  referência da chave (awskms:..., gcpkms:..., azurekv:..., ocikms:...)" "" '(awskms|gcpkms|azurekv|ocikms):[^ ]+'
    [ -n "$POSSESSIO_KMS_REF" ] || die "KMS de nuvem sem referência" 2 ;;
  *) die "Vault da empresa: escreva o token em /etc/possessio/secrets/vault-token pelo Vault Agent e ajuste POSSESSIO_GATE_ASSERTION_KEY no host.env; o assistente cobre KMS de nuvem e o Vault local nesta versão" ;;
esac
# Conselheira de IA opcional (S-0067, BK-LLM44): a chave da OpenAI é pedida aqui, no terminal do servidor, sem eco, e
# gravada na hora pelo advisor.sh key; não passa por variável, argumento, registro, arquivo de respostas nem console.
# Enter pula. Ligar fica para depois da pilha de pé (etapa 8), e nunca derruba a instalação.
advisor_key() { # advisor_key <arquivo>: 0 gravada; 3 vazia; outro = recusada
  sh "$HERE/advisor.sh" key --optional <"$1" >>"$UI_LOG" 2>&1
}
if [ -s "$ADV_KEY" ]; then
  ui_ok "conselheira de IA: já há uma chave de API gravada; mantida (troca: sudo advisor.sh key)"
elif [ -n "${POSSESSIO_OPENAI_KEY_FILE:-}" ]; then
  if advisor_key "$POSSESSIO_OPENAI_KEY_FILE"; then
    mark advisor-openai; ui_ok "chave da OpenAI gravada a partir de $POSSESSIO_OPENAI_KEY_FILE; apague esse arquivo"
  else die "a chave em $POSSESSIO_OPENAI_KEY_FILE foi recusada (vazia ou com formato inesperado)" 2; fi
elif ui_can_ask; then
  ui_info "conselheira de IA (opcional): uma vez por hora lê os registros e escreve sugestões de proteção para você aprovar"
  ui_info "vão para a OpenAI só formas e contagens dos pedidos, sem valores, e endereços trocados por pseudônimos; ela não bloqueia nem libera nada"
  ui_info "a chave (platform.openai.com, API keys) fica só neste servidor; Enter pula e dá para ligar depois"
  try=1
  while [ "$try" -le 3 ]; do
    sh "$HERE/advisor.sh" key --optional </dev/tty 2>/dev/tty >>"$UI_LOG"; rc=$?
    case "$rc" in
      0) mark advisor-openai; ui_ok "chave da OpenAI gravada; a conselheira liga depois que a pilha subir"; break ;;
      3) ui_info "conselheira de IA: sem chave, fica desligada; para ligar depois, tela Conselheira de IA da console"; break ;;
    esac
    try=$((try + 1))
  done
  [ "$try" -le 3 ] || ui_warn "chave da OpenAI não gravada; a instalação segue sem a conselheira de IA"
fi
# Guarda as respostas (sem segredo) para retomar depois de um reinício e para repetir em outra máquina.
# O aceite do risco não vai para o arquivo reaproveitável: em outra máquina, outra pessoa aceita de novo.
env | grep -E "^$ANS_KEYS=" | grep -v '^POSSESSIO_ACCEPT_SOFTWARE_KEY=' | grep -v '^POSSESSIO_OPENAI_KEY_FILE=' | sort >"$STATE_DIR/answers.env"; chmod 0600 "$STATE_DIR/answers.env"
ui_ok "respostas guardadas em $STATE_DIR/answers.env (servem de --answers em outra máquina)"

# ------------------------------------------------------------------ 6. runtime
ui_step 6 $TOTAL "Preparar o runtime de contêiner"
[ "$over" = 0 ] || back=$prev_ver
ui_run "perfis de LSM, seccomp, diretórios, cosign e serviço systemd" sh "$HERE/install.sh" apply --install-cosign --systemd --idp "${POSSESSIO_IDP:-none}" \
  ${POSSESSIO_ACCEPT_NO_LSM:+--accept-no-lsm} ${POSSESSIO_SIGNER_ISSUER:+--signer-issuer "$POSSESSIO_SIGNER_ISSUER"} \
  ${POSSESSIO_SIGNER_IDENTITY:+--signer-identity "$POSSESSIO_SIGNER_IDENTITY"} ${POSSESSIO_TRUST_POLICY:+--trust-policy "$POSSESSIO_TRUST_POLICY"} \
  || die "preparo do runtime falhou"
CUR=/opt/possessio/current
# BK-BKP30: sem as chaves do backup a instalação não segue: tudo o que vem depois nasceria sem cópia.
[ -f /etc/possessio/backup/server.keys ] || die "as chaves do backup não foram criadas (o pacote traz bin/possessio-ops? veja o registro)"
ui_ok "chaves do backup criadas; a de recuperação aparece no fim da instalação"

# ------------------------------------------------------------------ 7. PKI, segredos e configuração
ui_step 7 $TOTAL "Gerar a CA interna, os segredos e a configuração"
SEC=/etc/possessio/secrets PKI=/etc/possessio/pki CA=/etc/possessio/ca
install -d -m 0700 "$SEC" "$CA"
if [ ! -f "$CA/ca.crt" ]; then
  # CA com 10 anos: a chave dela só existe neste host e a confiança é só dos serviços daqui. Os certificados têm 365 dias
  # e o certs.sh os renova (BK-CR01).
  POSSESSIO_CERT_DAYS=365 POSSESSIO_CA_DAYS=3650 ui_run "CA interna e certificados dos serviços (mTLS)" bash "$HARD/mtls/lab-ca.sh" "$CA" envoy gate waf redis postgres keycloak collector \
    || die "CA interna falhou"
fi
for s in envoy gate waf redis keycloak collector postgres; do
  g=65532; [ $s = postgres ] && g=70
  install -d -m 0750 -o 0 -g $g "$PKI/$s"
  install -m 0644 "$CA/$s/$s.crt" "$CA/ca.crt" "$PKI/$s/"
done
install -m 0440 -o 0 -g 65532 "$CA/envoy/envoy.key" "$PKI/envoy/"; install -m 0440 -o 0 -g 65532 "$CA/waf/waf.key" "$PKI/waf/"
# Borda pública: o certificado respondido, ou um autoassinado com os nomes das aplicações. Vai para edge.crt/edge.key:
# envoy.crt/envoy.key acima são do Envoy no mTLS interno (WAF e gate só aceitam a CA interna). Gravar o público por
# cima deles fazia o WAF recusar o Envoy (unknown CA) e todo pedido virar 500.
edge_was=$(cksum "$PKI/envoy/edge.crt" 2>/dev/null || true) edge_nm=""; [ "${POSSESSIO_ENROLL_DEVICES:-off}" = on ] && edge_nm=$POSSESSIO_ENROLL_DEVICES_HOST
if up_edge_stays "$PKI/envoy/edge.crt" "$PKI/envoy/edge.key" "$POSSESSIO_TLS" "${POSSESSIO_TLS_CERT:-}" "$edge_nm"; then
  ui_ok "certificado público mantido (vale até $(openssl x509 -in "$PKI/envoy/edge.crt" -noout -enddate | cut -d= -f2))"
elif [ "$POSSESSIO_TLS" = files ]; then
  # S-0064 (BK-CA06): é a cadeia que os navegadores veem; CA P-256 avisa e, a partir do corte do Chrome
  # (cutoff em check-cert-curves.sh), é recusada.
  curves=$(bash "$HARD/check-cert-curves.sh" --borda-publica "$POSSESSIO_TLS_CERT" 2>&1) || die "certificado público recusado: $curves"
  [ -z "$curves" ] || ui_warn "$curves"
  install -m 0644 "$POSSESSIO_TLS_CERT" "$PKI/envoy/edge.crt"; install -m 0440 -o 0 -g 65532 "$POSSESSIO_TLS_KEY" "$PKI/envoy/edge.key"
else
  san=""; n=1; while [ "$n" -le "$POSSESSIO_APPS" ]; do eval "h=\$POSSESSIO_APP_${n}_HOST"; san="$san${san:+,}DNS:$h"; n=$((n + 1)); done
  [ "${POSSESSIO_ENROLL_DEVICES:-off}" = on ] && san="$san,DNS:$POSSESSIO_ENROLL_DEVICES_HOST"
  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-384 -nodes -days 90 -subj "/CN=possessio-edge (teste)" \
    -addext "subjectAltName=$san" -keyout "$PKI/envoy/edge.key" -out "$PKI/envoy/edge.crt" >>"$UI_LOG" 2>&1 || die "certificado autoassinado falhou"
  chown 0:65532 "$PKI/envoy/edge.key"; chmod 0440 "$PKI/envoy/edge.key"; chmod 0644 "$PKI/envoy/edge.crt"
  ui_warn "certificado público autoassinado (teste): troque por um de verdade antes de abrir para clientes"
fi
# O Envoy só lê o certificado ao subir: numa atualização, um certificado novo pede a troca dele.
[ "$over" = 0 ] || [ "$edge_was" = "$(cksum "$PKI/envoy/edge.crt")" ] || : >/etc/possessio/envoy-recreate.pending
# CA de aparelhos: enquanto a PKI de aparelhos (step-ca) não existe, a interna ocupa o arquivo; as rotas estão em monitor.
[ -f "$PKI/envoy/device-ca.crt" ] || install -m 0644 "$CA/ca.crt" "$PKI/envoy/device-ca.crt"
# Segredo igual não é regravado: o contêiner no ar monta o arquivo, e um arquivo novo no lugar não chegaria a ele.
w() {
  cat >"$SEC/.w" && chmod 0600 "$SEC/.w" || die "não consegui gravar em $SEC"
  cmp -s "$SEC/.w" "$SEC/$3" || install -m "$1" -o "$2" -g "$2" "$SEC/.w" "$SEC/$3"; rm -f "$SEC/.w"
}
for k in redis-gate-password postgres-gate-password; do [ -f "$SEC/$k" ] || openssl rand -hex 24 | tr -d '\n' | w 0400 65532 "$k"; done
# Segredo do desafio externo (Turnstile ou reCAPTCHA): vazio até o admin gravar com apps.sh challenge-secret.
[ -f "$SEC/challenge-secret" ] || w 0400 65532 challenge-secret </dev/null
# chave de engano (labirinto, catálogo falso, sementes por atacante): cada instalação tem a sua, então a base falsa
# de uma não se parece com a de outra.
[ -f "$SEC/deceive-key" ] || openssl rand -hex 32 | tr -d '\n' | w 0400 65532 deceive-key
[ -f "$SEC/postgres-admin-password" ] || openssl rand -hex 24 | tr -d '\n' | w 0400 70 postgres-admin-password
h=$(openssl dgst -sha256 -r "$SEC/redis-gate-password" | cut -d' ' -f1)
[ -f "$SEC/redis-users.acl" ] || printf 'user default off\nuser health on nopass -@all +ping\nuser possessio-gate on #%s ~possessio:jti:* ~possessio:appsess:* -@all +set +getex +auth +ping\n' "$h" | w 0400 65532 redis-users.acl
w 0400 65532 gate-tls.key <"$CA/gate/gate.key"; w 0400 65532 redis-tls.key <"$CA/redis/redis.key"
w 0400 65532 collector-tls.key <"$CA/collector/collector.key"; w 0600 70 postgres-tls.key <"$CA/postgres/postgres.key"
# Telemetria e SIEM (BK-T83): certificados dela e da console, chave de pseudônimo e pastas. A chave da trilha sai da
# própria imagem, então fica para o start.sh, depois da verificação da assinatura.
POSSESSIO_SECRETS_DIR=$SEC ui_run "chaves e certificados da telemetria" sh "$HERE/telemetry-setup.sh" prepare \
  || ui_warn "telemetria não preparada: a pilha sobe sem ela e sem SIEM (veja o registro)"
ui_ok "segredos em $SEC (0400, dono de cada serviço); CA interna em $CA"
# Matrícula de servidores pela console (agent-enrollment.md): CA mínima, diretório dividido e endereço do coletor
# visto dos servidores legados (POSSESSIO_COLLECTOR_URL; sem ele, o IP desta máquina na porta 9443).
grep -q '^POSSESSIO_SECRETS_DIR=' /etc/possessio/host.env 2>/dev/null || echo "POSSESSIO_SECRETS_DIR=$SEC" >>/etc/possessio/host.env
ui_run "matrícula de servidores pela console" sh "$HERE/enroll.sh" setup ${POSSESSIO_COLLECTOR_URL:+--collector-url "$POSSESSIO_COLLECTOR_URL"} \
  || die "matrícula de servidores falhou (veja o registro)"
# Matrícula de aparelhos (BK-CD75..CD79): host.env, CA de aparelhos, certificado do possessio-enroll e senha do papel,
# antes do apps.sh render (que põe a rota da borda). Desligada, nada disso existe.
if [ "${POSSESSIO_ENROLL_DEVICES:-off}" = on ]; then
  ui_run "matrícula de aparelhos (CA de aparelhos em arquivo, certificado do serviço, papel no banco)" sh "$HERE/devices.sh" setup \
    || die "matrícula de aparelhos falhou (veja o registro)"
  [ "$POSSESSIO_TLS" = selfsigned ] || ui_warn "o certificado público da borda precisa cobrir também $POSSESSIO_ENROLL_DEVICES_HOST"
fi

# Aplicações: o apps.env (sem segredo) é a fonte; apps.sh gera o gate (uma rota por aplicação, em monitor com dono
# e prazo) e a borda (um host virtual e um destino por aplicação). Mudanças depois: console prepara, apps.sh apply aplica.
now=$(date -u +%Y-%m-%dT%H:%M:%SZ)
exp=$(date -u -d "+$POSSESSIO_MODE_DAYS days" +%Y-%m-%dT%H:%M:%SZ 2>/dev/null || date -u -v+"$POSSESSIO_MODE_DAYS"d +%Y-%m-%dT%H:%M:%SZ)
# Rodar de novo não refaz a lista: depois da instalação a fonte é o apps.env (a console prepara, apps.sh apply
# aplica), e reescrever das respostas apagaria aplicações acrescentadas e voltaria rotas em enforce para monitor.
# O arquivo existente fica como está, com uma cópia datada ao lado; só a primeira vez gera do zero.
if [ -s /etc/possessio/apps.env ]; then
  bk="/etc/possessio/apps.env.$(date -u +%Y%m%dT%H%M%SZ)"
  cp -p /etc/possessio/apps.env "$bk" && chmod 0600 "$bk"
  ui_info "aplicações: mantido o /etc/possessio/apps.env existente (cópia datada ao lado); mude pela console e apps.sh apply"
else
{
  echo "POSSESSIO_APPS=$POSSESSIO_APPS"
  n=1
  while [ "$n" -le "$POSSESSIO_APPS" ]; do
    for f in NAME HOST UPSTREAM PREFIX; do eval "echo \"POSSESSIO_APP_${n}_$f=\$POSSESSIO_APP_${n}_$f\""; done
    printf 'POSSESSIO_APP_%s_MODE=monitor\nPOSSESSIO_APP_%s_OWNER=%s\nPOSSESSIO_APP_%s_SET_AT=%s\nPOSSESSIO_APP_%s_EXPIRES=%s\n' \
      "$n" "$n" "$POSSESSIO_MODE_OWNER" "$n" "$now" "$n" "$exp"
    # Segundo salto (relay.md, BK-RY30): relay em observação na frente de cada aplicação desde a instalação.
    printf 'POSSESSIO_APP_%s_RELAY=observe\n' "$n"
    # WebSocket (BK-WS06): só a resposta on é escrita; sem ela a borda é a de sempre.
    eval "w=\${POSSESSIO_APP_${n}_WEBSOCKET:-off}"
    if [ "$w" = on ]; then printf 'POSSESSIO_APP_%s_WEBSOCKET=on\n' "$n"; fi
    n=$((n + 1))
  done
  # IP real do cliente (BK-BAN14): apps.sh valida as faixas e os saltos no render logo abaixo.
  case "${POSSESSIO_EDGE_CLIENT_IP:-direct}" in
    direct) ;;
    proxies) printf 'POSSESSIO_EDGE_CLIENT_IP=proxies\nPOSSESSIO_EDGE_PROXY_CIDRS=%s\nPOSSESSIO_EDGE_PROXY_HOPS=%s\n' "$POSSESSIO_EDGE_PROXY_CIDRS" "${POSSESSIO_EDGE_PROXY_HOPS:-1}" ;;
    *) printf 'POSSESSIO_EDGE_CLIENT_IP=%s\n' "$POSSESSIO_EDGE_CLIENT_IP" ;;
  esac
} >/etc/possessio/apps.env
fi
chmod 0644 /etc/possessio/apps.env
# Numa atualização o gate.json fica como está: nele estão as chaves do provedor de identidade e o que o operador mudou.
if [ "$over" = 1 ]; then up_edge >>"$UI_LOG" 2>&1 || die "a borda não foi gerada de novo (veja o registro); a de antes continua no ar"
else sh "$HERE/apps.sh" render /etc/possessio/apps.env /etc/possessio/possessio-gate.json /etc/possessio/envoy.yaml "$CUR/deploy/hardening/mtls/envoy-production.yaml" \
  /etc/possessio/compose.relay.yaml 2>>"$UI_LOG" || die "aplicações inválidas (veja o registro)"; fi
install -d -m 0755 /etc/possessio/relay
install -d -m 0700 -o 65532 -g 65532 /srv/possessio/relay
chmod 0644 /etc/possessio/possessio-gate.json /etc/possessio/envoy.yaml
# Só na primeira vez: rodar o assistente de novo não rebaixa um WAF já promovido (BK-WAF35, só um humano rebaixa).
[ -f /etc/possessio/possessio-waf.json ] || printf '{"mode":"monitor"}\n' >/etc/possessio/possessio-waf.json; chmod 0644 /etc/possessio/possessio-waf.json
"$CUR/deploy/hardening/check-edge-tls.sh" - </etc/possessio/envoy.yaml >>"$UI_LOG" 2>&1 || die "configuração da borda não passou no check-edge-tls"
gate_txt="em monitor até $exp" waf_txt="monitor: registra, não bloqueia ainda"
if [ "$over" = 1 ]; then
  gate_txt="como estava, rota a rota (veja os modos na console)"
  waf_txt="como estava: $(sed -n 's/.*"mode" *: *"\([a-z]*\)".*/\1/p' /etc/possessio/possessio-waf.json | head -1)"
fi
ui_ok "borda: $(sed -n 's/^POSSESSIO_APPS=//p' /etc/possessio/apps.env) aplicação(ões), TLS restrito, WAF e gate antes do destino; gate $gate_txt"
# Decisões para o start.sh: segredos persistentes, configuração gerada, Vault local.
kms_env=POSSESSIO_LOCAL_VAULT=1
[ "$POSSESSIO_KMS" = cloud ] && kms_env="POSSESSIO_GATE_ASSERTION_KEY=$POSSESSIO_KMS_REF"
install -d -m 0755 /etc/possessio/risk
for kv in POSSESSIO_SECRETS_DIR=$SEC POSSESSIO_ENVOY_CONFIG=/etc/possessio/envoy.yaml "$kms_env" POSSESSIO_DECEIVE_LANGS=$POSSESSIO_DECEIVE_LANGS; do
  k=${kv%%=*}; grep -q "^$k=" /etc/possessio/host.env || echo "$kv" >>/etc/possessio/host.env
done
mark configured

# ------------------------------------------------------------------ 8. verificar e subir
ui_step 8 $TOTAL "Verificar a assinatura de cada imagem e subir a pilha"
svcs="envoy waf gate redis postgres collector console telemetry history csp csp-auto"
[ "${POSSESSIO_IDP:-none}" = keycloak ] && svcs="$svcs keycloak"
[ "${POSSESSIO_ENROLL_DEVICES:-off}" = on ] && svcs="$svcs enroll"
[ "${POSSESSIO_EGRESS:-off}" = on ] && svcs="$svcs egress"
# Atualização: a pilha inteira, relays também, na ordem da troca sem queda, e com volta se a versão nova não subir.
back=""
if [ "$over" = 1 ]; then up_start "$prev_ver" >>"$UI_LOG" 2>&1 &
else
  # shellcheck disable=SC2086  # svcs é uma lista de serviços
  "$CUR/deploy/hardening/compose/start.sh" $svcs >>"$UI_LOG" 2>&1 &
fi
pid=$!
want=$(printf '%s' "$svcs" | wc -w | tr -d ' ')
while kill -0 "$pid" 2>/dev/null; do
  up=$(docker ps --filter label=possessio.component --format '{{.Status}}' 2>/dev/null | grep -c '^Up' || true)
  ui_bar "$up" "$want" "contêineres de pé"; sleep 2
done
wait "$pid"; rc=$?; ui_bar_done
if [ "$rc" != 0 ] && [ "$over" = 1 ] && [ "$(up_version)" = "$prev_ver" ]; then
  [ "$rc" = 1 ] || die "a versão nova não subiu, e a volta para $prev_ver também falhou: rode sudo $CUR/deploy/hardening/compose/start.sh"
  die "a versão nova não subiu; este host segue com a $prev_ver (veja o motivo no registro)"
fi
[ "$rc" = 0 ] || die "start.sh recusou ou falhou (veja verify/assinatura no registro)"
# Serviço desligado ou sem como preparar não sobe, e a pilha fica com um a menos; o start.sh diz o motivo.
has() { [ -n "$(docker ps -aq --filter label=possessio.component="$1" 2>/dev/null)" ]; }
tel=1; has telemetry || { tel=0; want=$((want - 1)); }
for s in history csp csp-auto; do has "$s" || want=$((want - 1)); done
[ "$over" = 0 ] || want=$(docker ps -q --filter label=possessio.component | wc -l | tr -d ' ')
ui_ok "$(grep -c '^ok: ' "$UI_LOG" 2>/dev/null || echo 0) verificação(ões) de assinatura e digest aceitas antes de subir"
i=0
while [ $i -lt 60 ]; do
  ok=$(docker ps --filter label=possessio.component --format '{{.Status}}' | grep -Evc 'starting|unhealthy|Restarting' || true)
  ui_bar "$ok" "$want" "saúde dos serviços"
  [ "$ok" -ge "$want" ] && break
  i=$((i + 1)); sleep 2
done
ui_bar_done
# Relays (BK-RY33): com o gate de pé, o JWKS público dele; depois um relay por aplicação, em observação.
relays=$(sed -n 's/^POSSESSIO_APP_[1-9][0-9]\{0,2\}_NAME=/relay-/p' /etc/possessio/apps.env | tr '\n' ' ')
if [ "$over" = 1 ] && [ -s /etc/possessio/relay/gate-jwks.json ]; then :  # subiram com a pilha
elif [ -f /etc/possessio/compose.relay.yaml ]; then
  if ! "$CUR/deploy/hardening/compose/start.sh" --gate-jwks >/etc/possessio/relay/gate-jwks.json 2>>"$UI_LOG" \
    || ! grep -q '"kty":"EC"' /etc/possessio/relay/gate-jwks.json; then die "não consegui o JWKS do gate para os relays"; fi
  chmod 0644 /etc/possessio/relay/gate-jwks.json
  # shellcheck disable=SC2086  # lista de serviços
  "$CUR/deploy/hardening/compose/start.sh" $relays >>"$UI_LOG" 2>&1 || die "relays não subiram (veja o registro)"
  ui_ok "segundo salto: $relays em observação"
fi
docker ps --filter label=possessio.component --format '{{.Label "possessio.component"}}|{{.Status}}' | sort | while IFS='|' read -r c st; do
  case "$st" in *unhealthy*|*Restarting*) ui_err "$c: $st" ;; *) ui_ok "$c: $st" ;; esac
done
# A pilha subiu por fora do systemd (start.sh acima, para a barra e a ordem dos relays). O serviço possessio-stack
# passa a ficar ativo aqui, senão o "systemctl stop possessio-stack" do backup e do reinício não para nada. O
# start.sh sem argumentos é idempotente: confere as imagens de novo e deixa os contêineres que já estão de pé.
if command -v systemctl >/dev/null 2>&1 && [ -f /etc/systemd/system/possessio-stack.service ]; then
  if systemctl start possessio-stack >>"$UI_LOG" 2>&1; then ui_ok "serviço possessio-stack ativo (systemctl stop/start param e sobem a pilha)"
  else ui_err "serviço possessio-stack não ficou ativo: sudo systemctl start possessio-stack e veja journalctl -u possessio-stack"; fi
fi
mark started
# Aplicação neste mesmo host (BK-CD73): o firewall ligado na etapa 4 recusa o que vem dos contêineres e a borda
# devolveria 502. apps.sh libera só a rede dos contêineres para a porta dela e diz o que fez; sem isso, mostra a regra.
sh "$HERE/apps.sh" host-fw /etc/possessio/apps.env --apply 2>&1 | while IFS= read -r l; do
  case "$l" in "apps: aviso: "*) ui_warn "${l#apps: aviso: }" ;; "  sudo "*) ui_warn "${l#  }" ;; *) ui_ok "${l#apps: }" ;; esac
done
# Conselheira de IA (BK-LLM44): só quando a chave entrou por este assistente e ainda não há configuração aplicada.
# O advisor.json padrão liga rotas caras e resumo, só formas, com tetos de tokens e de valor. Falha vira aviso.
if done_step advisor-openai && [ -s "$ADV_KEY" ] && [ ! -f /etc/possessio/advisor/advisor.json ]; then
  ui_run "conselheira de IA (OpenAI), uma rodada por hora" sh "$CUR/deploy/container/advisor.sh" apply "$CUR/deploy/container/advisor-openai.json" --yes \
    || ui_warn "a conselheira de IA não ligou; a proteção não depende dela. Tente: sudo $CUR/deploy/container/advisor.sh apply $CUR/deploy/container/advisor-openai.json"
fi
# Primeiro backup completo (S-0072): a instalação ligou o timer antes de a configuração existir.
if [ -f /etc/systemd/system/possessio-backup.timer ]; then
  if "$CUR/deploy/container/backup.sh" run >>"$UI_LOG" 2>&1; then ui_ok "primeiro backup cifrado feito: configuração, banco, Vault local, trilha e logs; os próximos são automáticos"
  else ui_err "o primeiro backup falhou ou ficou sem uma parte: sudo $CUR/deploy/container/backup.sh status"; fi
fi

# ------------------------------------------------------------------ 9. resumo
ui_step 9 $TOTAL "Camadas ativas"
hv() { sed -n "s/^$1=//p" /etc/possessio/host.env 2>/dev/null | head -1; }
POSSESSIO_LSM=$(hv POSSESSIO_LSM) POSSESSIO_APPARMOR_MODE=$(hv POSSESSIO_APPARMOR_MODE)
case "${POSSESSIO_LSM:-none}" in
  apparmor) ui_summary_row "LSM" ok "AppArmor ${POSSESSIO_APPARMOR_MODE:-enforce} (possessio-default, -envoy, -waf)" ;;
  selinux) ui_summary_row "LSM" ok "SELinux enforcing, container_t" ;;
  *) ui_summary_row "LSM" warn "nenhum (aceito por escrito)" ;;
esac
ui_summary_row "seccomp da borda" ok "envoy.json, possessio-waf.json"
ui_summary_row "contêineres" ok "não root, raiz só leitura, sem capabilities, no-new-privileges"
ui_summary_row "imagens" ok "por digest, assinatura verificada antes de subir"
ui_summary_row "mTLS interno" ok "Envoy, WAF, gate, Redis, PostgreSQL, coletor, telemetria e console pela CA interna"
if [ "$tel" = 1 ]; then ui_summary_row "telemetria e SIEM" ok "ligada; aponte o SIEM na console, tela SIEM (sem destino, nada sai)"
else ui_summary_row "telemetria e SIEM" warn "FORA: nada vai para o SIEM (motivo no registro; rode start.sh de novo)"; fi
if [ "$POSSESSIO_KMS" = cloud ]; then ui_summary_row "chave do gate" ok "KMS/HSM de nuvem (${POSSESSIO_KMS_REF%%:*})"
else ui_summary_row "chave do gate" warn "KMS VIRTUAL (Vault local, em software): NÃO recomendado em produção; aceito por ${POSSESSIO_RISK_BY:-${SUDO_USER:-root}}; migre pela console, tela Chaves de assinatura"; fi
if [ "${POSSESSIO_IDP:-none}" = keycloak ]; then ui_summary_row "login" ok "Keycloak da suíte"; else ui_summary_row "login" ok "interno (passkey no gate)"; fi
if [ "${POSSESSIO_ENROLL_DEVICES:-off}" = on ]; then ui_summary_row "matrícula de aparelhos" ok "https://$POSSESSIO_ENROLL_DEVICES_HOST, CA de aparelhos em arquivo (step-ca é o próximo passo)"
else ui_summary_row "matrícula de aparelhos" off "desligada (sudo devices.sh setup liga)"; fi
ui_summary_row "WAF (OWASP CRS)" warn "$waf_txt"
if [ "$over" = 1 ]; then ui_summary_row "gate (DPoP, mTLS)" warn "$gate_txt"
else ui_summary_row "gate (DPoP, mTLS)" warn "monitor até $exp, dono $POSSESSIO_MODE_OWNER"; fi
if [ -f /etc/possessio/advisor/advisor.json ] && [ ! -f /etc/possessio/advisor/timer.off ]; then ui_summary_row "conselheira de IA" ok "ligada, uma rodada por hora; só sugere, você aprova"
else ui_summary_row "conselheira de IA" off "desligada (opcional); ligue pela console, tela Conselheira de IA"; fi
fw=$( (ufw status 2>/dev/null | head -1) || (firewall-cmd --state 2>/dev/null) ); ui_summary_row "firewall do host" ok "${fw:-ativo}; entrada: $ssh_port, 8443, 9443"
ui_summary_row "SO" ok "atualizado, atualização automática de segurança, auditd, SSH só com chave"
POSSESSIO_BASE=$(hv POSSESSIO_BASE) POSSESSIO_BASE_MODE=$(hv POSSESSIO_BASE_MODE)
case "${POSSESSIO_BASE:-}" in  # S-0053
  shirudo) ui_summary_row "base protegida" ok "completa: Shirudo íntegro com as upatches da suíte" ;;
  provisoria) if [ "${POSSESSIO_BASE_MODE:-}" = enforce ]; then ui_summary_row "base protegida" warn "provisória: Tetragon barrando exec e saída da borda"
    else ui_summary_row "base protegida" warn "provisória em monitor: registra, ainda não barra; passe para enforce"; fi ;;
  *) ui_summary_row "base protegida" fail "ausente" ;;
esac

if [ -f /etc/systemd/system/possessio-backup.timer ]; then ui_summary_row "backup" ok "cifrado, de hora em hora: configuração, banco de aparelhos, Vault local, trilha e logs"
else ui_summary_row "backup" warn "desligado: sudo /opt/possessio/current/deploy/container/backup.sh enable"; fi

link=""
for _ in 1 2 3 4 5 6 7 8 9 10; do
  link=$(docker logs "$(docker ps -q --filter label=possessio.component=console | head -1)" 2>&1 | grep -o 'http://localhost:9440/#enroll=[^ ]*' | tail -1)
  [ -n "$link" ] && break; sleep 1
done
ip=$(hostname -I 2>/dev/null | awk '{ print $1 }')
sshp=""; [ "$ssh_port" = 22 ] || sshp=" -p $ssh_port"
printf '\n'
ui_info "Primeiro administrador: abra a console pelo túnel SSH, que deixa o endereço exato que a passkey exige:"
if [ "$UI_FANCY" = 1 ]; then
  printf '    %sssh%s -L 9440:127.0.0.1:9440 %s@%s%s\n' "$CB" "$sshp" "${admin_user:-<usuário>}" "${ip:-este-host}" "$C0"
  [ -n "$link" ] && printf '    %s%s%s  %s(uso único, 15 min)%s\n' "$CG$CB" "$link" "$C0" "$CD" "$C0" || printf '    %s(a console já tem administrador: entre em http://localhost:9440)%s\n' "$CD" "$C0"
else
  ui_line "    ssh$sshp -L 9440:127.0.0.1:9440 ${admin_user:-<usuário>}@${ip:-este-host}"
  ui_line "    ${link:-http://localhost:9440 (já há administrador)}"
fi
[ -z "${ssh_keep:-}" ] || ui_info "SSH: a porta antiga $ssh_keep segue aberta. Entre pela nova (ssh -p $ssh_port) e só então feche a antiga: sudo sh /opt/possessio/current/deploy/container/install.sh prepare --ssh-port $ssh_port"
ui_info "Sensores dos servidores legados: entram pela porta 9443 deste host. Na console, Cadastrar servidores legados > Novo código mostra a linha que instala e matricula cada um."
# Com terminal, a chave de recuperação sai deste servidor já na instalação: aparece na tela (nunca no registro), o
# operador guarda e cola de volta, e só então o arquivo é apagado.
if [ -f /root/possessio-recovery.key ] && [ "$UI_INTERACTIVE" = 1 ]; then
  ui_warn "Chave de recuperação do backup: guarde AGORA num cofre de senhas fora deste servidor. Sem ela nenhum backup abre."
  printf '\n%s\n\n' "$(grep -v '^#' /root/possessio-recovery.key)" >/dev/tty
  while [ -f /root/possessio-recovery.key ] && ui_confirm "já guardou? cole a chave de volta para conferir (não: fica para depois, e a console avisa)" s; do
    printf '    chave: ' >/dev/tty; IFS= read -r rk </dev/tty || rk=""
    if printf '%s\n' "$rk" | "$CUR/deploy/container/backup.sh" key-saved >/dev/null 2>&1; then ui_ok "a chave confere e saiu deste servidor"
    else ui_err "não confere com a chave deste servidor"; fi
  done
  rk=""
fi
if [ -f /root/possessio-recovery.key ]; then
  ui_warn "Guarde a chave de recuperação do backup FORA deste servidor: sudo cat /root/possessio-recovery.key"
  ui_info "Sem ela nenhum backup abre. Depois de guardar: sudo /opt/possessio/current/deploy/container/backup.sh key-saved (confere e apaga o arquivo daqui)"
fi
ui_info "Link vencido? sudo docker restart \$(sudo docker ps -q --filter label=possessio.component=console)"
mark finished
exit 0

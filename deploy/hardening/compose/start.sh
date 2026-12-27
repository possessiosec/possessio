#!/usr/bin/env bash
# Copyright 2026 Under Protection
# SPDX-License-Identifier: AGPL-3.0-only
#
# Start do perfil de produção em Compose (BK-H21, BK-H22, critério 2 do hardening §4): resolve as imagens do
# compose, recusa tag e digest zerado, verifica assinatura e atestações e só então baixa por digest e sobe, sem
# build nem pull implícito. Imagem não verificada não sobe.
#
#   POSSESSIO_SIGNER_ISSUER=... POSSESSIO_SIGNER_IDENTITY=... POSSESSIO_GATE_IMAGE=...@sha256:... \
#     deploy/hardening/compose/start.sh [argumentos extras do `docker compose up`]
#   deploy/hardening/compose/start.sh --down     # para a pilha (unidade systemd do S-0040)
#   deploy/hardening/compose/start.sh --gate-jwks  # JWKS público da asserção, do gate em execução (relays, relay.md)
#
# Keycloak é opcional: só com POSSESSIO_IDP=keycloak (host.env ou ambiente) entra o compose.keycloak.yaml.
# Jaula do subdomínio isca (S-0066) também: só com POSSESSIO_TRAP=on entra o compose.trap.yaml.
# Telemetria e SIEM (S-0019, BK-T83, BK-T84) vêm ligados; POSSESSIO_TELEMETRY=off no host.env sobe a pilha sem eles.
# História do aparelho (S-0043, BK-DH21) também; POSSESSIO_HISTORY=off a desliga.
# Suporte remoto (S-0069, BK-RSUP19): a tela vem pronta, mas a ponte (root) só entra quando um administrador a instala;
# POSSESSIO_REMOTE_SUPPORT=off tira a tela do ar e para uma ponte já instalada.
# Política do navegador (S-0054, BK-CP70) em observação; POSSESSIO_CSP=off a tira da borda. Ela passa a barrar sozinha
# (POSSESSIO_CSP_PROMOTE=attack, o padrão): depois da janela limpa e, sob ataque, na hora. window promove só pela janela;
# off deixa a aprovação com o operador (csp.sh).
# Sync do plano de controle (BK-R10, BK-CO39): só com POSSESSIO_SYNC_CONFIG=<pasta da configuração>/sync/sync.json entra o
# compose.sync.yaml; a cada subida o service-setup.sh refaz a confiança pública da console e copia o pacote aplicado.
# Matrícula de aparelhos (compose-enroll fase A, BK-CD75): só com POSSESSIO_ENROLL_DEVICES=on entra o compose.devices.yaml,
# com o papel possessio_enroll no banco e o deploy/container/devices.sh preparando CA de aparelhos, certificado e senha.
# Modelo positivo do WAF (spec/suite/positive-model.md, BK-PM29): desligado por padrão. POSSESSIO_POSITIVE=learn ou observe
# soma o compose.positive.yaml (opções -positive-* do WAF, chave e pasta do modelo), com a chave criada uma vez pelo
# service-setup.sh. enforce não é valor daqui: só a promoção (deploy/container/positive-promote.sh) o escreve no estado.
# Só learn liga -positive-shapes (POSSESSIO_POSITIVE_SHAPES=true, BK-PM34): o WAF segue registrando formas com modelo em
# vigor, para o modelo acompanhar o tráfego; observe não registra (o modelo não muda e o journal não cresce).
#
# Host preparado por deploy/container/install.sh (S-0040, BK-CD25): lê ${POSSESSIO_HOST_ENV:-/etc/possessio/host.env}
# (LSM, comando do Compose, socket do Podman) e o release.env do pacote (digests das imagens). Só chaves conhecidas,
# sem executar os arquivos; o que já está no ambiente prevalece.
set -u
# sudo no RHEL e derivados (secure_path) não inclui /usr/local/bin, onde ficam cosign e docker-compose.
if [ "$(id -u)" = 0 ] && [ -z "${POSSESSIO_HOST_ROOT:-}" ]; then export PATH="/usr/local/sbin:/usr/local/bin:$PATH"; fi
here=$(cd "$(dirname "$0")" && pwd)
compose=${POSSESSIO_COMPOSE_FILE:-$here/compose.production.yaml}
hardening=$(cd "$here/.." && pwd)
bundle=$(cd "$hardening/../.." && pwd)

# load_env <arquivo> <regex de chaves>: exporta CHAVE=valor das linhas que casam, sem sobrescrever o ambiente.
load_env() {
  local k v
  [ -f "$1" ] || return 0
  while IFS= read -r line || [ -n "$line" ]; do
    case "$line" in ''|'#'*) continue ;; esac
    k=${line%%=*}; v=${line#*=}
    printf '%s\n' "$k" | grep -Eqx "$2" || { echo "start: chave ignorada em $1: $k" >&2; continue; }
    eval "[ -n \"\${$k+x}\" ]" || export "$k=$v"  # k já casou com a regex: eval só de nome válido
  done <"$1"
}
load_env "${POSSESSIO_HOST_ENV:-/etc/possessio/host.env}" \
  'POSSESSIO_(HOST_ENV_VERSION|ARCH|RUNTIME|COMPOSE|LSM|APPARMOR_MODE|SECOPT_(DEFAULT|ENVOY|WAF|RELAY)|ROLLOVER|SECCOMP_DIR|ACCEPT_NO_LSM|TETRAGON|BASE|BASE_MODE|IDP|TRAP|SIGNER_ISSUER|SIGNER_IDENTITY|TRUST_POLICY|ENVOY_CONFIG|SECRETS_DIR|PKI_DIR|CONFIG_DIR|DATA_DIR|LOCAL_VAULT|GATE_ASSERTION_KEY|ENROLL|COLLECTOR_URL|DECEIVE|DECEIVE_LANGS|TELEMETRY|HISTORY|REMOTE_SUPPORT|CSP|CSP_PROMOTE|OPS|GUARD|EGRESS|ENROLL_DEVICES|ENROLL_DEVICES_HOST|ENROLL_TOKEN_(ISSUER|AUDIENCE)|ENROLL_JWKS_URI|ENROLL_STEP_UP_(CLAIM|VALUES)|ENROLL_APPATTEST_(TEAM|BUNDLE)_ID|ENROLL_ANDROID_KEY|SYNC_CONFIG|POSITIVE)|DOCKER_HOST'
load_env "${POSSESSIO_RELEASE_ENV:-$bundle/release.env}" 'POSSESSIO_(VERSION|[A-Z]+_IMAGE)'
# LSM por zona: só os valores que install.sh escreve; nada de unconfined nem label=disable.
for k in POSSESSIO_SECOPT_DEFAULT POSSESSIO_SECOPT_ENVOY POSSESSIO_SECOPT_WAF POSSESSIO_SECOPT_RELAY; do
  v=${!k:-}
  case "$v" in
    ""|apparmor=possessio-default|apparmor=possessio-envoy|apparmor=possessio-waf|apparmor=possessio-relay|label=type:container_t) ;;
    no-new-privileges:true) [ -n "${POSSESSIO_ACCEPT_NO_LSM:-}" ] || { echo "start: recusado, $k sem LSM e sem POSSESSIO_ACCEPT_NO_LSM" >&2; exit 1; } ;;
    *) echo "start: recusado, $k=$v não é um perfil da suíte" >&2; exit 1 ;;
  esac
done
# Base protegida (S-0053, BK-PB08): host preparado pelo install.sh só sobe com base registrada no host.env; um host.env
# de antes da base (sem POSSESSIO_BASE) precisa de uma nova rodada do install.sh apply.
if [ -n "${POSSESSIO_HOST_ENV_VERSION:-}" ]; then
  case "${POSSESSIO_BASE:-}" in
    shirudo) ;;
    provisoria) [ "${POSSESSIO_BASE_MODE:-}" = enforce ] || echo "start: aviso, base provisória em ${POSSESSIO_BASE_MODE:-monitor}: o pós-exploração só é registrado, não barrado" >&2 ;;
    *) echo "start: recusado, host sem base protegida registrada (POSSESSIO_BASE); rode install.sh apply" >&2; exit 1 ;;
  esac
fi
# Login: sem IdP por padrão (gate + possessio-enroll); Keycloak só por escolha explícita.
files=(-f "$compose")
case "${POSSESSIO_IDP:-none}" in
  none) ;;
  keycloak) files+=(-f "$here/compose.keycloak.yaml") ;;
  *) echo "start: POSSESSIO_IDP desconhecido: $POSSESSIO_IDP (use none ou keycloak)" >&2; exit 1 ;;
esac
case "${POSSESSIO_TRAP:-off}" in
  off) ;;
  on) files+=(-f "$here/compose.trap.yaml") ;;
  *) echo "start: POSSESSIO_TRAP desconhecido: $POSSESSIO_TRAP (use on ou off)" >&2; exit 1 ;;
esac
for k in POSSESSIO_TELEMETRY POSSESSIO_HISTORY POSSESSIO_REMOTE_SUPPORT POSSESSIO_CSP POSSESSIO_OPS POSSESSIO_GUARD; do
  case "${!k:-on}" in on|off) ;; *) echo "start: $k desconhecido: ${!k} (use on ou off)" >&2; exit 1 ;; esac
done
case "${POSSESSIO_EGRESS:-off}" in on|off) ;; *) echo "start: POSSESSIO_EGRESS desconhecido: $POSSESSIO_EGRESS (use on ou off)" >&2; exit 1 ;; esac
case "${POSSESSIO_CSP_PROMOTE:-attack}" in off|window|attack) ;; *) echo "start: POSSESSIO_CSP_PROMOTE desconhecido: $POSSESSIO_CSP_PROMOTE (use off, window ou attack)" >&2; exit 1 ;; esac
# Segundo salto (relay.md, BK-RY30): apps.sh apply escreve compose.relay.yaml ao lado da configuração quando alguma
# aplicação tem relay; o arquivo é do root e só tem os serviços relay-<nome> e a rede deles.
relay_compose="${POSSESSIO_CONFIG_DIR:-/etc/possessio}/compose.relay.yaml"
[ -f "$relay_compose" ] && files+=(-f "$relay_compose")
# Matrícula de servidores pela console (agent-enrollment.md): só com POSSESSIO_ENROLL=1 (deploy/container/enroll.sh
# setup). O pin vem sempre do certificado do coletor em uso, para a console nunca mostrar um pin velho.
if [ "${POSSESSIO_ENROLL:-}" = 1 ]; then
  ccrt="${POSSESSIO_PKI_DIR:-/etc/possessio/pki}/collector/collector.crt"
  if [ -z "${POSSESSIO_COLLECTOR_PIN:-}" ] && [ -f "$ccrt" ]; then
    POSSESSIO_COLLECTOR_PIN=$(set -o pipefail; openssl x509 -in "$ccrt" -pubkey -noout 2>/dev/null | openssl pkey -pubin -outform der 2>/dev/null \
      | openssl dgst -sha256 -r | cut -d' ' -f1)
    export POSSESSIO_COLLECTOR_PIN
  fi
  # Parar não usa o pin: sem o certificado (restauração depois de perder a PKI), a pilha ainda precisa parar.
  if [ "${1:-}" = --down ] && [ -z "${POSSESSIO_COLLECTOR_PIN:-}" ]; then export POSSESSIO_COLLECTOR_PIN=nenhum
  else printf '%s' "${POSSESSIO_COLLECTOR_PIN:-}" | grep -Eqx '[0-9a-f]{64}' || { echo "start: recusado, pin do coletor ilegível ($ccrt)" >&2; exit 1; }
  fi
  case "${POSSESSIO_COLLECTOR_URL:-}" in https://*) ;; *) echo "start: recusado, POSSESSIO_COLLECTOR_URL ausente (rode enroll.sh setup)" >&2; exit 1 ;; esac
  files+=(-f "$here/compose.enroll.yaml")
fi
# Matrícula de aparelhos (compose-enroll fase A, BK-CD75): desligada por padrão, sem serviço e sem o papel no banco.
# Ligada, o compose.devices.yaml traz o possessio-enroll; valor fora de on/off não sobe nada.
devices=
case "${POSSESSIO_ENROLL_DEVICES:-off}" in
  off) ;;
  on) devices=1; files+=(-f "$here/compose.devices.yaml") ;;
  *) echo "start: POSSESSIO_ENROLL_DEVICES desconhecido: $POSSESSIO_ENROLL_DEVICES (use on ou off)" >&2; exit 1 ;;
esac
# Sync do plano de controle (BK-R10, BK-CO39): desligado por padrão. Ligado, o gate lê a configuração na pasta do sync
# (só leitura) e a console recebe só a cópia do pacote aplicado. O caminho é fixo porque o sync.json, lido dentro do
# contêiner, nomeia os outros arquivos por /etc/possessio/sync; outro valor recusa, para o gate não subir sem o sync
# que o operador pediu.
sync_on=
sync_conf="${POSSESSIO_CONFIG_DIR:-/etc/possessio}/sync/sync.json"
case "${POSSESSIO_SYNC_CONFIG:-}" in
  "") ;;
  "$sync_conf") sync_on=1; files+=(-f "$here/compose.sync.yaml") ;;
  *) echo "start: recusado, POSSESSIO_SYNC_CONFIG=$POSSESSIO_SYNC_CONFIG: use $sync_conf (o gate o lê em /etc/possessio/sync/sync.json)" >&2; exit 1 ;;
esac
if [ -n "$sync_on" ] && [ "${1:-}" != --down ] && [ ! -f "$sync_conf" ]; then
  echo "start: recusado, POSSESSIO_SYNC_CONFIG ligado e $sync_conf ausente" >&2; exit 1
fi
# Modelo positivo (BK-PM29): só acrescenta recusas, e só depois de 72 h observando o mesmo modelo, então a pilha nunca
# espera por ele. Pedido e não preparado (sem como criar a chave ou a pasta), o WAF sobe sem as opções e avisa. Parar
# não cria nada: só soma o arquivo, para o Compose achar o mesmo projeto.
case "${POSSESSIO_POSITIVE:-off}" in
  off) ;;
  learn|observe)
    if [ "$POSSESSIO_POSITIVE" = learn ]; then export POSSESSIO_POSITIVE_SHAPES=true; else export POSSESSIO_POSITIVE_SHAPES=false; fi
    if [ "${1:-}" = --down ]; then files+=(-f "$here/compose.positive.yaml")
    elif pkey=$(sh "$bundle/deploy/container/service-setup.sh" ensure positive); then
      export POSSESSIO_POSITIVE_KEY_FILE="$pkey"; files+=(-f "$here/compose.positive.yaml")
    else echo "start: AVISO, POSSESSIO_POSITIVE=$POSSESSIO_POSITIVE e o modelo positivo não foi preparado: o WAF sobe sem ele até o motivo acima ser resolvido (rode start.sh de novo)" >&2; fi ;;
  *) echo "start: POSSESSIO_POSITIVE desconhecido: $POSSESSIO_POSITIVE (use off, learn ou observe; enforce só pela promoção, positive-promote.sh)" >&2; exit 1 ;;
esac
case "${DOCKER_HOST:-unix://}" in unix://*) ;; *) echo "start: recusado, DOCKER_HOST só por socket unix local" >&2; exit 1 ;; esac

# Comando do Compose: "docker compose" (padrão) ou "docker-compose" (Podman via podman.socket).
case "${POSSESSIO_COMPOSE:-docker compose}" in
  "docker compose") dc=(docker compose) ;;
  docker-compose) dc=(docker-compose) ;;
  *) echo "start: POSSESSIO_COMPOSE desconhecido: $POSSESSIO_COMPOSE" >&2; exit 1 ;;
esac

# Restauração que falhou e não se desfez (backup.sh, ST-1137): banco e senhas podem ser de cópias diferentes. Só o banco
# sobe, para a restauração ser repetida; o resto espera, inclusive o boot.
half="${POSSESSIO_CONFIG_DIR:-/etc/possessio}/.restore-half"
if [ -e "$half" ] && [ "${1:-}" != --down ] && [ "$*" != postgres ]; then
  echo "start: restauração pela metade ($(cat "$half" 2>/dev/null)): suba só o banco (start.sh postgres) e repita backup.sh restore" >&2; exit 1
fi
if [ "${1:-}" = --down ]; then
  shift
  exec "${dc[@]}" "${files[@]}" down "$@"
fi
# JWKS público da asserção (relay.md, BK-RY33), para os relays: o gate em execução imprime só a chave pública.
if [ "${1:-}" = --gate-jwks ]; then
  exec "${dc[@]}" "${files[@]}" exec -T gate /possessio-gate jwks
fi

# O Compose v1 ignora deploy.replicas: a telemetria desligada subiria do mesmo jeito. O instalador já exige >= 2.20.
case "$("${dc[@]}" version --short 2>/dev/null || true)" in
  1.*|v1.*) echo "start: recusado, Compose v1 (${dc[*]}): instale o Compose v2, 2.20 ou mais novo (docker-compose-plugin)" >&2; exit 1 ;;
esac

# Matrícula de aparelhos (BK-CD76): configuração conferida, CA de aparelhos, certificado do serviço e senha do papel
# criados se faltarem, e a chave da CA recusada se exposta. Antes de baixar qualquer imagem: falha aqui não sobe nada.
if [ -n "$devices" ]; then
  sh "$bundle/deploy/container/devices.sh" ensure || { echo "start: recusado, matrícula de aparelhos ligada e não preparada (devices.sh check)" >&2; exit 1; }
fi

# shellcheck source=deploy/hardening/compose/rollover.sh
. "$here/rollover.sh"
refs=$(mktemp "${TMPDIR:-/tmp}/possessio-start.XXXXXX")
trap 'rm -f "$refs"; zd_exit' EXIT

"${dc[@]}" "${files[@]}" config --images >"$refs" || { echo "start: compose inválido" >&2; exit 1; }
[ -s "$refs" ] || { echo "start: nenhuma imagem no compose" >&2; exit 1; }
"$hardening/check-digests.sh" --release --refs "$refs" || { echo "start: recusado, imagem sem digest" >&2; exit 1; }
# shellcheck disable=SC2046
"$hardening/verify.sh" --policy "${POSSESSIO_TRUST_POLICY:-$hardening/trust-policy.txt}" $(cat "$refs") \
  || { echo "start: recusado, imagem sem assinatura ou atestação válida" >&2; exit 1; }
"${dc[@]}" "${files[@]}" pull || exit 1
# Unidades do systemd que a atualização automática não instalaria, e certificados internos a menos de 30 dias do fim
# (BK-CR01, BK-CR05). Nenhum dos dois impede a subida: os certificados em uso ainda valem.
csh="$bundle/deploy/container/certs.sh"
sh "$bundle/deploy/container/units.sh" ensure || echo "start: aviso, unidades do systemd não atualizadas" >&2
sh "$csh" renew --files || echo "start: AVISO, renovação dos certificados internos incompleta (certs.sh check)" >&2
# Telemetria (BK-T84): com a imagem já verificada e baixada, cria o que falta (instalação de antes dela não tem chaves,
# certificados nem telemetry.json). Desligada, ou sem como preparar, a pilha sobe sem ela: zero réplicas e a console sem
# o endereço, que mostra o SIEM como não configurado. A proteção nunca espera por ela.
tsetup="$bundle/deploy/container/telemetry-setup.sh"
if [ "${POSSESSIO_TELEMETRY:-on}" = on ] && sh "$tsetup" ensure; then
  unset POSSESSIO_TELEMETRY_REPLICAS POSSESSIO_TELEMETRY_URL
else
  export POSSESSIO_TELEMETRY_REPLICAS=0 POSSESSIO_TELEMETRY_URL=
  sh "$tsetup" placeholders || echo "start: aviso, segredos vazios da telemetria não criados; a console pode não subir" >&2
  if [ "${POSSESSIO_TELEMETRY:-on}" = off ]; then echo "start: telemetria desligada (POSSESSIO_TELEMETRY=off): nada vai para o SIEM" >&2
  else echo "start: AVISO, a pilha sobe SEM telemetria: nada vai para o SIEM até o motivo acima ser resolvido (rode start.sh de novo)" >&2; fi
fi
# História do aparelho (BK-DH21): mesmo tratamento. Sem ela o gate não escreve o caminho dos pedidos e a tela da console
# diz como ligar.
ssetup="$bundle/deploy/container/service-setup.sh"
if [ "${POSSESSIO_HISTORY:-on}" = on ] && sh "$ssetup" ensure history; then
  unset POSSESSIO_HISTORY_REPLICAS POSSESSIO_HISTORY_DIR POSSESSIO_HISTORY_FEED
else
  export POSSESSIO_HISTORY_REPLICAS=0 POSSESSIO_HISTORY_DIR="" POSSESSIO_HISTORY_FEED=""
  sh "$ssetup" placeholders history || echo "start: aviso, pastas da história do aparelho não criadas; a console pode não subir" >&2
  if [ "${POSSESSIO_HISTORY:-on}" = off ]; then echo "start: história do aparelho desligada (POSSESSIO_HISTORY=off)" >&2
  else echo "start: AVISO, a pilha sobe SEM a história do aparelho até o motivo acima ser resolvido (rode start.sh de novo)" >&2; fi
fi
# Sync do plano de controle (BK-CO39): pastas do estado do gate e da cópia do pacote, cópia do pacote aplicado e, pela
# imagem do gate já verificada, o arquivo de confiança pública da console, refeito a cada subida (instalação e cada
# atualização passam por aqui). Falha não impede a subida: a proteção não depende da tela, que diz no_trust.
if [ -n "$sync_on" ]; then
  sh "$ssetup" ensure sync || echo "start: AVISO, sync ligado e a confiança pública da console não foi refeita: a tela Política e pacotes mostra o pacote como não verificado (no_trust) até isto passar (rode start.sh de novo)" >&2
fi
# Suporte remoto (BK-RSUP19): só as pastas que a console monta. A ponte não é instalada aqui.
sh "$ssetup" placeholders support || echo "start: aviso, pastas do suporte remoto não criadas; a console pode não subir" >&2
if [ "${POSSESSIO_REMOTE_SUPPORT:-on}" = off ]; then
  export POSSESSIO_REMOTE_SUPPORT_SOCKET="" POSSESSIO_REMOTE_SUPPORT_STATE=""
else unset POSSESSIO_REMOTE_SUPPORT_SOCKET POSSESSIO_REMOTE_SUPPORT_STATE; fi
# Agente de operação (BK-OP55): roda no host, instalado pelo units.sh acima. Sem ele a console diz como ligar, em vez de
# mostrar uma tela sem dados.
sh "$ssetup" placeholders ops || echo "start: aviso, pasta do status de operação não criada; a console pode não subir" >&2
if [ "${POSSESSIO_OPS:-on}" = off ]; then
  export POSSESSIO_OPS_STATUS=""
  echo "start: agente de operação desligado (POSSESSIO_OPS=off): Início, Armazenamento e Atualizações ficam sem dados" >&2
elif grep -qs -- '-status-dir' "${POSSESSIO_HOST_ROOT:-}/etc/systemd/system/possessio-ops.service"; then unset POSSESSIO_OPS_STATUS
else
  export POSSESSIO_OPS_STATUS=""
  echo "start: aviso, sem o agente de operação (precisa de systemd e do install.sh apply --systemd): Início, Armazenamento e Atualizações ficam sem dados" >&2
fi
# Contratos por aplicação (BK-G94, BK-CD83): chave do operador e a pasta que gate e console montam só leitura. Sem a
# chave nada muda no que já vale: o gate só precisa da pública. Desligado, os dois recebem a pasta vazia de nome.
gdir="${POSSESSIO_CONFIG_DIR:-/etc/possessio}/guard"
if [ "${POSSESSIO_GUARD:-on}" = off ]; then
  export POSSESSIO_GUARD_DIR=""
  echo "start: contratos por aplicação desligados (POSSESSIO_GUARD=off)" >&2
else
  unset POSSESSIO_GUARD_DIR
  sh "$bundle/deploy/container/guard.sh" ensure || echo "start: aviso, sem a chave do operador: os contratos em vigor seguem valendo, mas guard.sh não assina outros até o motivo acima ser resolvido" >&2
fi
[ -d "$gdir" ] || { mkdir -p "$gdir" && chmod 0755 "$gdir"; } || echo "start: aviso, $gdir não criada; gate e console podem não subir" >&2
# Política do navegador (BK-CP55, BK-CP73): o filtro só entra na borda que o apps.sh gerou, com o serviço pronto, e sai
# dela quando a proteção é desligada; cada aplicação tem o seu modo no host virtual dela. Mudou a borda, o Envoy é
# recriado no fim. A marca envoy-recreate.pending (o apps.sh a grava antes de trocar o arquivo) sobrevive a uma subida
# que falhou: o arquivo já igual não esconde que o Envoy em execução ainda tem a borda velha.
edge_pending="${POSSESSIO_CONFIG_DIR:-/etc/possessio}/envoy-recreate.pending"
edge_changed="" csp_mode=off csp_apps=()
# Borda gerada por uma versão sem a página de manutenção (BK-OP63): gerada de novo com as mesmas respostas. Falhou: a de
# antes continua valendo, e a troca é no lugar.
if [ -n "${POSSESSIO_ENVOY_CONFIG:-}" ] && [ -f "$POSSESSIO_ENVOY_CONFIG" ] && [ -f "${POSSESSIO_CONFIG_DIR:-/etc/possessio}/apps.env" ] \
  && ! grep -q possessio.maintenance.percent "$POSSESSIO_ENVOY_CONFIG"; then
  if POSSESSIO_EDGE_RESTART=true sh "$bundle/deploy/container/apps.sh" refresh "${POSSESSIO_CONFIG_DIR:-/etc/possessio}/apps.env" >&2; then
    : >"$edge_pending"; edge_changed=1
  else echo "start: AVISO, a borda não foi atualizada para esta versão; a de antes continua (apps.sh refresh)" >&2; fi
fi
if [ "${POSSESSIO_CSP:-on}" = on ]; then
  if [ -z "${POSSESSIO_ENVOY_CONFIG:-}" ]; then echo "start: sem POSSESSIO_ENVOY_CONFIG, a borda não é a do apps.sh: a CSP não entra nela" >&2
  elif line=$(sh "$ssetup" ensure csp); then read -r csp_mode csp_apps_line <<<"$line"; read -ra csp_apps <<<"${csp_apps_line:-}"
  else csp_mode=off; fi
fi
edge_cmd() { # edge_cmd csp-edge <modo> [APP=modo ...] | egress-edge [APP=modo ...]: 0 com a borda nesse estado
  local rc=0
  [ -n "${POSSESSIO_ENVOY_CONFIG:-}" ] || return 0
  sh "$bundle/deploy/container/apps.sh" "$@" || rc=$?
  [ "$rc" = 10 ] && { edge_changed=1; rc=0; }
  return "$rc"
}
if [ "$csp_mode" != off ] && ! edge_cmd csp-edge "$csp_mode" ${csp_apps[@]+"${csp_apps[@]}"}; then csp_mode=off; fi
if [ "$csp_mode" = off ]; then
  edge_cmd csp-edge off || { echo "start: recusado, a borda ainda depende da CSP e não deu para tirá-la" >&2; exit 1; }
  export POSSESSIO_CSP_REPLICAS=0 POSSESSIO_CSP_DIR="" POSSESSIO_CSP_EVENTS="" POSSESSIO_CSP_STATE=""
  sh "$ssetup" placeholders csp || echo "start: aviso, pastas da CSP não criadas; a console pode não subir" >&2
  if [ "${POSSESSIO_CSP:-on}" = off ]; then echo "start: política do navegador desligada (POSSESSIO_CSP=off)" >&2
  else echo "start: AVISO, a pilha sobe SEM a política do navegador até o motivo acima ser resolvido (rode start.sh de novo)" >&2; fi
else
  unset POSSESSIO_CSP_REPLICAS POSSESSIO_CSP_DIR POSSESSIO_CSP_EVENTS POSSESSIO_CSP_STATE
fi
# Sem a CSP na borda o csp-auto nem sobe: a política fica só leitura.
csp_promote=${POSSESSIO_CSP_PROMOTE:-attack}
[ "$csp_mode" = off ] && csp_promote=off
case "$csp_promote" in
  off) export POSSESSIO_CSP_PROPOSE=true POSSESSIO_CSP_POLICY_MODE=ro POSSESSIO_CSP_POSTURE="" ;;
  window) export POSSESSIO_CSP_PROPOSE=false POSSESSIO_CSP_POLICY_MODE=rw POSSESSIO_CSP_POSTURE="" ;;
  attack) export POSSESSIO_CSP_PROPOSE=false POSSESSIO_CSP_POLICY_MODE=rw POSSESSIO_CSP_POSTURE=/etc/envoy/runtime ;;
esac
# Guarda de saída (S-0038, BK-QC17, BK-CD84): opcional, fora por padrão. Ligada, o filtro entra só no host virtual das
# aplicações que têm arquivo em egress/. Se a preparação falha, a borda fica como está: tirar o filtro deixaria sem
# leitura uma aplicação já em bloqueio; quem o tira é POSSESSIO_EGRESS=off.
egress_line=""
if [ "${POSSESSIO_EGRESS:-off}" = on ]; then
  export POSSESSIO_EGRESS_DIR=/var/log/possessio-egress
  if [ -z "${POSSESSIO_ENVOY_CONFIG:-}" ]; then echo "start: sem POSSESSIO_ENVOY_CONFIG, a borda não é a do apps.sh: a guarda de saída não entra nela" >&2
  elif egress_line=$(sh "$ssetup" ensure egress); then
    read -ra egress_apps <<<"$egress_line"
    edge_cmd egress-edge ${egress_apps[@]+"${egress_apps[@]}"} || echo "start: AVISO, a guarda de saída não entrou na borda (motivo acima); ela fica como estava" >&2
    [ -n "$egress_line" ] || echo "start: guarda de saída ligada e sem aplicação: egress.sh apply APP ARQUIVO" >&2
  else
    echo "start: AVISO, guarda de saída não preparada (motivo acima); a borda fica como estava" >&2
    egress_line=$(sed -n 's/^ *# possessio-egress:begin vhost //p' "$POSSESSIO_ENVOY_CONFIG" 2>/dev/null || true)
  fi
else
  edge_cmd egress-edge || { echo "start: recusado, a borda ainda depende da guarda de saída e não deu para tirá-la" >&2; exit 1; }
  export POSSESSIO_EGRESS_DIR=""
fi
sh "$ssetup" placeholders egress || echo "start: aviso, pastas da guarda de saída não criadas; a console pode não subir" >&2
if [ -n "$egress_line" ]; then export POSSESSIO_EGRESS_REPLICAS=1; else export POSSESSIO_EGRESS_REPLICAS=0; fi
# Vault local do instalador (S-0040, BK-CD66): de pé e desselado antes do gate, ligado à rede kms antes do up -d.
vlocal="$bundle/deploy/container/vault-local.sh"
if [ "${POSSESSIO_LOCAL_VAULT:-}" = 1 ]; then "$vlocal" up || { echo "start: Vault local não subiu" >&2; exit 1; }; fi
# ACL do Redis gravada antes do dono da sessão da aplicação (S-0070): a linha do possessio-gate exatamente como o
# instalador a escrevia ganha ~possessio:appsess:* e +getex, e nada além. O Redis lê o arquivo ao subir, então é
# recriado. Uma ACL em outro formato (Vault Agent, edição do operador) fica como está: com appSessions ligado, o gate
# recusa subir e diz o que falta na ACL.
acl="${POSSESSIO_SECRETS_DIR:-/run/possessio-secrets}/redis-users.acl"
acl_old='^user possessio-gate on #[0-9a-f]\{64\} ~possessio:jti:\* -@all +set +auth +ping$'
acl_new='s/^\(user possessio-gate on #[0-9a-f]\{64\}\) ~possessio:jti:\* -@all +set +auth +ping$/\1 ~possessio:jti:* ~possessio:appsess:* -@all +set +getex +auth +ping/'
acl_migrated=
if [ -f "$acl" ] && grep -q "$acl_old" "$acl"; then
  # reescreve no lugar: dono e modo (0400, usuário do Redis) ficam os do arquivo
  if ! new=$(sed "$acl_new" "$acl") || ! printf '%s\n' "$new" >"$acl"; then echo "start: recusado, não deu para atualizar a ACL do Redis em $acl" >&2; exit 1; fi
  echo "start: ACL do Redis atualizada para o dono da sessão da aplicação (S-0070)" >&2
  acl_migrated=1
fi
# Vault local: a rede kms do projeto precisa existir, com o Vault nela (alias vault.example.com), antes do gate
# partir. Com o connect só depois do up -d, a primeira partida do gate morria em "no such host" (simulador de
# operador). up --no-start cria redes e contêineres sem subir nada; o connect do fim fica como garantia (idempotente).
if [ "${POSSESSIO_LOCAL_VAULT:-}" = 1 ]; then
  # Com o gate no ar a rede existe, e este passo recriaria parados os contêineres que mudaram (BK-OP61): fica de fora.
  if [ -z "$("${dc[@]}" "${files[@]}" ps -q gate 2>/dev/null)" ]; then
    "${dc[@]}" "${files[@]}" up --no-start --no-build --pull never "$@" || exit 1
  fi
  "$vlocal" connect || { echo "start: Vault local fora da rede kms" >&2; exit 1; }
fi
[ -f "$edge_pending" ] && edge_changed=1
# Com a pilha no ar, cada componente do caminho do pedido é trocado sem derrubar o tráfego (BK-OP61..BK-OP68).
zd_plan "$@" || { echo "start: recusado, a troca não terminou" >&2; exit 1; }
envoy_before=$("${dc[@]}" "${files[@]}" ps -q envoy 2>/dev/null || true)
[ -n "$up_skip" ] || "${dc[@]}" "${files[@]}" up -d --no-build --pull never ${up_args[@]+"${up_args[@]}"} || exit 1
if [ -n "$edge_changed" ]; then
  # O up acima já recria o Envoy quando a imagem dele mudou (atualização): recriar de novo derrubaria o tráfego duas
  # vezes. Só força quando o contêiner é o mesmo de antes do up.
  envoy_after=$("${dc[@]}" "${files[@]}" ps -q envoy 2>/dev/null || true)
  if [ -z "$envoy_after" ] || [ "$envoy_after" = "$envoy_before" ]; then
    "${dc[@]}" "${files[@]}" up -d --no-build --pull never --no-deps --force-recreate envoy || exit 1
  fi
  rm -f "$edge_pending"
fi
if [ -n "$acl_migrated" ]; then
  "${dc[@]}" "${files[@]}" up -d --no-build --pull never --no-deps --force-recreate redis || exit 1
fi
if [ "${POSSESSIO_LOCAL_VAULT:-}" = 1 ]; then "$vlocal" connect; fi
# Serviço que já rodava e não foi recriado ainda usa o certificado antigo: recarrega ou reinicia só esses.
sh "$csh" apply || echo "start: AVISO, certificado renovado e ainda não aplicado em todos os serviços (certs.sh apply)" >&2
# Cadastro (S-0006, BK-A30..A33, BK-CD74): o banco possessio nasce vazio e o gate entra como possessio_gate, que só lê
# a visão das chaves e só anexa observações. deploy/sql/gate-read-side.sql cria tabelas, visão, papel e permissões; é
# idempotente e roda a cada subida numa transação só, pelo superusuário local no socket (peer). A senha do papel segue
# o arquivo postgres-gate-password do host: vai pela entrada padrão do psql, nunca em argumento nem em variável
# exportada. Sem o papel o gate recusa tudo por unavailable.REGISTRY; por isso a falha aqui é falha da subida.
# Com a matrícula de aparelhos ligada (BK-CD77), na mesma transação: deploy/sql/enroll-write-side.sql (papel
# possessio_enroll, o único que escreve no cadastro), deploy/sql/maintenance.sql (papel de manutenção, sem login usável) e
# a senha do possessio_enroll do arquivo postgres-enroll-password, pelo mesmo caminho. Desligada, nada disso vai ao banco.
registry() {
  local sql="$bundle/deploy/sql/gate-read-side.sql" pwf="${POSSESSIO_SECRETS_DIR:-/run/possessio-secrets}/postgres-gate-password" pw i
  local esql="$bundle/deploy/sql/enroll-write-side.sql" msql="$bundle/deploy/sql/maintenance.sql"
  local epwf="${POSSESSIO_SECRETS_DIR:-/run/possessio-secrets}/postgres-enroll-password" epw=
  [ -n "$("${dc[@]}" "${files[@]}" ps -q postgres 2>/dev/null)" ] || return 0 # subida parcial sem o PostgreSQL
  [ -s "$sql" ] || { echo "start: $sql fora do pacote" >&2; return 1; }
  pw=$(cat "$pwf" 2>/dev/null) || pw=
  [[ "$pw" =~ ^[A-Za-z0-9._~+/=-]{16,255}$ ]] || { echo "start: senha do possessio_gate ausente ou com caractere fora de [A-Za-z0-9._~+/=-] em $pwf" >&2; return 1; }
  if [ -n "$devices" ]; then
    [ -s "$esql" ] && [ -s "$msql" ] || { echo "start: $esql ou $msql fora do pacote" >&2; return 1; }
    epw=$(cat "$epwf" 2>/dev/null) || epw=
    [[ "$epw" =~ ^[A-Za-z0-9._~+/=-]{16,255}$ ]] || { echo "start: senha do possessio_enroll ausente ou com caractere fora de [A-Za-z0-9._~+/=-] em $epwf" >&2; return 1; }
  fi
  for ((i = 0; i < ${POSSESSIO_PG_WAIT:-90}; i++)); do
    "${dc[@]}" "${files[@]}" exec -T postgres pg_isready -q -h /var/run/postgresql -d possessio >/dev/null 2>&1 && break
    sleep 1
  done
  { cat "$sql"
    if [ -n "$devices" ]; then cat "$esql" "$msql"; printf "ALTER ROLE possessio_enroll PASSWORD '%s';\n" "$epw"; fi
    printf "ALTER ROLE possessio_gate PASSWORD '%s';\n" "$pw"; } \
    | "${dc[@]}" "${files[@]}" exec -T postgres psql -q -X -1 -v ON_ERROR_STOP=1 -U postgres -d possessio >/dev/null
}
registry || { echo "start: o cadastro (papel possessio_gate de deploy/sql/gate-read-side.sql) não foi preparado: o gate recusa por unavailable.REGISTRY até isto passar; rode start.sh de novo" >&2; exit 1; }
# Chave pública com que a guarda de saída confere o contexto que o gate assina (BK-QC11): só depois do gate de pé. O
# serviço relê o arquivo sozinho; sem ele, a identidade vem só do login declarado, e o resto aparece como não conferido.
if [ -n "$egress_line" ]; then
  jw="${POSSESSIO_CONFIG_DIR:-/etc/possessio}/egress/gate-jwks.json" got=""
  for ((i = 0; i < ${POSSESSIO_JWKS_WAIT:-15}; i++)); do
    got=$("${dc[@]}" "${files[@]}" exec -T gate /possessio-gate jwks 2>/dev/null </dev/null) || got=""
    case "$got" in *'"kty":"EC"'*) break ;; esac
    got=""; sleep 1
  done
  if [ -z "$got" ] || ! printf '%s\n' "$got" >"$jw.new" || ! chmod 0644 "$jw.new" || ! mv -f "$jw.new" "$jw"; then
    echo "start: AVISO, guarda de saída sem a chave pública do gate: rode start.sh de novo com o gate de pé" >&2
  fi
fi

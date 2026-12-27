#!/usr/bin/env bash
# Copyright 2026 Under Protection
# SPDX-License-Identifier: AGPL-3.0-only
# Critério 2 do hardening §4: o perfil de produção não sobe imagem por tag nem sem assinatura válida.
# shellcheck disable=SC2015  # cond && h_pass || h_failed: h_pass só imprime e nunca falha
. "$(dirname "$0")/lib.sh"
h_sandbox
S="$H_DIR/compose/start.sh"
SUITE=registry.example.com/possessio/gate@sha256:1111111111111111111111111111111111111111111111111111111111111111
export POSSESSIO_SIGNER_ISSUER=https://token.actions.githubusercontent.com
export POSSESSIO_SIGNER_IDENTITY='^https://github\.com/example/possessio/.*$'
export STUB_DOCKER_IMAGES="$H_TMP/images"
# Nada do host de verdade: sem CA do instalador aqui, a telemetria fica de fora e a pilha sobe do mesmo jeito.
export POSSESSIO_HOST_ROOT=1 POSSESSIO_CONFIG_DIR="$H_TMP/conf" POSSESSIO_SECRETS_DIR="$H_TMP/sec" POSSESSIO_DATA_DIR="$H_TMP/data" POSSESSIO_RUN_DIR="$H_TMP/run"
POSSESSIO_TELEMETRY_OWNER=$(id -u):$(id -g); export POSSESSIO_TELEMETRY_OWNER
mkdir -p "$H_TMP/conf" "$H_TMP/sec" "$H_TMP/data"

printf '%s\nredis:7.4\n' "$SUITE" >"$H_TMP/images"
h_run "$S"; h_expect "imagem por tag impede a subida" 1 "redis:7.4"
h_not_called "nada sobe com tag" "up"

printf '%s\n' "$SUITE" >"$H_TMP/images"
STUB_COSIGN_UNSIGNED="$SUITE" h_run "$S"; h_expect "imagem sem assinatura impede a subida" 1 "assinatura"
h_not_called "nada sobe sem assinatura" " up "

: >"$STUB_LOG"
h_run "$S"; h_expect "imagens fixadas e assinadas sobem" 0
h_called "baixa por digest antes de subir" "compose.production.yaml pull"
h_called "sobe sem build nem pull implícito" "up -d --no-build --pull never"
# Boot pela unidade possessio-stack.service: sem HOME. Antes a verificação morria e nada subia, nem o Vault local
# (vault-local.sh up vem depois dela): o gate reiniciava sem a chave. Achado ao religar a VM do ensaio amd64.
: >"$STUB_LOG"
h_run env -u HOME -u POSSESSIO_CI_TOOLS bash "$S"; h_expect "boot sem HOME: verifica e sobe" 0
h_called "boot sem HOME chega ao up" "up -d --no-build --pull never"
# Vault local (simulador de operador): o gate partia antes do Vault estar na rede kms e morria em "no such host".
# A rede é criada com up --no-start, o Vault entra nela e só então vem o up -d; sem o Vault local, nada muda.
grep -q -- "--no-start" "$STUB_LOG" && h_failed "sem Vault local não há up --no-start" || h_pass "sem Vault local não há up --no-start"
lns=$(grep -n -e 'up --no-start --no-build --pull never' -e '"$vlocal" connect' -e 'up -d --no-build --pull never ${up_args' "$S" | cut -d: -f1 | tr '\n' ' ')
set -- $lns
if [ $# -eq 4 ] && [ "$1" -lt "$2" ] && [ "$2" -lt "$3" ] && [ "$3" -lt "$4" ] \
  && sed -n "${1}p;${2}p;${4}p" "$S" | grep -c 'connect' | grep -qx 2 && sed -n "${3}p" "$S" | grep -q 'up -d'; then
  h_pass "Vault local: up --no-start, connect, up -d, connect de garantia"
else
  h_failed "ordem do Vault local em start.sh" "$(grep -n -e 'no-start' -e 'vlocal" connect' -e 'up -d --no-build' "$S")"
fi

# S-0040 BK-CD25: host.env do install.sh decide Compose e LSM; só chaves conhecidas; o ambiente prevalece.
HE="$H_TMP/host.env"
printf '%s\n' "POSSESSIO_COMPOSE=docker-compose" "POSSESSIO_SECOPT_ENVOY=label=type:container_t" "EVIL_KEY=1" >"$HE"
: >"$STUB_LOG"
POSSESSIO_HOST_ENV=$HE h_run "$S"; h_expect "host.env com docker-compose (Podman) sobe" 0 "chave ignorada"
h_called "usa docker-compose do host.env" "docker-compose -f"
printf '%s\n' "POSSESSIO_SECOPT_WAF=apparmor=unconfined" >"$HE"
: >"$STUB_LOG"
POSSESSIO_HOST_ENV=$HE h_run "$S"; h_expect "LSM fora dos perfis da suíte é recusado" 1 "não é um perfil da suíte"
h_not_called "nada sobe com LSM desconhecido" " up "
printf '%s\n' "POSSESSIO_SECOPT_DEFAULT=no-new-privileges:true" >"$HE"
POSSESSIO_HOST_ENV=$HE h_run "$S"; h_expect "sem LSM só com o aceite registrado" 1 "POSSESSIO_ACCEPT_NO_LSM"
printf '%s\n' "DOCKER_HOST=tcp://10.0.0.1:2375" >"$HE"
POSSESSIO_HOST_ENV=$HE h_run "$S"; h_expect "DOCKER_HOST por TCP é recusado" 1 "socket unix"
printf '%s\n' "POSSESSIO_COMPOSE=docker-compose" >"$HE"
POSSESSIO_COMPOSE="docker compose" POSSESSIO_HOST_ENV=$HE h_run "$S"; h_expect "ambiente prevalece sobre host.env" 0
: >"$STUB_LOG"
POSSESSIO_HOST_ENV=$HE h_run "$S" --down; h_expect "--down para a pilha" 0
h_called "--down chama compose down" "docker-compose -f"
grep -q " down" "$STUB_LOG" && h_pass "down sem verificar imagens" || h_failed "down"

# S-0053 BK-PB08: host.env do instalador sem base registrada não sobe; provisória em monitor sobe com aviso.
printf '%s\n' "POSSESSIO_HOST_ENV_VERSION=1" >"$HE"
: >"$STUB_LOG"
POSSESSIO_HOST_ENV=$HE h_run "$S"; h_expect "host.env sem base protegida é recusado" 1 "sem base protegida"
h_not_called "nada sobe sem base" " up "
printf '%s\n' "POSSESSIO_HOST_ENV_VERSION=1" "POSSESSIO_BASE=provisoria" "POSSESSIO_BASE_MODE=monitor" >"$HE"
POSSESSIO_HOST_ENV=$HE h_run "$S"; h_expect "base provisória em monitor sobe com aviso" 0 "só é registrado, não barrado"
printf '%s\n' "POSSESSIO_HOST_ENV_VERSION=1" "POSSESSIO_BASE=shirudo" >"$HE"
POSSESSIO_HOST_ENV=$HE h_run "$S"; h_expect "base completa sobe" 0
printf '%s\n' "POSSESSIO_HOST_ENV_VERSION=1" "POSSESSIO_BASE=nenhuma" >"$HE"
POSSESSIO_HOST_ENV=$HE h_run "$S"; h_expect "base desconhecida é recusada" 1 "sem base protegida"

# Login: sem IdP por padrão; Keycloak só com POSSESSIO_IDP=keycloak, somando o compose.keycloak.yaml.
: >"$STUB_LOG"
h_run "$S"; h_expect "padrão sobe sem Keycloak" 0
grep -q "compose.keycloak.yaml" "$STUB_LOG" && h_failed "padrão não soma o Keycloak" "$(cat "$STUB_LOG")" || h_pass "padrão não soma o Keycloak"
awk '/^services:/{f=1} /^networks:/{f=0} f && /^  [a-z]/' "$H_DIR/compose/compose.production.yaml" | grep -q '^  keycloak:' \
  && h_failed "perfil padrão sem serviço Keycloak" || h_pass "perfil padrão sem serviço Keycloak"
printf '%s\n' "POSSESSIO_IDP=keycloak" >"$HE"
: >"$STUB_LOG"
POSSESSIO_HOST_ENV=$HE h_run "$S"; h_expect "Keycloak escolhido no host.env sobe" 0
h_called "soma o compose.keycloak.yaml" "compose.keycloak.yaml up -d"
grep -q '^  keycloak:' "$H_DIR/compose/compose.keycloak.yaml" && h_pass "compose.keycloak.yaml traz o serviço" || h_failed "compose.keycloak.yaml traz o serviço"
POSSESSIO_IDP=outro h_run "$S"; h_expect "IdP desconhecido é recusado" 1 "POSSESSIO_IDP desconhecido"

# Matrícula de servidores pela console: só com POSSESSIO_ENROLL=1; o pin vem do certificado do coletor em uso.
: >"$STUB_LOG"
h_run "$S"; h_expect "padrão sobe sem matrícula" 0
grep -q "compose.enroll.yaml" "$STUB_LOG" && h_failed "padrão não soma a matrícula" || h_pass "padrão não soma a matrícula"
PK="$H_TMP/pki"; mkdir -p "$PK/collector"
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 1 -subj /CN=collector -keyout "$PK/collector/k" -out "$PK/collector/collector.crt" 2>/dev/null
printf '%s\n' "POSSESSIO_ENROLL=1" "POSSESSIO_PKI_DIR=$PK" >"$HE"
POSSESSIO_HOST_ENV=$HE h_run "$S"; h_expect "matrícula sem endereço do coletor é recusada" 1 "POSSESSIO_COLLECTOR_URL"
printf '%s\n' "POSSESSIO_ENROLL=1" "POSSESSIO_PKI_DIR=$H_TMP/nada" "POSSESSIO_COLLECTOR_URL=https://10.0.0.5:9443" >"$HE"
POSSESSIO_HOST_ENV=$HE h_run "$S"; h_expect "matrícula sem certificado do coletor é recusada" 1 "pin do coletor"
# Restauração depois de perder a PKI (S-0072): sem o certificado a pilha não sobe, mas precisa parar.
POSSESSIO_HOST_ENV=$HE h_run "$S" --down; h_expect "--down para a pilha mesmo sem certificado do coletor" 0
grep -q "compose.enroll.yaml.* down" "$STUB_LOG" && h_pass "down sem certificado inclui a matrícula" || h_failed "down sem certificado" "$(cat "$STUB_LOG")"
printf '%s\n' "POSSESSIO_ENROLL=1" "POSSESSIO_PKI_DIR=$PK" "POSSESSIO_COLLECTOR_URL=https://10.0.0.5:9443" >"$HE"
: >"$STUB_LOG"
POSSESSIO_HOST_ENV=$HE h_run "$S"; h_expect "matrícula ligada sobe" 0
h_called "soma o compose.enroll.yaml" "compose.enroll.yaml up -d"


# S-0070: a ACL do Redis que o instalador gravou antes do dono da sessão ganha ~possessio:appsess:* e +getex, e o
# Redis é recriado para lê-la; a ACL já nova e a de outro formato ficam como estão, sem recriar nada.
SD="$H_TMP/secrets"; mkdir -p "$SD"; A="$SD/redis-users.acl"
HX=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef
printf 'user default off\nuser health on nopass -@all +ping\nuser possessio-gate on #%s ~possessio:jti:* -@all +set +auth +ping\n' "$HX" >"$A"
chmod 0600 "$A"
: >"$STUB_LOG"
POSSESSIO_SECRETS_DIR=$SD h_run "$S"; h_expect "ACL antiga é atualizada na subida" 0 "ACL do Redis atualizada"
want="user possessio-gate on #$HX ~possessio:jti:* ~possessio:appsess:* -@all +set +getex +auth +ping"
[ "$(sed -n 3p "$A")" = "$want" ] && h_pass "só o padrão novo e +getex entram" || h_failed "linha do gate" "$(cat "$A")"
[ "$(sed -n 1,2p "$A")" = "$(printf 'user default off\nuser health on nopass -@all +ping')" ] && [ "$(wc -l <"$A" | tr -d ' ')" = 3 ] \
  && h_pass "as outras linhas ficam iguais" || h_failed "outras linhas" "$(cat "$A")"
[ "$(ls -l "$A" | cut -c1-10)" = "-rw-------" ] && h_pass "modo do arquivo preservado" || h_failed "modo" "$(ls -l "$A")"
h_called "recria o Redis para ler a ACL" "--no-deps --force-recreate redis"
: >"$STUB_LOG"
POSSESSIO_SECRETS_DIR=$SD h_run "$S"; h_expect "ACL já nova sobe sem mexer" 0
[ "$(sed -n 3p "$A")" = "$want" ] && h_pass "ACL nova não muda" || h_failed "ACL nova mudou" "$(cat "$A")"
h_not_called "ACL nova não recria o Redis" "--force-recreate redis"
printf 'user possessio-gate on >segredo ~possessio:jti:* -@all +set +ping\n' >"$A"
: >"$STUB_LOG"
POSSESSIO_SECRETS_DIR=$SD h_run "$S"; h_expect "ACL de outro formato sobe sem mexer" 0
[ "$(cat "$A")" = "user possessio-gate on >segredo ~possessio:jti:* -@all +set +ping" ] && h_pass "ACL de outro formato fica como está" || h_failed "ACL de outro formato mudou" "$(cat "$A")"
h_not_called "ACL de outro formato não recria o Redis" "--force-recreate redis"

printf 'user possessio-gate on #%s ~possessio:jti:* -@all +set +auth +ping +info\n' "$HX" >"$A"
: >"$STUB_LOG"
POSSESSIO_SECRETS_DIR=$SD h_run "$S"; h_expect "linha do gate editada pelo operador sobe sem mexer" 0
grep -q "appsess" "$A" && h_failed "linha editada mudou" "$(cat "$A")" || h_pass "linha editada fica como está"
h_not_called "linha editada não recria o Redis" "--force-recreate redis"

# BK-T84, ST-1143: a telemetria vem ligada. Instalação de antes dela: a subida cria o que falta com a CA do instalador
# e a imagem já verificada. Sem como criar, ou desligada no host.env, a pilha sobe sem ela, com aviso.
tcalls() { grep "TELEMETRY " "$STUB_LOG" | tail -1; }
export STUB_TELEMETRY=1 POSSESSIO_TELEMETRY_IMAGE=registry.example.com/possessio/telemetry@sha256:2222222222222222222222222222222222222222222222222222222222222222
printf '%s\n%s\n' "$SUITE" "$POSSESSIO_TELEMETRY_IMAGE" >"$H_TMP/images"
: >"$STUB_LOG"
h_run "$S"; h_expect "sem CA interna a pilha sobe sem telemetria, com aviso" 0 "a pilha sobe SEM telemetria"
h_called "a pilha sobe assim mesmo" "up -d --no-build --pull never"
[ "$(tcalls)" = "TELEMETRY replicas=[0] url=[] (vazio)" ] && h_pass "zero réplicas e console sem endereço" || h_failed "variáveis sem telemetria" "$(tcalls)"
[ -e "$H_TMP/sec/console-telemetry.key" ] && [ ! -s "$H_TMP/sec/console-telemetry.key" ] && h_pass "segredo vazio para o Compose montar" || h_failed "sem o segredo vazio"
bash "$H_DIR/mtls/lab-ca.sh" "$H_TMP/conf/ca" gate >/dev/null 2>&1
: >"$STUB_LOG"
h_run "$S"; h_expect "instalação antiga com a CA: cria o que falta e sobe" 0 "telemetria preparada"
[ "$(tcalls)" = "TELEMETRY replicas=[] url=[] (ausente)" ] && h_pass "telemetria no padrão do compose" || h_failed "variáveis com telemetria" "$(tcalls)"
g=$(grep -n 'gen-audit-key' "$STUB_LOG" | cut -d: -f1 | head -1) p=$(grep -n ' pull$' "$STUB_LOG" | cut -d: -f1 | head -1) u=$(grep -n ' up -d ' "$STUB_LOG" | cut -d: -f1 | head -1)
[ -n "$g" ] && [ "$p" -lt "$g" ] && [ "$g" -lt "$u" ] && h_pass "chave da trilha só depois da imagem verificada e baixada, antes do up" || h_failed "ordem" "$(cat "$STUB_LOG")"
: >"$STUB_LOG"
h_run "$S"; h_expect "de novo sobe sem refazer" 0
h_not_called "chave da trilha não é gerada de novo" "gen-audit-key"
printf '%s\n' "POSSESSIO_TELEMETRY=off" >"$HE"
: >"$STUB_LOG"
POSSESSIO_HOST_ENV=$HE h_run "$S"; h_expect "desligada no host.env sobe sem telemetria" 0 "telemetria desligada"
[ "$(tcalls)" = "TELEMETRY replicas=[0] url=[] (vazio)" ] && h_pass "desligada: zero réplicas" || h_failed "desligada" "$(tcalls)"
POSSESSIO_TELEMETRY=talvez h_run "$S"; h_expect "valor desconhecido é recusado" 1 "POSSESSIO_TELEMETRY desconhecido"
# BK-DH21, ST-1152: a história do aparelho sobe junto, sem depender da CA; desligada, o gate não escreve o caminho.
hcalls() { grep "^HISTORY " "$STUB_LOG" | tail -1; }
[ -s "$H_TMP/conf/history/history.json" ] && [ -s "$H_TMP/sec/history-signing.key" ] && h_pass "história do aparelho preparada na subida" || h_failed "história não preparada"
: >"$STUB_LOG"
h_run "$S"; h_expect "história no padrão do compose" 0
[ "$(hcalls)" = "HISTORY replicas=[] dir=[ausente] feed=[ausente]" ] && h_pass "réplica, console e gate no padrão" || h_failed "variáveis da história" "$(hcalls)"
printf '%s\n' "POSSESSIO_HISTORY=off" >"$HE"; : >"$STUB_LOG"
POSSESSIO_HOST_ENV=$HE h_run "$S"; h_expect "desligada no host.env" 0 "história do aparelho desligada"
[ "$(hcalls)" = "HISTORY replicas=[0] dir=[] feed=[]" ] && h_pass "desligada: zero réplicas, console e gate sem ela" || h_failed "desligada" "$(hcalls)"
POSSESSIO_HISTORY=1 h_run "$S"; h_expect "POSSESSIO_HISTORY desconhecido é recusado" 1 "POSSESSIO_HISTORY desconhecido"
mv "$H_TMP/sec/history-signing.key" "$H_TMP/guardada"; : >"$STUB_LOG"
POSSESSIO_TELEMETRY=off POSSESSIO_TELEMETRY_IMAGE='' h_run "$S"; h_expect "sem como preparar, a pilha sobe sem ela, com aviso" 0 "SEM a história do aparelho"
[ "$(hcalls)" = "HISTORY replicas=[0] dir=[] feed=[]" ] && h_pass "sem como preparar: zero réplicas" || h_failed "sem como preparar" "$(hcalls)"
mv -f "$H_TMP/guardada" "$H_TMP/sec/history-signing.key"
# BK-G94, ST-1261: contratos por aplicação. Chave do operador criada uma vez; desligado, gate e console não leem a pasta;
# sem a chave, o que já foi assinado segue valendo.
gcalls() { grep "^GUARD " "$STUB_LOG" | tail -1; }
[ -s "$H_TMP/sec/guard-operator.key" ] && [ -s "$H_TMP/conf/guard/operator.pub" ] && h_pass "chave do operador criada na subida" || h_failed "sem chave do operador" "$(ls "$H_TMP/sec")"
: >"$STUB_LOG"; h_run "$S"; h_expect "contratos no padrão do compose" 0
[ "$(gcalls)" = "GUARD dir=[ausente]" ] && h_pass "gate e console leem a pasta" || h_failed "contratos" "$(gcalls)"
printf '%s\n' "POSSESSIO_GUARD=off" >"$HE"; : >"$STUB_LOG"
POSSESSIO_HOST_ENV=$HE h_run "$S"; h_expect "contratos desligados no host.env" 0 "contratos por aplicação desligados"
[ "$(gcalls)" = "GUARD dir=[]" ] && [ -d "$H_TMP/conf/guard" ] && h_pass "desligado: sem pasta para o gate e a console" || h_failed "desligado" "$(gcalls)"
POSSESSIO_GUARD=1 h_run "$S"; h_expect "POSSESSIO_GUARD desconhecido é recusado" 1 "POSSESSIO_GUARD desconhecido"
mv "$H_TMP/sec/guard-operator.key" "$H_TMP/guardada"; : >"$STUB_LOG"
h_run "$S"; h_expect "sem a chave do operador a pilha sobe, com aviso" 0 "sem a chave do operador"
[ "$(gcalls)" = "GUARD dir=[ausente]" ] && [ ! -e "$H_TMP/sec/guard-operator.key" ] && h_pass "os contratos assinados seguem valendo, sem chave nova" || h_failed "sem a chave" "$(gcalls)"
mv -f "$H_TMP/guardada" "$H_TMP/sec/guard-operator.key"
# BK-RSUP19, ST-1154: a console sobe com a tela de suporte remoto pronta e nenhuma ponte instalada; desligada, sem soquete.
scalls() { grep "^SUPPORT " "$STUB_LOG" | tail -1; }
: >"$STUB_LOG"; h_run "$S"; [ "$(scalls)" = "SUPPORT socket=[ausente] state=[ausente]" ] && [ -d "$POSSESSIO_RUN_DIR" ] && h_pass "suporte remoto: tela no padrão do compose e pasta do soquete" || h_failed "suporte remoto" "$(scalls)"
if [ -z "$(ls -A "$POSSESSIO_RUN_DIR")" ]; then h_not_called "nenhuma ponte instalada pela subida" "possessio-support-bridge"; else h_failed "a subida deixou algo na pasta do soquete" "$(ls -A "$POSSESSIO_RUN_DIR")"; fi
printf '%s\n' "POSSESSIO_REMOTE_SUPPORT=off" >"$HE"; : >"$STUB_LOG"
POSSESSIO_HOST_ENV=$HE h_run "$S"; h_expect "suporte remoto desligado no host.env" 0
[ "$(scalls)" = "SUPPORT socket=[] state=[]" ] && h_pass "desligado: console sem soquete nem links" || h_failed "desligado" "$(scalls)"
# BK-OP55: sem o agente instalado no host a console diz como ligar; com ele, lê o status; desligado, idem o primeiro.
ocalls() { grep "^OPS " "$STUB_LOG" | tail -1; }
: >"$STUB_LOG"; h_run "$S"; h_expect "sem o agente de operação a pilha sobe e avisa" 0 "sem o agente de operação"
[ "$(ocalls)" = "OPS status=[]" ] && [ -d "$H_TMP/data/ops" ] && h_pass "console sem status, com a pasta que ela monta" || h_failed "operação" "$(ocalls)"
mkdir -p "$H_TMP/hr/etc/systemd/system"; echo 'ExecStart=/usr/local/bin/possessio-ops run -status-dir /srv/possessio/ops' >"$H_TMP/hr/etc/systemd/system/possessio-ops.service"
: >"$STUB_LOG"; POSSESSIO_HOST_ROOT="$H_TMP/hr" h_run "$S"; [ "$(ocalls)" = "OPS status=[ausente]" ] && h_pass "com o agente, status no padrão do compose" || h_failed "operação com agente" "$(ocalls)"
printf '%s\n' "POSSESSIO_OPS=off" >"$HE"; : >"$STUB_LOG"
POSSESSIO_HOST_ROOT="$H_TMP/hr" POSSESSIO_HOST_ENV=$HE h_run "$S"; h_expect "desligado no host.env" 0 "agente de operação desligado"
[ "$(ocalls)" = "OPS status=[]" ] && h_pass "desligado: console sem status" || h_failed "operação desligada" "$(ocalls)"
POSSESSIO_OPS=1 h_run "$S"; h_expect "POSSESSIO_OPS desconhecido é recusado" 1 "POSSESSIO_OPS desconhecido"
# S-0054 BK-CP55, BK-CP73, ST-1161: a borda já instalada ganha o filtro em observação e o Envoy é recriado uma vez.
pcalls() { grep "^CSP " "$STUB_LOG" | head -1; }
EV="$H_TMP/conf/envoy.yaml"; cp "$H_DIR/mtls/envoy-production.yaml" "$EV"; chmod 644 "$EV"
POSSESSIO_CA_DAYS=3650 bash "$H_DIR/mtls/lab-ca.sh" "$H_TMP/conf/ca" --ca-only >/dev/null 2>&1
printf 'POSSESSIO_APPS=1\nPOSSESSIO_APP_1_NAME=loja\nPOSSESSIO_APP_1_HOST=loja.example.com\n' >"$H_TMP/conf/apps.env"
export POSSESSIO_PKI_DIR="$H_TMP/pki"; : >"$STUB_LOG"
h_run "$S"; h_expect "sem borda gerada pelo apps.sh a CSP fica de fora" 0 "POSSESSIO_ENVOY_CONFIG"
[ "$(pcalls)" = "CSP replicas=[0] dir=[] promove=[true/ro/]" ] && h_pass "sem borda: zero réplicas" || h_failed "sem borda" "$(pcalls)"
export POSSESSIO_ENVOY_CONFIG="$EV"; : >"$STUB_LOG"
h_run "$S"; h_expect "CSP no padrão" 0
# Padrão: promove sozinha, pela janela limpa e sob ataque (postura lida), com a política gravável.
[ "$(pcalls)" = "CSP replicas=[] dir=[ausente] promove=[false/rw//etc/envoy/runtime]" ] && h_pass "em observação, promove sozinha (janela e ataque)" || h_failed "variáveis da CSP" "$(pcalls)"
grep -q 'failure_mode_allow: true' "$EV" && h_called "Envoy recriado com a borda nova" "--force-recreate envoy" || h_failed "borda sem o filtro"
"$H_DIR/check-edge-tls.sh" "$EV" >/dev/null 2>&1 && h_pass "borda com o filtro passa no check-edge-tls" || h_failed "check-edge-tls"
: >"$STUB_LOG"; h_run "$S"; h_not_called "sem mudança o Envoy não é recriado" "--force-recreate envoy"
printf '%s\n' "POSSESSIO_CSP_PROMOTE=off" >"$HE"; : >"$STUB_LOG"; POSSESSIO_HOST_ENV=$HE h_run "$S"
[ "$(pcalls)" = "CSP replicas=[] dir=[ausente] promove=[true/ro/]" ] && h_pass "off no host.env: só propõe, política só leitura" || h_failed "promoção off" "$(pcalls)"
printf '%s\n' "POSSESSIO_CSP_PROMOTE=window" >"$HE"; : >"$STUB_LOG"; POSSESSIO_HOST_ENV=$HE h_run "$S"
[ "$(pcalls)" = "CSP replicas=[] dir=[ausente] promove=[false/rw/]" ] && h_pass "window: promove só pela janela, sem ler a postura" || h_failed "promoção window" "$(pcalls)"
printf '%s\n' "POSSESSIO_CSP_PROMOTE=attack" >"$HE"; : >"$STUB_LOG"; POSSESSIO_HOST_ENV=$HE h_run "$S"
[ "$(pcalls)" = "CSP replicas=[] dir=[ausente] promove=[false/rw//etc/envoy/runtime]" ] && h_pass "attack explícito igual ao padrão" || h_failed "promoção attack" "$(pcalls)"
[ ! -e "$H_TMP/conf/envoy-recreate.pending" ] && h_pass "Envoy recriado: a marca sai" || h_failed "marca ficou"
# Cada aplicação no seu modo (o modelo tem o host virtual api): a que barra fica closed; desfeito, volta a open.
STUB_CSP_EDGE="closed api=closed" h_run "$S"
[ "$(sed -n '/csp:begin filter/,/csp:end filter/p' "$EV" | grep -c 'failure_mode_allow: false')" = 1 ] && grep -q 'possessio-csp:begin vhost api closed' "$EV" \
  && h_pass "com política em vigor a falta do serviço recusa, no host virtual dela" || h_failed "falha aberta com enforce"
STUB_CSP_EDGE="open api=open" h_run "$S"
grep -q 'possessio-csp:begin vhost api open' "$EV" && [ "$(sed -n '/csp:begin filter/,/csp:end filter/p' "$EV" | grep -c 'failure_mode_allow: true')" = 1 ] \
  && h_pass "enforce desfeito: a borda volta a deixar passar" || h_failed "borda ficou closed"
# Uma subida que falha depois de trocar a borda: a próxima ainda recria o Envoy (marca), mesmo com o arquivo já igual.
export STUB_ENVOY_ID="$H_TMP/envoy.id"; echo envoy-0 >"$STUB_ENVOY_ID"
STUB_CSP_EDGE="closed api=closed" STUB_UP_FAIL=1 h_run "$S"; h_expect "up falhou" 1
[ -e "$H_TMP/conf/envoy-recreate.pending" ] && h_pass "marca da recriação gravada antes da borda" || h_failed "sem marca"
: >"$STUB_LOG"; STUB_CSP_EDGE="closed api=closed" h_run "$S"; h_expect "de novo" 0
h_called "subida seguinte recria o Envoy pela marca" "--force-recreate envoy"
[ ! -e "$H_TMP/conf/envoy-recreate.pending" ] && h_pass "marca sai depois da recriação" || h_failed "marca ficou depois da recriação"
# Atualização: o up já recriou o Envoy (imagem nova); a borda nova não o derruba de novo.
: >"$STUB_LOG"; STUB_CSP_EDGE="open api=open" STUB_UP_RECREATES_ENVOY=1 h_run "$S"; h_expect "borda e imagem novas" 0
h_not_called "Envoy recriado uma vez só" "--force-recreate envoy"
: >"$STUB_LOG"; STUB_CSP_EDGE="closed api=closed" h_run "$S"; h_called "imagem igual: a borda nova recria o Envoy" "--force-recreate envoy"
unset STUB_ENVOY_ID; STUB_CSP_EDGE="closed api=closed" h_run "$S"
printf '%s\n' "POSSESSIO_CSP=off" >"$HE"; : >"$STUB_LOG"; POSSESSIO_HOST_ENV=$HE h_run "$S"; h_expect "CSP desligada no host.env" 0 "política do navegador desligada"
cmp -s "$EV" "$H_DIR/mtls/envoy-production.yaml" && [ "$(pcalls)" = "CSP replicas=[0] dir=[] promove=[true/ro/]" ] && h_called "desligada: Envoy recriado sem o filtro" "--force-recreate envoy" || h_failed "desligada" "$(pcalls)"
sed '/possessio-l7:end early-routes/d' "$H_DIR/mtls/envoy-production.yaml" >"$EV"; cp "$EV" "$EV.antes"; : >"$STUB_LOG"
h_run "$S"; h_expect "borda sem onde pôr o filtro: a pilha sobe sem a CSP" 0 "SEM a política do navegador"
cmp -s "$EV" "$EV.antes" && [ "$(pcalls)" = "CSP replicas=[0] dir=[] promove=[true/ro/]" ] && h_pass "borda intacta" || h_failed "borda mudou" "$(pcalls)"
POSSESSIO_CSP_PROMOTE=sim h_run "$S"; h_expect "promoção desconhecida é recusada" 1 "POSSESSIO_CSP_PROMOTE desconhecido"
# S-0038 BK-CD84, ST-1273: a guarda de saída é opcional; ligada, entra só no host virtual das aplicações com arquivo.
gcalls() { grep "^EGRESS " "$STUB_LOG" | head -1; }
cp "$H_DIR/mtls/envoy-production.yaml" "$EV"; h_run "$S"; cp "$EV" "$EV.csp"; : >"$STUB_LOG"
export POSSESSIO_JWKS_WAIT=1; G="$H_TMP/conf/egress"
h_run "$S"; h_expect "guarda de saída fora por padrão" 0; [ "$(gcalls)" = "EGRESS replicas=[0] dir=[]" ] && cmp -s "$EV" "$EV.csp" && h_pass "sem ela: zero réplicas, borda igual, console sem a tela" || h_failed "padrão" "$(gcalls)"
[ -d "$H_TMP/data/egress-log" ] || [ -d "${POSSESSIO_DATA_DIR:-/srv/possessio}/egress-log" ] && h_pass "a pasta que a console monta existe" || h_failed "sem egress-log"
printf 'POSSESSIO_EGRESS=on\n' >"$HE"; : >"$STUB_LOG"; POSSESSIO_HOST_ENV=$HE h_run "$S"; h_expect "ligada sem aplicação" 0 "sem aplicação"
[ "$(gcalls)" = "EGRESS replicas=[0] dir=[/var/log/possessio-egress]" ] && cmp -s "$EV" "$EV.csp" && h_pass "sem aplicação nada muda na borda" || h_failed "sem aplicação" "$(gcalls)"
printf 'POSSESSIO_APPS=1\nPOSSESSIO_APP_1_NAME=api\nPOSSESSIO_APP_1_HOST=api.example.com\n' >"$H_TMP/conf/apps.env"
mkdir -p "$G/api" "$G/velha"; printf '{\n  "context": {\n    "origin": "https://antigo.example.com"\n  }\n}\n' | tee "$G/velha/egress.json" >"$G/api/egress.json"
: >"$STUB_LOG"; STUB_JWKS=1 POSSESSIO_HOST_ENV=$HE h_run "$S"; h_expect "ligada, com aplicação" 0 "velha tem guarda de saída e não está no apps.env"
[ "$(gcalls)" = "EGRESS replicas=[1] dir=[/var/log/possessio-egress]" ] && grep -q 'possessio-egress:begin vhost api open' "$EV" && h_called "Envoy recriado com o filtro" "--force-recreate envoy" || h_failed "ligada" "$(gcalls)"
# BK-QC18: em observação o host virtual liga o filtro com observability_mode, que passa sem o serviço e não o espera.
vkey() { sed -n '/possessio-egress:begin vhost api /,/possessio-egress:end vhost/p' "$EV" | grep -o 'possessio\.egress[a-z_]*:\|failure_mode_allow: [a-z]*' | tr '\n' ' '; }
oblk() { awk -v n="$1" '/^ *- name: / { f = ($3 == n) } f' "$EV" | sed -n '/typed_config:/,/processing_mode:/p'; }
[ "$(vkey)" = "possessio.egress_observe: failure_mode_allow: true " ] && oblk possessio.egress_observe | grep -qx ' *observability_mode: true' && oblk possessio.egress_observe | grep -q "initial_metadata: \[ { key: x-possessio-egress-mode, value: observe } \]" && h_pass "observação: observability_mode, failure_mode_allow true e metadado observe" || h_failed "observação sem observability_mode" "$(vkey)"
grep -q 'https://api.example.com"' "$G/api/egress.json" && h_pass "endereço trocado no apps.env acompanha" || h_failed "endereço antigo"
grep -q '"kty":"EC"' "$G/gate-jwks.json" && h_pass "chave pública do gate entregue" || h_failed "sem JWKS"
"$H_DIR/check-edge-tls.sh" "$EV" >/dev/null 2>&1 && h_pass "borda com a guarda passa no check-edge-tls" || h_failed "check-edge-tls com a guarda"
: >"$STUB_LOG"; POSSESSIO_HOST_ENV=$HE h_run "$S"; h_expect "gate que não responde: sobe e avisa" 0 "sem a chave pública do gate"
grep -q '"kty":"EC"' "$G/gate-jwks.json" && h_pass "a chave de antes fica" || h_failed "JWKS apagado"; h_not_called "sem mudança o Envoy não é recriado pela guarda" "--force-recreate envoy"
echo '{"canary":"enforce"}' >"$G/api/mode.json"; STUB_JWKS=1 POSSESSIO_HOST_ENV=$HE h_run "$S"; grep -q 'possessio-egress:begin vhost api closed' "$EV" && [ "$(vkey)" = "possessio.egress: failure_mode_allow: false " ] && ! oblk possessio.egress | grep -q observability_mode && oblk possessio.egress | grep -q "initial_metadata: \[ { key: x-possessio-egress-mode, value: enforce } \]" && h_pass "em bloqueio, filtro síncrono com metadado enforce e sem o serviço a rota recusa" || h_failed "seguiu aberta" "$(vkey)"
# Falha na preparação com a aplicação em bloqueio: o filtro não sai da borda.
cp "$EV" "$EV.fechada"; mv "$POSSESSIO_PKI_DIR/egress/egress.crt" "$H_TMP/egress.crt"; mv "$H_TMP/conf/ca" "$H_TMP/ca.fora"
: >"$STUB_LOG"; STUB_JWKS=1 POSSESSIO_HOST_ENV=$HE h_run "$S"; h_expect "sem certificado nem CA: sobe e avisa" 0 "guarda de saída não preparada"
cmp -s "$EV" "$EV.fechada" && [ "$(gcalls)" = "EGRESS replicas=[1] dir=[/var/log/possessio-egress]" ] && h_pass "e a borda segue fechada" || h_failed "a falha abriu a borda" "$(gcalls)"
mv -f "$H_TMP/egress.crt" "$POSSESSIO_PKI_DIR/egress/egress.crt"; mv "$H_TMP/ca.fora" "$H_TMP/conf/ca"
printf 'POSSESSIO_EGRESS=off\n' >"$HE"; : >"$STUB_LOG"; POSSESSIO_HOST_ENV=$HE h_run "$S"; h_expect "desligada" 0
cmp -s "$EV" "$EV.csp" && [ -f "$G/api/mode.json" ] && h_called "desligada: a borda volta byte a byte e os arquivos ficam" "--force-recreate envoy" || h_failed "desligar"
POSSESSIO_EGRESS=talvez h_run "$S"; h_expect "valor desconhecido é recusado" 1 "POSSESSIO_EGRESS desconhecido"
unset POSSESSIO_JWKS_WAIT
unset POSSESSIO_ENVOY_CONFIG POSSESSIO_PKI_DIR; rm -rf "$H_TMP/conf/ca" "$H_TMP/conf/apps.env" "$EV"*
STUB_COSIGN_UNSIGNED="$POSSESSIO_TELEMETRY_IMAGE" h_run "$S"; h_expect "imagem da telemetria sem assinatura impede a subida" 1 "assinatura"

# --- cadastro (BK-CD74): papel possessio_gate e visão a cada subida, senha pela entrada, nunca em argumento ---
PW=0123456789abcdef0123456789abcdef0123456789abcdef
printf %s "$PW" >"$H_TMP/sec/postgres-gate-password"
: >"$STUB_LOG"; rm -f "$STUB_LOG.psql"; STUB_PG=1 h_run "$S"; h_expect "PostgreSQL de pé: prepara o cadastro" 0
grep -q "CREATE ROLE possessio_gate LOGIN" "$STUB_LOG.psql" && grep -q "GRANT SELECT ON possessio_gate_device_keys TO possessio_gate" "$STUB_LOG.psql" \
  && grep -qx "ALTER ROLE possessio_gate PASSWORD '$PW';" "$STUB_LOG.psql" && h_pass "SQL do pacote e senha do arquivo, pela entrada do psql" || h_failed "cadastro" "$(cat "$STUB_LOG.psql" 2>&1 | tail -3)"
h_called "uma transação só, para no primeiro erro, superusuário local" "exec -T postgres psql -q -X -1 -v ON_ERROR_STOP=1 -U postgres -d possessio"
grep -q "$PW" "$STUB_LOG" && h_failed "senha em argumento" || h_pass "senha fora dos argumentos"
awk '/ up -d --no-build --pull never/{u=NR} /exec -T postgres psql/{p=NR} END{exit !(u && p > u)}' "$STUB_LOG" && h_pass "depois do up" || h_failed "ordem do cadastro"
: >"$STUB_LOG"; rm -f "$STUB_LOG.psql"; h_run "$S"; h_expect "subida sem o PostgreSQL (parcial): nada a preparar" 0
[ ! -e "$STUB_LOG.psql" ] && h_pass "psql só com o PostgreSQL de pé" || h_failed "psql sem PostgreSQL"
STUB_PG=1 STUB_PSQL_FAIL=1 h_run "$S"; h_expect "SQL que falha: a subida falha e diz por quê" 1 "unavailable.REGISTRY"
printf "x'; DROP ROLE postgres; --aaaaaaaa" >"$H_TMP/sec/postgres-gate-password"; rm -f "$STUB_LOG.psql"
STUB_PG=1 h_run "$S"; h_expect "senha com aspas é recusada" 1 "caractere fora"
[ ! -e "$STUB_LOG.psql" ] && h_pass "nada vai ao psql com senha estranha" || h_failed "senha estranha chegou ao psql"
rm -f "$H_TMP/sec/postgres-gate-password"; STUB_PG=1 h_run "$S"; h_expect "sem a senha: falha" 1 "ausente"
printf %s "$PW" >"$H_TMP/sec/postgres-gate-password"
: >"$STUB_LOG"; STUB_PG=1 STUB_PG_NOTREADY=1 POSSESSIO_PG_WAIT=2 h_run "$S"; h_expect "espera o PostgreSQL aceitar conexões" 0
[ "$(grep -c "exec -T postgres pg_isready" "$STUB_LOG")" = 2 ] && h_pass "espera limitada" || h_failed "espera" "$(grep -c pg_isready "$STUB_LOG")"
rm -f "$H_TMP/sec/postgres-gate-password" "$STUB_LOG.psql"
# S-0040 BK-CR01, BK-CR03, BK-CR05: a subida renova os arquivos antes do up e aplica depois em quem já rodava; falha só avisa.
unset STUB_TELEMETRY; POSSESSIO_TELEMETRY=off; export POSSESSIO_TELEMETRY
# O gate relê a folha sozinho (sem reinício); o coletor reinicia, e é por ele que se vê a ordem.
POSSESSIO_CERT_DAYS=5 POSSESSIO_CA_DAYS=3650 bash "$H_DIR/mtls/lab-ca.sh" "$H_TMP/conf/ca" gate collector >/dev/null 2>&1
mkdir -p "$H_TMP/conf/pki/gate" "$H_TMP/conf/pki/collector"; cp "$H_TMP/conf/ca/gate/gate.crt" "$H_TMP/conf/pki/gate/gate.crt"
cp "$H_TMP/conf/ca/collector/collector.crt" "$H_TMP/conf/pki/collector/collector.crt"; : >"$STUB_LOG"
h_run "$S"; h_expect "certificado perto do fim: renova e sobe" 0 "certificado de gate renovado"
openssl x509 -in "$H_TMP/conf/pki/gate/gate.crt" -noout -checkend $((363 * 86400)) >/dev/null && h_pass "certificado do gate com um ano" || h_failed "não renovou"
h_not_called "gate relê a folha, sem reinício" "label=possessio.component=gate"
u=$(grep -n ' up -d ' "$STUB_LOG" | cut -d: -f1 | head -1) a=$(grep -n 'label=possessio.component=collector' "$STUB_LOG" | cut -d: -f1 | head -1)
[ -n "$u" ] && [ -n "$a" ] && [ "$u" -lt "$a" ] && h_pass "aplica depois do up" || h_failed "ordem da aplicação" "$(cat "$STUB_LOG")"
POSSESSIO_CERT_DAYS=5 bash "$H_DIR/mtls/lab-ca.sh" "$H_TMP/ca-de-fora" gate >/dev/null 2>&1
cp -f "$H_TMP/ca-de-fora/gate/gate.crt" "$H_TMP/conf/pki/gate/gate.crt"; : >"$STUB_LOG"
h_run "$S"; h_expect "renovação incompleta não impede a subida" 0 "renovação dos certificados internos incompleta"
h_called "a pilha sobe" "up -d --no-build --pull never"
# Compose v1 ignora replicas: 0, e a telemetria desligada subiria.
for v in 1.29.2 v1.29.2; do : >"$STUB_LOG"; STUB_COMPOSE_VERSION=$v h_run "$S"; h_expect "Compose $v recusado" 1 "Compose v1"; h_not_called "nada sobe com $v" " up "; done
STUB_COMPOSE_VERSION=1.29.2 h_run "$S" --down; h_expect "--down ainda funciona com v1" 0
STUB_COMPOSE_VERSION=2.20.0 h_run "$S"; h_expect "Compose v2 segue" 0

# Restauração pela metade (backup.sh, ST-1137): nada sobe além do banco até a restauração ser repetida.
echo "2026-12-22T00:00:00Z copia" >"$H_TMP/conf/.restore-half"; : >"$STUB_LOG"
h_run "$S"; h_expect "restauração pela metade: a pilha não sobe" 1 "restauração pela metade"
h_not_called "nada sobe pela metade" " up "
: >"$STUB_LOG"; h_run "$S" postgres; h_expect "só o banco sobe, para repetir a restauração" 0
h_called "sobe só o banco" "up -d --no-build --pull never postgres"
h_run "$S" --down; h_expect "--down segue" 0
rm -f "$H_TMP/conf/.restore-half"
# Matrícula de aparelhos (compose-enroll fase A, BK-CD75..CD77; ST-1172, ST-1176): desligada por padrão, sem serviço e
# sem o papel possessio_enroll no banco; ligada, soma o compose.devices.yaml, prepara CA, certificado e senha pelo
# devices.sh e aplica o SQL do enroll e o de manutenção com a senha pela entrada do psql; valor desconhecido não sobe.
DV=(POSSESSIO_ENROLL_DEVICES_HOST=enroll.example.com POSSESSIO_ENROLL_TOKEN_ISSUER=https://login.example.com/realms/app POSSESSIO_ENROLL_TOKEN_AUDIENCE=possessio-enroll POSSESSIO_ENROLL_JWKS_URI=https://login.example.com/realms/app/certs POSSESSIO_ENROLL_ANDROID_KEY=true)
POSSESSIO_DEVICES_OWNER=$(id -u):$(id -g); export POSSESSIO_DEVICES_OWNER
printf %s "$PW" >"$H_TMP/sec/postgres-gate-password"
: >"$STUB_LOG"; rm -f "$STUB_LOG.psql"; STUB_PG=1 h_run "$S"; h_expect "padrão: sobe sem a matrícula de aparelhos" 0
h_not_called "padrão não soma o compose.devices.yaml" "compose.devices.yaml"
grep -q possessio_enroll "$STUB_LOG.psql" && h_failed "padrão sem o papel possessio_enroll" "$(grep possessio_enroll "$STUB_LOG.psql" | head -3)" || h_pass "padrão sem o papel possessio_enroll"
[ ! -e "$H_TMP/conf/ca/devices" ] && [ ! -e "$H_TMP/sec/enroll-device-ca.key" ] && h_pass "padrão sem CA de aparelhos" || h_failed "padrão criou CA de aparelhos"
: >"$STUB_LOG"; POSSESSIO_ENROLL_DEVICES=sim h_run "$S"; h_expect "valor desconhecido é recusado" 1 "POSSESSIO_ENROLL_DEVICES desconhecido"
h_not_called "nada sobe com valor desconhecido" " up "
printf '%s\n' "POSSESSIO_ENROLL_DEVICES=on" "${DV[@]}" >"$HE"
sed -i.bak 's#^POSSESSIO_ENROLL_JWKS_URI=https#POSSESSIO_ENROLL_JWKS_URI=http#' "$HE"
: >"$STUB_LOG"; POSSESSIO_HOST_ENV=$HE h_run "$S"; h_expect "JWKS sem https: recusado antes de subir" 1 "POSSESSIO_ENROLL_JWKS_URI precisa ser uma URL https"
h_not_called "nada sobe com configuração inválida" " up "
printf '%s\n' "POSSESSIO_ENROLL_DEVICES=on" "${DV[@]}" >"$HE"
: >"$STUB_LOG"; rm -f "$STUB_LOG.psql"; POSSESSIO_HOST_ENV=$HE STUB_PG=1 h_run "$S"; h_expect "ligada no host.env: sobe com a matrícula de aparelhos" 0 "matrícula de aparelhos pronta"
h_called "soma o compose.devices.yaml" "compose.devices.yaml up -d"
[ "$(stat -c %a "$H_TMP/sec/enroll-device-ca.key" 2>/dev/null || stat -f %Lp "$H_TMP/sec/enroll-device-ca.key")" = 400 ] && h_pass "chave da CA de aparelhos no segredo, 0400" || h_failed "chave da CA de aparelhos"
openssl verify -CAfile "$H_TMP/conf/ca/ca.crt" "$H_TMP/conf/pki/enroll/enroll.crt" >/dev/null 2>&1 && [ -s "$H_TMP/sec/enroll-tls.key" ] && h_pass "certificado do possessio-enroll pela CA interna" || h_failed "certificado do possessio-enroll"
grep -q "CREATE ROLE possessio_enroll LOGIN" "$STUB_LOG.psql" && grep -q "CREATE ROLE possessio_maint LOGIN" "$STUB_LOG.psql" \
  && grep -qx "ALTER ROLE possessio_enroll PASSWORD '$(cat "$H_TMP/sec/postgres-enroll-password")';" "$STUB_LOG.psql" \
  && grep -qx "ALTER ROLE possessio_gate PASSWORD '$PW';" "$STUB_LOG.psql" && h_pass "SQL do enroll, da manutenção e as duas senhas pela entrada do psql" || h_failed "SQL da matrícula de aparelhos" "$(tail -3 "$STUB_LOG.psql")"
grep -q "$(cat "$H_TMP/sec/postgres-enroll-password")" "$STUB_LOG" && h_failed "senha do enroll em argumento" || h_pass "senha do enroll fora dos argumentos"
awk '/CREATE TABLE IF NOT EXISTS possessio_devices/{d=d?d:NR} /enroll-write-side|ADD COLUMN IF NOT EXISTS spki_s256/{e=e?e:NR} /possessio_maint/{m=m?m:NR} END{exit !(d && e && m && d < e && e < m)}' "$STUB_LOG.psql" \
  && h_pass "ordem: leitura do gate, escrita do enroll, manutenção" || h_failed "ordem do SQL"
rm -f "$H_TMP/sec/postgres-enroll-password"; printf 'senha com espaço e aspas %s' "'" >"$H_TMP/sec/postgres-enroll-password"; chmod 0400 "$H_TMP/sec/postgres-enroll-password"
rm -f "$STUB_LOG.psql"; POSSESSIO_HOST_ENV=$HE STUB_PG=1 h_run "$S"; h_expect "senha do enroll estranha: a subida falha" 1 "senha do possessio_enroll"
[ ! -e "$STUB_LOG.psql" ] && h_pass "nada vai ao psql com a senha do enroll estranha" || h_failed "senha estranha do enroll chegou ao psql"
rm -f "$H_TMP/sec/postgres-enroll-password"
chmod 0644 "$H_TMP/sec/enroll-device-ca.key"
: >"$STUB_LOG"; POSSESSIO_HOST_ENV=$HE h_run "$S"; h_expect "chave da CA de aparelhos legível por outros: recusada" 1 "exposta"
h_not_called "nada sobe com a chave exposta" " up "
chmod 0400 "$H_TMP/sec/enroll-device-ca.key"
: >"$STUB_LOG"; POSSESSIO_HOST_ENV=$HE h_run "$S" --down; h_expect "--down com a matrícula ligada" 0
h_called "--down inclui o compose.devices.yaml" "compose.devices.yaml down"

# BK-CO39: sync do plano de controle. Desligado, a pilha é a de antes: sem compose.sync.yaml e sem sync-trust. Ligado
# (POSSESSIO_SYNC_CONFIG no host.env), soma o arquivo e refaz a confiança pública da console pela imagem do gate
# verificada, antes do up; a falha do sync-trust avisa e a pilha sobe do mesmo jeito.
SC="$H_TMP/conf/sync"; mkdir -p "$SC"; ST="$H_TMP/conf/sync-trust/trust.json"
: >"$HE"; : >"$STUB_LOG"
POSSESSIO_GATE_IMAGE=$SUITE POSSESSIO_HOST_ENV=$HE h_run "$S"; h_expect "sync desligado sobe como antes" 0
h_called "sync desligado chega ao up" "up -d --no-build --pull never"
h_not_called "sync desligado não soma o compose.sync.yaml" "compose.sync.yaml"
h_not_called "sync desligado não roda o sync-trust" "sync-trust"
[ ! -e "$H_TMP/data/sync-state" ] && [ ! -e "$H_TMP/data/sync-bundle" ] && [ ! -e "$ST" ] \
  && h_pass "sync desligado não cria pastas nem confiança" || h_failed "sync desligado criou coisas" "$(ls "$H_TMP/data")"
printf 'POSSESSIO_SYNC_CONFIG=%s\n' "$H_TMP/outro/sync.json" >"$HE"; : >"$STUB_LOG"
POSSESSIO_HOST_ENV=$HE h_run "$S"; h_expect "POSSESSIO_SYNC_CONFIG fora da pasta do sync é recusado" 1 "use $SC/sync.json"
h_not_called "nada sobe com o sync noutro lugar" " up "
printf 'POSSESSIO_SYNC_CONFIG=%s\n' "$SC/sync.json" >"$HE"; : >"$STUB_LOG"
POSSESSIO_HOST_ENV=$HE h_run "$S"; h_expect "sync ligado sem o arquivo é recusado" 1 "ausente"
h_not_called "nada sobe com o sync ligado e sem arquivo" " up "
echo '{"enabled":true}' >"$SC/sync.json"; : >"$STUB_LOG"
POSSESSIO_GATE_IMAGE=$SUITE POSSESSIO_HOST_ENV=$HE h_run "$S"; h_expect "sync ligado sobe" 0
h_called "sync ligado soma o compose.sync.yaml" "compose.sync.yaml up -d"
h_called "sync-trust pela imagem do gate verificada, descartável e sem rede" "run --rm --pull never --network none --read-only --cap-drop ALL --security-opt no-new-privileges"
h_called "pasta do sync só leitura, saída numa pasta vazia" "-v $SC:/etc/possessio/sync:ro -v $H_TMP/conf/.sync-trust."
h_called "sync-trust do gate com a configuração montada" "--entrypoint /possessio-gate $SUITE sync-trust -config /etc/possessio/sync/sync.json -out /out/trust.json"
t=$(grep -n -- ' sync-trust ' "$STUB_LOG" | head -1 | cut -d: -f1); u=$(grep -n -- 'up -d --no-build --pull never' "$STUB_LOG" | head -1 | cut -d: -f1)
[ -n "$t" ] && [ -n "$u" ] && [ "$t" -lt "$u" ] && h_pass "confiança refeita antes do up" || h_failed "ordem do sync-trust" "$(cat "$STUB_LOG")"
[ -s "$ST" ] && [ "$(stat -c %a "$ST" 2>/dev/null || stat -f %Lp "$ST")" = 644 ] && grep -q '"org":"acme"' "$ST" \
  && h_pass "trust.json na pasta da console, 0644" || h_failed "trust.json" "$(ls -l "$H_TMP/conf/sync-trust" 2>&1)"
[ -z "$(find "$H_TMP/conf" -maxdepth 1 -name '.sync-trust*')" ] && h_pass "pasta temporária do sync-trust removida" || h_failed "sobrou pasta temporária" "$(ls -A "$H_TMP/conf")"
[ -d "$H_TMP/data/sync-state" ] && [ -d "$H_TMP/data/sync-bundle" ] && [ "$(stat -c %a "$H_TMP/data/sync-state" 2>/dev/null || stat -f %Lp "$H_TMP/data/sync-state")" = 700 ] \
  && h_pass "pastas do estado do gate e da cópia do pacote, 0700" || h_failed "pastas do sync" "$(ls -l "$H_TMP/data")"
cp "$ST" "$H_TMP/trust.antes"; : >"$STUB_LOG"
STUB_SYNC_TRUST_FAIL=1 POSSESSIO_GATE_IMAGE=$SUITE POSSESSIO_HOST_ENV=$HE h_run "$S"; h_expect "sync-trust que falha não impede a subida" 0 "AVISO, sync ligado e a confiança pública da console não foi refeita"
h_called "e a pilha sobe com o sync" "compose.sync.yaml up -d"
cmp -s "$ST" "$H_TMP/trust.antes" && h_pass "falha mantém a confiança anterior" || h_failed "falha trocou trust.json"
: >"$STUB_LOG"
STUB_SYNC_TRUST_PRIV=1 POSSESSIO_GATE_IMAGE=$SUITE POSSESSIO_HOST_ENV=$HE h_run "$S"; h_expect "confiança com chave privada não entra e não impede a subida" 0 "sync-trust falhou"
grep -q '"d"' "$ST" && h_failed "JWK com d chegou à console" "$(cat "$ST")" || h_pass "JWK com d não chega à pasta da console"
: >"$STUB_LOG"
POSSESSIO_HOST_ENV=$HE h_run "$S"; h_expect "sem a imagem do gate por digest: avisa e sobe" 0 "sem POSSESSIO_GATE_IMAGE por digest"
h_called "sobe com o sync mesmo assim" "compose.sync.yaml up -d"
: >"$STUB_LOG"; POSSESSIO_HOST_ENV=$HE h_run "$S" --down; h_expect "--down com o sync ligado" 0
h_called "--down inclui o compose.sync.yaml" "compose.sync.yaml down"
h_not_called "--down não roda o sync-trust" "sync-trust"

# BK-PM29, BK-PM30: modelo positivo. Desligado (o padrão), o WAF sobe sem compose.positive.yaml (sem opção -positive-*) e
# nada é criado; learn e observe somam o arquivo com a chave criada uma vez, que uma nova subida não troca. enforce não é
# valor do interruptor; sem como preparar a chave, a pilha sobe sem o modelo e avisa.
PK="$H_TMP/sec/positive-key"
printf '%s\n' "POSSESSIO_POSITIVE=enforce" >"$HE"; : >"$STUB_LOG"
POSSESSIO_GATE_IMAGE=$SUITE POSSESSIO_HOST_ENV=$HE h_run "$S"; h_expect "enforce não é valor do interruptor" 1 "enforce só pela promoção"
h_not_called "nada sobe com o interruptor desconhecido" " up "
: >"$HE"; : >"$STUB_LOG"
POSSESSIO_GATE_IMAGE=$SUITE POSSESSIO_HOST_ENV=$HE h_run "$S"; h_expect "modelo positivo desligado sobe como antes" 0
h_not_called "desligado não soma o compose.positive.yaml" "compose.positive.yaml"
[ ! -e "$H_TMP/data/positive" ] && [ ! -e "$PK" ] && h_pass "desligado não cria chave nem pasta" || h_failed "desligado criou" "$(ls "$H_TMP/data" "$H_TMP/sec")"
printf '%s\n' "POSSESSIO_POSITIVE=observe" >"$HE"; : >"$STUB_LOG"
POSSESSIO_GATE_IMAGE=$SUITE POSSESSIO_HOST_ENV=$HE h_run "$S"; h_expect "observe sobe" 0
h_called "observe soma o compose.positive.yaml" "compose.positive.yaml up -d"
h_called "observe não liga -positive-shapes (BK-PM34)" "POSITIVE shapes=[false]"
[ "$(wc -c <"$PK" | tr -d ' ')" = 64 ] && [ -d "$H_TMP/data/positive" ] && h_pass "chave de 64 hex e pasta do modelo criadas" || h_failed "chave do modelo" "$(ls -l "$H_TMP/sec" "$H_TMP/data")"
pk1=$(openssl dgst -sha256 -r "$PK")
printf '%s\n' "POSSESSIO_POSITIVE=learn" >"$HE"; : >"$STUB_LOG"
POSSESSIO_GATE_IMAGE=$SUITE POSSESSIO_HOST_ENV=$HE h_run "$S"; h_expect "learn sobe" 0
h_called "learn soma o compose.positive.yaml" "compose.positive.yaml up -d"
h_called "learn liga -positive-shapes (BK-PM34)" "POSITIVE shapes=[true]"
: >"$STUB_LOG"; POSSESSIO_POSITIVE_SHAPES=false POSSESSIO_GATE_IMAGE=$SUITE POSSESSIO_HOST_ENV=$HE h_run "$S"; h_expect "learn com POSSESSIO_POSITIVE_SHAPES=false no ambiente" 0
h_called "learn liga -positive-shapes mesmo com o ambiente dizendo false" "POSITIVE shapes=[true]"
printf '%s\n' "POSSESSIO_POSITIVE=observe" >"$HE"; : >"$STUB_LOG"
POSSESSIO_POSITIVE_SHAPES=true POSSESSIO_GATE_IMAGE=$SUITE POSSESSIO_HOST_ENV=$HE h_run "$S"; h_expect "observe com POSSESSIO_POSITIVE_SHAPES=true no ambiente" 0
h_called "observe desliga -positive-shapes mesmo com o ambiente dizendo true" "POSITIVE shapes=[false]"
printf '%s\n' "POSSESSIO_POSITIVE=learn" >"$HE"
[ "$(openssl dgst -sha256 -r "$PK")" = "$pk1" ] && h_pass "nova subida não troca a chave" || h_failed "chave trocada na subida"
: >"$STUB_LOG"; POSSESSIO_HOST_ENV=$HE h_run "$S" --down; h_expect "--down com o modelo ligado" 0
h_called "--down inclui o compose.positive.yaml" "compose.positive.yaml down"
chmod 0600 "$PK"; printf 'curta' >"$PK"; : >"$STUB_LOG"
POSSESSIO_GATE_IMAGE=$SUITE POSSESSIO_HOST_ENV=$HE h_run "$S"; h_expect "chave curta: sobe sem o modelo" 0 "AVISO, POSSESSIO_POSITIVE=learn"
h_not_called "sem chave válida não soma o compose.positive.yaml" "compose.positive.yaml"
[ "$(cat "$PK")" = curta ] && h_pass "chave que existe não é trocada" || h_failed "chave curta trocada"
: >"$HE"
h_done

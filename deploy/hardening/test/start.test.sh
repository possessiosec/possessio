#!/usr/bin/env bash
# Copyright 2026 Under Protection
# SPDX-License-Identifier: AGPL-3.0-only
# Critério 2 do hardening §4: o perfil de produção não sobe imagem por tag nem sem assinatura válida.
. "$(dirname "$0")/lib.sh"
h_sandbox
S="$H_DIR/compose/start.sh"
SUITE=registry.example.com/possessio/gate@sha256:1111111111111111111111111111111111111111111111111111111111111111
export POSSESSIO_SIGNER_ISSUER=https://token.actions.githubusercontent.com
export POSSESSIO_SIGNER_IDENTITY='^https://github\.com/example/possessio/.*$'
export STUB_DOCKER_IMAGES="$H_TMP/images"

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
lns=$(grep -n -e 'up --no-start --no-build --pull never' -e '"$vlocal" connect' -e 'up -d --no-build --pull never "$@"' "$S" | cut -d: -f1 | tr '\n' ' ')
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

h_done

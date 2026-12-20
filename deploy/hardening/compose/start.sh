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
  'POSSESSIO_(HOST_ENV_VERSION|ARCH|RUNTIME|COMPOSE|LSM|APPARMOR_MODE|SECOPT_(DEFAULT|ENVOY|WAF|RELAY)|SECCOMP_DIR|ACCEPT_NO_LSM|TETRAGON|BASE|BASE_MODE|IDP|TRAP|SIGNER_ISSUER|SIGNER_IDENTITY|TRUST_POLICY|ENVOY_CONFIG|SECRETS_DIR|PKI_DIR|CONFIG_DIR|DATA_DIR|LOCAL_VAULT|GATE_ASSERTION_KEY|ENROLL|COLLECTOR_URL|DECEIVE|DECEIVE_LANGS)|DOCKER_HOST'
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
  printf '%s' "${POSSESSIO_COLLECTOR_PIN:-}" | grep -Eqx '[0-9a-f]{64}' || { echo "start: recusado, pin do coletor ilegível ($ccrt)" >&2; exit 1; }
  case "${POSSESSIO_COLLECTOR_URL:-}" in https://*) ;; *) echo "start: recusado, POSSESSIO_COLLECTOR_URL ausente (rode enroll.sh setup)" >&2; exit 1 ;; esac
  files+=(-f "$here/compose.enroll.yaml")
fi
case "${DOCKER_HOST:-unix://}" in unix://*) ;; *) echo "start: recusado, DOCKER_HOST só por socket unix local" >&2; exit 1 ;; esac

# Comando do Compose: "docker compose" (padrão) ou "docker-compose" (Podman via podman.socket).
case "${POSSESSIO_COMPOSE:-docker compose}" in
  "docker compose") dc=(docker compose) ;;
  docker-compose) dc=(docker-compose) ;;
  *) echo "start: POSSESSIO_COMPOSE desconhecido: $POSSESSIO_COMPOSE" >&2; exit 1 ;;
esac

if [ "${1:-}" = --down ]; then
  shift
  exec "${dc[@]}" "${files[@]}" down "$@"
fi
# JWKS público da asserção (relay.md, BK-RY33), para os relays: o gate em execução imprime só a chave pública.
if [ "${1:-}" = --gate-jwks ]; then
  exec "${dc[@]}" "${files[@]}" exec -T gate /possessio-gate jwks
fi

refs=$(mktemp "${TMPDIR:-/tmp}/possessio-start.XXXXXX")
trap 'rm -f "$refs"' EXIT

"${dc[@]}" "${files[@]}" config --images >"$refs" || { echo "start: compose inválido" >&2; exit 1; }
[ -s "$refs" ] || { echo "start: nenhuma imagem no compose" >&2; exit 1; }
"$hardening/check-digests.sh" --release --refs "$refs" || { echo "start: recusado, imagem sem digest" >&2; exit 1; }
# shellcheck disable=SC2046
"$hardening/verify.sh" --policy "${POSSESSIO_TRUST_POLICY:-$hardening/trust-policy.txt}" $(cat "$refs") \
  || { echo "start: recusado, imagem sem assinatura ou atestação válida" >&2; exit 1; }
"${dc[@]}" "${files[@]}" pull || exit 1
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
  new=$(sed "$acl_new" "$acl") && printf '%s\n' "$new" >"$acl" || { echo "start: recusado, não deu para atualizar a ACL do Redis em $acl" >&2; exit 1; }
  echo "start: ACL do Redis atualizada para o dono da sessão da aplicação (S-0070)" >&2
  acl_migrated=1
fi
# Vault local: a rede kms do projeto precisa existir, com o Vault nela (alias vault.example.com), antes do gate
# partir. Com o connect só depois do up -d, a primeira partida do gate morria em "no such host" (simulador de
# operador). up --no-start cria redes e contêineres sem subir nada; o connect do fim fica como garantia (idempotente).
if [ "${POSSESSIO_LOCAL_VAULT:-}" = 1 ]; then
  "${dc[@]}" "${files[@]}" up --no-start --no-build --pull never "$@" || exit 1
  "$vlocal" connect || { echo "start: Vault local fora da rede kms" >&2; exit 1; }
fi
"${dc[@]}" "${files[@]}" up -d --no-build --pull never "$@" || exit 1
if [ -n "$acl_migrated" ]; then
  "${dc[@]}" "${files[@]}" up -d --no-build --pull never --no-deps --force-recreate redis || exit 1
fi
if [ "${POSSESSIO_LOCAL_VAULT:-}" = 1 ]; then "$vlocal" connect; fi

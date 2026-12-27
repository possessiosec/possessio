#!/usr/bin/env bash
# Copyright 2026 Under Protection
# SPDX-License-Identifier: AGPL-3.0-only
# BK-CD75, BK-CD76, BK-CD78, BK-CD79; ST-1172, ST-1173, ST-1178: devices.sh (matrícula de aparelhos, compose-enroll
# fase A) confere as entradas do cliente (https, Team ID, ao menos uma plataforma), cria uma vez a CA de aparelhos, o
# certificado do possessio-enroll e a senha do papel, recusa chave exposta ou trocada, e o apps.sh render põe a rota
# da borda só com a matrícula ligada, apagando o cabeçalho do certificado que o cliente mandar. Sem rede, sem Docker.
# shellcheck disable=SC2015  # cond && h_pass || h_failed: h_pass só imprime e nunca falha
. "$(cd "$(dirname "$0")" && pwd)/../../hardening/test/lib.sh"
h_sandbox
E="$H_ROOT/deploy/container/devices.sh" A="$H_ROOT/deploy/container/apps.sh"
mode() { stat -c %a "$1" 2>/dev/null || stat -f %Lp "$1"; }
T="$H_TMP/host"; mkdir -p "$T/etc/pki/envoy" "$T/sec"
POSSESSIO_CERT_DAYS=365 bash "$H_DIR/mtls/lab-ca.sh" "$T/etc/ca" envoy >/dev/null 2>&1 # como o assistente
cp "$T/etc/ca/ca.crt" "$T/etc/pki/envoy/device-ca.crt" # o assistente põe a CA interna no lugar da de aparelhos
printf '%s\n' "POSSESSIO_SECRETS_DIR=$T/sec" "POSSESSIO_BASE=shirudo" >"$T/etc/host.env"
POSSESSIO_DEVICES_OWNER=$(id -u):$(id -g)
export POSSESSIO_CONFIG_DIR="$T/etc" POSSESSIO_HOST_ROOT=1 POSSESSIO_DEVICES_OWNER
OK=(--host enroll.example.com --issuer https://login.example.com/realms/app --audience possessio-enroll --jwks https://login.example.com/realms/app/certs)

# --- entradas do cliente (o assistente roda o check antes de mexer no host)
h_run sh "$E" setup --host enroll.example.com --issuer http://login.example.com --audience a --jwks https://login.example.com/certs --android yes
h_expect "emissor sem https é recusado" 2 "POSSESSIO_ENROLL_TOKEN_ISSUER precisa ser uma URL https"
h_run sh "$E" setup --host enroll.example.com --issuer https://login.example.com --audience a --jwks http://login.example.com/certs --android yes
h_expect "JWKS sem https é recusado" 2 "POSSESSIO_ENROLL_JWKS_URI precisa ser uma URL https"
h_run sh "$E" setup --host 'enroll.example.com:8443' --issuer https://l.example.com --audience a --jwks https://l.example.com/c --android yes
h_expect "nome com porta é recusado" 2 "POSSESSIO_ENROLL_DEVICES_HOST inválido"
h_run sh "$E" setup "${OK[@]}"; h_expect "sem plataforma nenhuma é recusado" 2 "nenhuma plataforma"
h_run sh "$E" setup "${OK[@]}" --team-id abc --bundle-id com.example.app; h_expect "Team ID fora do formato é recusado" 2 "POSSESSIO_ENROLL_APPATTEST_TEAM_ID inválido"
h_run sh "$E" setup "${OK[@]}" --team-id ABCDE12345; h_expect "Team ID sem bundle id é recusado" 2 "POSSESSIO_ENROLL_APPATTEST_BUNDLE_ID inválido"
h_run sh "$E" setup "${OK[@]}" --android talvez; h_expect "Android fora de yes/no é recusado" 2 "--android yes ou no"
POSSESSIO_ENROLL_STEP_UP_VALUES="a b" h_run sh "$E" setup "${OK[@]}" --android yes; h_expect "valores de passo a mais com espaço são recusados" 2 "POSSESSIO_ENROLL_STEP_UP_VALUES inválido"
h_run sh "$E" setup --host enroll.example.com --issuer https://l.example.com --jwks https://l.example.com/c --android yes --audience 'a
POSSESSIO_BASE=off'; h_expect "valor com quebra de linha é recusado (não vira outra linha do host.env)" 2 "POSSESSIO_ENROLL_TOKEN_AUDIENCE inválida"
[ ! -e "$T/etc/ca/devices" ] && ! grep -q '^POSSESSIO_ENROLL_DEVICES=' "$T/etc/host.env" && h_pass "resposta inválida não muda nada no host" || h_failed "mudou o host com resposta inválida"
POSSESSIO_ENROLL_DEVICES_HOST=enroll.example.com POSSESSIO_ENROLL_TOKEN_ISSUER=https://login.example.com POSSESSIO_ENROLL_TOKEN_AUDIENCE=a \
  POSSESSIO_ENROLL_JWKS_URI=https://login.example.com/certs POSSESSIO_ENROLL_ANDROID_KEY=true h_run sh "$E" check
h_expect "check pelo ambiente (arquivo de respostas do assistente)" 0 "válida"

# --- setup: host.env, CA de aparelhos, certificado, senha
h_run sh "$E" setup "${OK[@]}" --team-id ABCDE12345 --bundle-id com.example.app --android no --step-up-values mfa,phr
h_expect "setup liga a matrícula de aparelhos" 0 "matrícula de aparelhos pronta"
for kv in POSSESSIO_ENROLL_DEVICES=on POSSESSIO_ENROLL_DEVICES_HOST=enroll.example.com POSSESSIO_ENROLL_TOKEN_ISSUER=https://login.example.com/realms/app \
          POSSESSIO_ENROLL_APPATTEST_TEAM_ID=ABCDE12345 POSSESSIO_ENROLL_ANDROID_KEY=false POSSESSIO_ENROLL_STEP_UP_VALUES=mfa,phr POSSESSIO_BASE=shirudo; do
  grep -qx "$kv" "$T/etc/host.env" || h_failed "host.env sem $kv" "$(cat "$T/etc/host.env")"
done
h_pass "host.env com a matrícula, resto intacto"
D="$T/etc/ca/devices/device-ca.crt"
openssl x509 -in "$D" -noout -text | grep -q 'CA:TRUE, pathlen:0' && openssl x509 -in "$D" -noout -text | grep -q 'Certificate Sign' \
  && h_pass "CA de aparelhos: raiz própria, pathlen 0, só assina" || h_failed "CA de aparelhos"
[ "$(mode "$T/sec/enroll-device-ca.key")" = 400 ] && [ "$(mode "$T/sec/enroll-tls.key")" = 400 ] && [ "$(mode "$T/sec/postgres-enroll-password")" = 400 ] \
  && h_pass "segredos 0400" || h_failed "modo dos segredos" "$(ls -l "$T/sec")"
grep -Eqx '[0-9a-f]{48}' "$T/sec/postgres-enroll-password" && h_pass "senha do papel no formato que o start.sh aceita" || h_failed "senha do papel"
cmp -s "$D" "$T/etc/pki/enroll/device-ca.crt" && cmp -s "$D" "$T/etc/pki/envoy/device-ca.crt" && h_pass "borda passa da CA interna para a de aparelhos" || h_failed "device-ca.crt da borda"
openssl x509 -in "$T/etc/pki/enroll/enroll.crt" -noout -text | grep -q 'URI:spiffe://example.org/possessio/enroll' && h_pass "certificado do serviço com o SPIFFE ID do enroll" || h_failed "SPIFFE do enroll"
grep -rq 'BEGIN' "$T/etc/pki/enroll/" && ! grep -rlq 'PRIVATE KEY' "$T/etc/pki/enroll/" && h_pass "nenhuma chave privada fora dos segredos" || h_failed "chave privada em $T/etc/pki/enroll"
ca1=$(cat "$D") k1=$(cat "$T/sec/enroll-device-ca.key") p1=$(cat "$T/sec/postgres-enroll-password")
h_run sh "$E" ensure; h_expect "ensure de novo" 0
[ "$(cat "$D")" = "$ca1" ] && [ "$(cat "$T/sec/enroll-device-ca.key")" = "$k1" ] && [ "$(cat "$T/sec/postgres-enroll-password")" = "$p1" ] \
  && h_pass "nada é refeito" || h_failed "refez CA, chave ou senha"
# borda com CA de aparelhos de fora (step-ca do cliente): fica como está, com aviso
printf 'outra\n' >"$T/etc/pki/envoy/device-ca.crt"
h_run sh "$E" ensure; h_expect "CA da borda de fora fica, com aviso" 0 "não é a CA de aparelhos desta máquina"
grep -qx outra "$T/etc/pki/envoy/device-ca.crt" && h_pass "device-ca.crt de fora intacto" || h_failed "trocou a CA de fora"

# --- chave da CA: exposta, link ou de outra CA é recusada
chmod 0440 "$T/sec/enroll-device-ca.key"; h_run sh "$E" ensure; h_expect "chave legível pelo grupo é recusada" 1 "exposta"
chmod 0604 "$T/sec/enroll-device-ca.key"; h_run sh "$E" ensure; h_expect "chave legível por outros é recusada" 1 "exposta"
chmod 0400 "$T/sec/enroll-device-ca.key"; mv "$T/sec/enroll-device-ca.key" "$T/real.key"; ln -s "$T/real.key" "$T/sec/enroll-device-ca.key"
h_run sh "$E" ensure; h_expect "chave por link é recusada" 1 "exposta"
rm -f "$T/sec/enroll-device-ca.key"; openssl ecparam -name secp384r1 -genkey -noout 2>/dev/null | openssl pkcs8 -topk8 -nocrypt -out "$T/sec/enroll-device-ca.key"; chmod 0400 "$T/sec/enroll-device-ca.key"
h_run sh "$E" ensure; h_expect "chave de outra CA é recusada" 1 "não é a chave da CA de aparelhos"
rm -f "$T/sec/enroll-device-ca.key"; h_run sh "$E" ensure; h_expect "chave ausente: recriada do original" 0
[ "$(cat "$T/sec/enroll-device-ca.key")" = "$k1" ] && h_pass "mesma chave de volta" || h_failed "chave diferente"
chmod 0644 "$T/sec/postgres-enroll-password"; h_run sh "$E" ensure; h_expect "senha do papel exposta é recusada" 1 "exposta"; chmod 0400 "$T/sec/postgres-enroll-password"
# CA perto do fim: estendida com a mesma chave
openssl x509 -in "$D" -signkey "$T/etc/ca/devices/device-ca.key" -days 5 -out "$D.t" 2>/dev/null && mv "$D.t" "$D"
h_run sh "$E" ensure; h_expect "CA a 5 dias do fim é estendida" 0 "estendida, mesma chave"
openssl x509 -in "$D" -noout -checkend $((1000 * 86400)) >/dev/null && [ "$(openssl x509 -in "$D" -noout -pubkey)" = "$(printf '%s\n' "$ca1" | openssl x509 -noout -pubkey)" ] \
  && cmp -s "$D" "$T/etc/pki/enroll/device-ca.crt" && h_pass "nova validade, mesma chave, cópia do serviço atualizada" || h_failed "extensão da CA"
# sem a CA interna: não emite nada
mv "$T/etc/ca/ca.key" "$T/ca.key.bak"; h_run sh "$E" ensure; h_expect "sem a CA interna: recusa" 1 "CA interna ausente"; mv "$T/ca.key.bak" "$T/etc/ca/ca.key"
h_run sh "$E" off; h_expect "off desliga" 0 "desligada"
grep -qx POSSESSIO_ENROLL_DEVICES=off "$T/etc/host.env" && [ "$(grep -c '^POSSESSIO_ENROLL_DEVICES=' "$T/etc/host.env")" = 1 ] && h_pass "host.env sem linha repetida" || h_failed "host.env" "$(cat "$T/etc/host.env")"
h_run sh "$E" bogus; h_expect "comando desconhecido" 2 "comando desconhecido"

# --- revoke, suspend, resume (BK-CD82; ST-1196..1198): pelo listener do operador do possessio-enroll, com Docker falso
mkdir -p "$T/bin"
cat >"$T/bin/docker" <<'EOF'
#!/bin/sh
echo "$*" >>"$STUB_CALLS"
case "$1" in
  ps) printf '%s' "${STUB_NAMES-possessio-enroll-1}" ;;
  exec) [ "$2 $3" = "-e POSSESSIO_ENROLL_PUBLIC_ORIGIN=operator-cli" ] || { echo "sem a origem inválida: $*" >&2; exit 98; }
    shift 2; op=$5 id=${6#-device=}
    # imagem antiga: ignora os argumentos e sobe o serviço, que para na conferência da origem (main.go antes do BK-CD82)
    [ -z "${STUB_OLD_IMAGE:-}" ] || { echo "possessio-enroll: POSSESSIO_ENROLL_PUBLIC_ORIGIN precisa ser a origem https pública, sem barra final" >&2; exit 1; }
    [ -z "${STUB_REFUSE:-}" ] || { echo "refused $STUB_REFUSE" >&2; exit 1; }
    echo "${STUB_REPLY:-ok $op $id}" ;;
esac
EOF
chmod +x "$T/bin/docker"
export STUB_CALLS="$T/calls"
ID=-Zk3v9Qp_7sT1aBcD2eF4g
dev() { : >"$STUB_CALLS"; h_run env PATH="$T/bin:$PATH" SUDO_USER="${BY-ana}" sh "$E" "$@" </dev/null; }
for x in "suspend suspenso" "resume ativo"; do
  dev "${x% *}" "$ID"; h_expect "${x% *} pede ao possessio-enroll" 0 "aparelho $ID ${x#* }"
  grep -Eq "^exec -e POSSESSIO_ENROLL_PUBLIC_ORIGIN=operator-cli possessio-enroll-1 /possessio-enroll operator ${x% *} -device=$ID -by=ana -request=cli-[0-9TZ]+-[0-9]+$" "$STUB_CALLS" \
    && h_pass "${x% *}: aparelho, operador e pedido vão para a trilha" || h_failed "chamada do ${x% *}" "$(cat "$STUB_CALLS")"
  dev "${x% *}" "$ID"; h_expect "${x% *} repetido continua certo" 0
done
dev revoke "$ID"; h_expect "revoke sem confirmação não revoga" 1 "não tem volta"
grep -q '^exec' "$STUB_CALLS" && h_failed "revogou sem confirmação" || h_pass "sem confirmação nada é chamado"
dev revoke "$ID" --yes; h_expect "revoke --yes" 0 "revogado"
# shellcheck disable=SC2016  # os textos são literais, para provar que não são executados
for bad in "" abc "aaaaaaaaaaaaaaaa'; DROP TABLE x; --" 'aaaaaaaaaaaaaaaa$(id)' "aaaaaaaaaaaaaaaa/../b" "aaaaaaaaaaaaaaaa
bbbbbbbbbbbbbbbb"; do
  dev revoke "$bad" --yes; h_expect "id recusado: '$(printf '%s' "$bad" | head -1)'" 2 "informe o id"
  [ ! -s "$STUB_CALLS" ] || h_failed "chamou o Docker com id inválido" "$(cat "$STUB_CALLS")"
done
dev suspend "$ID" --all; h_expect "opção desconhecida" 2 "opção desconhecida"
h_env STUB_REFUSE=DEVICE_UNKNOWN dev suspend "$ID"; h_expect "aparelho desconhecido" 1 "não existe no cadastro"
h_env STUB_REFUSE=DEVICE_NOT_ACTIVE dev resume "$ID"; h_expect "revogado não volta" 1 "revogado não volta"
h_env STUB_REFUSE=unavailable.REGISTRY dev suspend "$ID"; h_expect "banco fora do ar não é sucesso" 1 "não confirmou"
h_env STUB_REPLY="ok suspend outro" dev suspend "$ID"; h_expect "confirmação de outro aparelho não é sucesso" 1 "não confirmou"
h_env STUB_OLD_IMAGE=1 dev revoke "$ID" --yes; h_expect "imagem antiga do possessio-enroll: recusa e diz para atualizar" 1 "não tem o comando do operador"
[ "$(grep -c '^exec' "$STUB_CALLS")" = 1 ] && h_pass "imagem antiga: uma chamada só, que para antes do serviço" || h_failed "chamadas com imagem antiga" "$(cat "$STUB_CALLS")"
STUB_NAMES="" dev suspend "$ID"; h_expect "matrícula fora do ar" 1 "não está no ar"
STUB_NAMES="a
b" dev suspend "$ID"; h_expect "dois serviços: recusa" 1 "mais de um"
BY='ana b' dev suspend "$ID"; grep -q -- '-by=root ' "$STUB_CALLS" && h_pass "nome de operador fora do formato vira root" || h_failed "operador" "$(cat "$STUB_CALLS")"
! grep -Eq 'exec.*psql|psql -' "$E" && h_pass "devices.sh não escreve no banco por fora do possessio-enroll" || h_failed "devices.sh chama o psql"

# --- borda (apps.sh render): rota só com a matrícula ligada
printf '%s\n' POSSESSIO_APPS=1 POSSESSIO_APP_1_NAME=app1 POSSESSIO_APP_1_HOST=app1.example.com POSSESSIO_APP_1_UPSTREAM=http://10.0.0.10:80 \
  POSSESSIO_APP_1_PREFIX=/ POSSESSIO_APP_1_MODE=monitor POSSESSIO_APP_1_OWNER=a@example.com POSSESSIO_APP_1_SET_AT=2026-12-20T00:00:00Z \
  POSSESSIO_APP_1_EXPIRES=2026-12-30T00:00:00Z >"$T/apps.env"
h_run sh "$A" render "$T/apps.env" "$T/g.json" "$T/off.yaml"; h_expect "desligada: render sem a matrícula" 0
grep -q possessio_enroll "$T/off.yaml" && h_failed "rota da matrícula com ela desligada" || h_pass "desligada: sem host virtual nem destino possessio_enroll"
sed -i.bak 's/^POSSESSIO_ENROLL_DEVICES=off$/POSSESSIO_ENROLL_DEVICES=on/' "$T/etc/host.env"
h_run sh "$A" render "$T/apps.env" "$T/g.json" "$T/on.yaml"; h_expect "ligada no host.env: render com a matrícula" 0
h_run bash "$H_DIR/check-edge-tls.sh" "$T/on.yaml"; h_expect "borda gerada passa no check-edge-tls" 0
vh=$(awk '/- name: possessio_enroll$/ && !d {f=1; d=1} /# possessio:routes-end/ {f=0} f' "$T/on.yaml")
vf=$(printf '%s\n' "$vh" | awk '/typed_per_filter_config:/ {f=1} /routes:/ {exit} f')
cl=$(awk '/^  clusters:/ {c=1} c && /- name: possessio_enroll$/ {f=1; print; next} f && /^    - name:/ {f=0} f {print}' "$T/on.yaml")
printf '%s\n' "$vh" | grep -q 'domains: \["enroll.example.com", "enroll.example.com:8443"\]' && h_pass "host virtual do nome público da matrícula" || h_failed "host virtual" "$vh"
printf '%s\n' "$vh" | grep -q 'request_headers_to_remove: \[x-possessio-device-cert\]' \
  && printf '%s\n' "$vh" | grep -A1 'header: { key: x-possessio-device-cert, value: "%DOWNSTREAM_PEER_CERT%" }' | grep -q 'append_action: OVERWRITE_IF_EXISTS_OR_ADD$' && h_pass "cabeçalho do cliente apagado; só o certificado que a borda validou" || h_failed "cabeçalho do certificado" "$vh"
printf '%s\n' "$vf" | grep -A3 'envoy.filters.http.ext_authz:' | grep -q 'disabled: true' && ! printf '%s\n' "$vf" | grep -q 'envoy.filters.http.ext_proc:' \
  && printf '%s\n' "$vh" | grep -q 'rate_limits:' && h_pass "sem o gate, com o WAF e os limites de taxa" || h_failed "filtros da matrícula" "$vh"
printf '%s\n' "$vh" | grep -q 'match: { prefix: "/v1/" }' && printf '%s\n' "$vh" | grep -q 'direct_response: { status: 404 }' && h_pass "só /v1/; o resto 404" || h_failed "rotas da matrícula"
printf '%s\n' "$cl" | grep -q 'address: enroll, port_value: 9443' && printf '%s\n' "$cl" | grep -q 'exact: "spiffe://example.org/possessio/enroll"' \
  && printf '%s\n' "$cl" | grep -q 'certificate_chain: { filename: /etc/possessio/tls/envoy.crt }' && printf '%s\n' "$cl" | grep -q 'tls_minimum_protocol_version: TLSv1_3' \
  && h_pass "destino por mTLS interno, só o SPIFFE ID do enroll" || h_failed "destino possessio_enroll" "$cl"
printf '%s\n' POSSESSIO_APPS=1 POSSESSIO_APP_1_NAME=app1 POSSESSIO_APP_1_HOST=enroll.example.com POSSESSIO_APP_1_UPSTREAM=http://10.0.0.10:80 POSSESSIO_APP_1_PREFIX=/ POSSESSIO_APP_1_MODE=enforce >"$T/same.env"
h_run sh "$A" render "$T/same.env" "$T/g.json" "$T/x.yaml"; h_expect "nome igual ao de uma aplicação é recusado" 2 "nome próprio"
POSSESSIO_ENROLL_DEVICES=talvez h_run sh "$A" render "$T/apps.env" "$T/g.json" "$T/x.yaml"; h_expect "valor desconhecido na borda é recusado" 2 "POSSESSIO_ENROLL_DEVICES desconhecido"
h_done

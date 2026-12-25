#!/usr/bin/env bash
# Copyright 2026 Under Protection
# SPDX-License-Identifier: AGPL-3.0-only
# BK-H50: configuração do mTLS interno e, com POSSESSIO_HARDENING_DOCKER=1, prova com Redis e PostgreSQL reais em
# TLS com certificado de cliente, o Envoy validando a configuração e o gate de produção recusando texto claro.
# shellcheck disable=SC2034 # H_RC e H_OUT são lidos por h_expect (lib.sh)
. "$(dirname "$0")/lib.sh"
h_sandbox
M="$H_DIR/mtls"

grep -q '^port 0$' "$M/redis.conf" && grep -q '^tls-auth-clients yes$' "$M/redis.conf" && h_pass "Redis só em TLS com certificado de cliente" || h_failed "Redis só em TLS com certificado de cliente"
grep -q '^aclfile ' "$M/redis.conf" && h_pass "Redis com ACL por usuário" || h_failed "Redis com ACL por usuário"
grep -Eq '^hostnossl[[:space:]]+all[[:space:]]+all[[:space:]].*reject' "$M/pg_hba.conf" && h_pass "PostgreSQL recusa conexão sem TLS" || h_failed "PostgreSQL recusa conexão sem TLS"
if grep -E "^hostssl" "$M/pg_hba.conf" | grep -Evq "clientcert=verify-(ca|full)"; then h_failed "toda linha hostssl exige certificado de cliente"; else h_pass "toda linha hostssl exige certificado de cliente"; fi
grep -q 'match_typed_subject_alt_names' "$M/envoy-production.yaml" && grep -q 'spiffe://example.org/possessio/gate' "$M/envoy-production.yaml" \
  && h_pass "Envoy verifica o SPIFFE ID do gate" || h_failed "Envoy verifica o SPIFFE ID do gate"
grep -q 'failure_mode_allow: false' "$M/envoy-production.yaml" && h_pass "ext_authz falha fechado" || h_failed "ext_authz falha fechado"
# Gate ou WAF parado: 503 com Retry-After, nunca o 403 e o 500 padrão do Envoy (BK-L7-27).
for f in ext_proc.v3.ExternalProcessor ext_authz.v3.ExtAuthz; do
  awk -v f="$f" 'index($0, "@type") { on = index($0, f) } on && /status_on_error: \{ code: ServiceUnavailable \}/ { ok = 1 } END { exit !ok }' "$M/envoy-production.yaml" \
    && h_pass "${f##*.} sem resposta: 503" || h_failed "${f##*.} sem status_on_error"
  # E continua fechado: o 503 é a recusa, nunca a passagem ao legado.
  awk -v f="$f" 'index($0, "@type") { on = index($0, f) } on && /failure_mode_allow: false/ { ok = 1 } on && /failure_mode_allow: true/ { bad = 1 } END { exit !(ok && !bad) }' "$M/envoy-production.yaml" \
    && h_pass "${f##*.} fora do ar: falha fechado" || h_failed "${f##*.} sem failure_mode_allow: false"
done
# Envoy → possessio-waf também em mTLS (S-0028): o cluster do WAF tem TLS e confere o SPIFFE ID do WAF, e o WAF só
# aceita o Envoy pelo SPIFFE ID, no Compose e no Kubernetes.
waf_cluster=$(awk '/- name: possessio_waf/{f=1;next} f&&/^    - name: /{f=0} f' "$M/envoy-production.yaml")
case "$waf_cluster" in *UpstreamTlsContext*spiffe://example.org/possessio/waf*) h_pass "Envoy fala com o WAF em TLS e verifica o SPIFFE ID dele" ;;
  *) h_failed "Envoy fala com o WAF em TLS e verifica o SPIFFE ID dele" ;; esac
case "$waf_cluster" in *tls_certificates*) h_pass "Envoy apresenta certificado ao WAF" ;; *) h_failed "Envoy apresenta certificado ao WAF" ;; esac
for f in "$H_DIR/compose/compose.production.yaml" "$H_DIR/k8s/base/waf.yaml"; do
  line=$(grep -E '/possessio-waf", "serve"' "$f")
  case "$line" in *-tls-cert*-tls-key*-tls-client-ca*'-tls-callers", "spiffe://example.org/'*envoy\"*) h_pass "WAF em mTLS só para o Envoy: $(basename "$f")" ;;
    *) h_failed "WAF em mTLS só para o Envoy: $(basename "$f")" "$line" ;; esac
done
# S-0057 (BK-PQ04): o gate e o WAF em modo strict só aceitam TLS 1.3 com X25519MLKEM768. O Envoy limita o upstream a
# TLS 1.2 por padrão, então todo cluster que fala com eles fixa mínimo, máximo e grupo; sem isso o ext_authz cai.
pq='tls_params: { tls_minimum_protocol_version: TLSv1_3, tls_maximum_protocol_version: TLSv1_3, ecdh_curves: [X25519MLKEM768] }'
gate_cluster=$(awk '/- name: possessio_gate/{f=1;next} f&&/^    - name: /{f=0} f' "$M/envoy-production.yaml")
for c in gate waf; do
  v=gate_cluster; [ "$c" = waf ] && v=waf_cluster
  case "${!v}" in *"$pq"*) h_pass "Envoy fala com o $c em TLS 1.3 híbrido" ;; *) h_failed "Envoy fala com o $c em TLS 1.3 híbrido" ;; esac
done
[ "$(grep -cF "$pq" "$H_ROOT/deploy/envoy/envoy.yaml")" = 2 ] && h_pass "envoy.yaml: gate e WAF em TLS 1.3 híbrido" || h_failed "envoy.yaml: gate e WAF em TLS 1.3 híbrido"
grep -qF "$pq" "$H_DIR/spire/envoy-sds.yaml" && h_pass "SDS do SPIRE: gate em TLS 1.3 híbrido" || h_failed "SDS do SPIRE: gate em TLS 1.3 híbrido"
grep -q 'POSSESSIO_GATE_TLS_PQ: strict' "$H_DIR/compose/compose.production.yaml" && grep -q 'name: POSSESSIO_GATE_TLS_PQ, value: strict' "$H_DIR/k8s/base/gate.yaml" \
  && h_pass "gate de produção em modo strict declarado" || h_failed "gate de produção em modo strict declarado"
grep -Fq 'services=${*:-envoy gate waf ' "$M/lab-ca.sh" && h_pass "CA do lab emite o certificado do WAF" || h_failed "CA do lab emite o certificado do WAF"

if command -v openssl >/dev/null 2>&1; then
  h_run "$M/lab-ca.sh" "$H_TMP/pki" gate redis envoy; h_expect "lab-ca.sh gera CA e certificados" 0
  san=$(openssl x509 -in "$H_TMP/pki/gate/gate.crt" -noout -ext subjectAltName 2>/dev/null)
  case "$san" in *"URI:spiffe://example.org/possessio/gate"*) h_pass "certificado com SPIFFE ID" ;; *) h_failed "certificado com SPIFFE ID" "$san" ;; esac
  h_run openssl verify -CAfile "$H_TMP/pki/ca.crt" "$H_TMP/pki/redis/redis.crt"; h_expect "certificado assinado pela CA de infraestrutura" 0
  mode=$(ls -l "$H_TMP/pki/gate/gate.key" | cut -c1-10)
  [ "$mode" = "-r--------" ] && h_pass "chave só legível pelo dono" || h_failed "chave só legível pelo dono" "$mode"
fi

if [ "${POSSESSIO_HARDENING_DOCKER:-0}" = 1 ]; then
  docker=$(PATH=/usr/local/bin:/opt/homebrew/bin:/usr/bin:/bin command -v docker)
  dg() { awk -v n="$1" '$1==n{print $2":"$3"@"$4}' "$H_DIR/images.lock"; }
  net=possessio-hardening-it
  P="$H_TMP/pki"
  # Diretório que o Docker Desktop compartilha (o TMPDIR do macOS fica em /var/folders).
  chmod -R a+rX "$P"
  chmod a+r "$P"/*/*.key "$P"/*/*.pk8 2>/dev/null
  "$M/lab-ca.sh" "$P" postgres >/dev/null && chmod -R a+rX "$P" && chmod a+r "$P"/postgres/*.key
  printf 'pw-gate' >"$P/redis-password"
  printf 'pw-pg-gate' >"$P/postgres-password"
  printf 'pw-admin' >"$P/postgres-admin-password"
  h=$(printf 'pw-gate' | shasum -a 256 | cut -d' ' -f1)
  printf 'user default off\nuser health on nopass -@all +ping\nuser possessio-gate on #%s ~possessio:jti:* ~possessio:appsess:* -@all +set +getex +auth +ping\n' "$h" >"$P/users.acl"
  printf "ALTER ROLE possessio_gate PASSWORD 'pw-pg-gate';\n" >"$P/20-password.sql"
  chmod a+r "$P"/redis-password "$P"/postgres-password "$P"/postgres-admin-password "$P"/users.acl "$P"/20-password.sql
  cleanup_docker() { "$docker" rm -f possessio-it-redis possessio-it-postgres >/dev/null 2>&1; "$docker" network rm "$net" >/dev/null 2>&1; }
  cleanup_docker
  "$docker" network create "$net" >/dev/null

  "$docker" run -d --name possessio-it-redis --network "$net" -p 127.0.0.1:16379:6379 --read-only --cap-drop ALL \
    --security-opt no-new-privileges:true -u 65532:65532 --tmpfs /data \
    -v "$M/redis.conf:/etc/redis/redis.conf:ro" -v "$P/redis:/etc/possessio/tls:ro" \
    -v "$P/redis/redis.key:/run/secrets/redis-tls-key:ro" -v "$P/users.acl:/run/secrets/redis-acl:ro" \
    --entrypoint redis-server "$(dg redis)" /etc/redis/redis.conf >/dev/null
  # O PostgreSQL exige a chave do servidor com dono e modo 0600: o harness copia para o tmpfs (em produção o Vault
  # Agent escreve com dono 70 e modo 0600).
  "$docker" run -d --name possessio-it-postgres --network "$net" -p 127.0.0.1:15432:5432 --read-only --cap-drop ALL \
    --security-opt no-new-privileges:true -u 70:70 --tmpfs /var/lib/postgresql/data:uid=70,gid=70 \
    --tmpfs /var/run/postgresql:uid=70,gid=70 --tmpfs /tmp:uid=70,gid=70 \
    -e PGDATA=/var/lib/postgresql/data/pgdata -e PGHOST=/var/run/postgresql -e POSTGRES_DB=possessio -e POSTGRES_PASSWORD_FILE=/run/secrets/admin \
    -v "$P/postgres-admin-password:/run/secrets/admin:ro" -v "$P/postgres:/etc/possessio/tls:ro" \
    -v "$M/pg_hba.conf:/etc/postgresql/pg_hba.conf:ro" \
    -v "$M/postgresql.conf:/etc/postgresql/postgresql.conf.in:ro" \
    -v "$H_ROOT/deploy/sql/gate-read-side.sql:/var/lib/postgres/initdb/01-gate-read-side.sql:ro" -v "$P/20-password.sql:/var/lib/postgres/initdb/20-password.sql:ro" \
    --entrypoint sh "$(dg postgres)" -c 'cp /etc/possessio/tls/postgres.key /tmp/server.key && chmod 600 /tmp/server.key &&
      sed "s#/run/secrets/postgres-tls-key#/tmp/server.key#" /etc/postgresql/postgresql.conf.in >/tmp/postgresql.conf &&
      exec docker-entrypoint.sh postgres -c config_file=/tmp/postgresql.conf -c hba_file=/etc/postgresql/pg_hba.conf' >/dev/null
  ok=0
  for _ in $(seq 1 40); do
    if "$docker" exec possessio-it-postgres pg_isready -h /var/run/postgresql -d possessio >/dev/null 2>&1 &&
       "$docker" logs possessio-it-postgres 2>&1 | grep -q 'ready to accept connections' &&
       [ "$("$docker" logs possessio-it-postgres 2>&1 | grep -c 'ready to accept connections')" -ge 2 ]; then ok=1; break; fi
    sleep 1
  done
  [ "$ok" = 1 ] && h_pass "PostgreSQL com TLS no ar" || h_failed "PostgreSQL com TLS no ar" "$("$docker" logs possessio-it-postgres 2>&1 | tail -5)"

  h_run "$docker" exec possessio-it-redis redis-cli --tls --cacert /etc/possessio/tls/ca.crt --cert /etc/possessio/tls/redis.crt --key /run/secrets/redis-tls-key --user health --pass x --no-auth-warning ping
  h_expect "Redis responde em TLS com certificado" 0 "PONG"
  h_run "$docker" exec possessio-it-redis redis-cli --tls --cacert /etc/possessio/tls/ca.crt --user health --pass x --no-auth-warning ping
  case "$H_OUT" in *PONG*) h_failed "Redis recusa TLS sem certificado de cliente" "$H_OUT" ;; *) h_pass "Redis recusa TLS sem certificado de cliente" ;; esac
  h_run "$docker" exec possessio-it-redis redis-cli --tls --cacert /etc/possessio/tls/ca.crt --cert /etc/possessio/tls/redis.crt --key /run/secrets/redis-tls-key --user possessio-gate --pass pw-gate set possessio:jti:probe 1 NX PX 1000
  h_expect "usuário da ACL do gate faz SET NX" 0 "OK"
  h_run "$docker" exec possessio-it-redis redis-cli -p 6379 ping
  case "$H_OUT" in *PONG*) h_failed "Redis recusa texto claro" "$H_OUT" ;; *) h_pass "Redis recusa texto claro" ;; esac

  (cd "$H_ROOT/go" && POSSESSIO_IT_TLS_DIR="$P" POSSESSIO_IT_REDIS=127.0.0.1:16379 POSSESSIO_IT_POSTGRES=127.0.0.1:15432 \
    go test -tags redisint -count=1 -race -run TestIntegrationRealRedisAndPostgresOverMutualTLS -v ./gate) >"$H_TMP/it.log" 2>&1
    H_RC=$?; H_OUT=$(tail -20 "$H_TMP/it.log")
  h_expect "gate fala com Redis (ACL) e PostgreSQL (verify-full) reais em mTLS" 0 "PASS: TestIntegrationRealRedisAndPostgresOverMutualTLS"

  # psql sem certificado de cliente: pg_hba recusa.
  h_run "$docker" run --rm --network "$net" -e PGPASSWORD=pw-pg-gate -v "$P/gate:/tls:ro" --entrypoint psql "$(dg postgres)" \
    "host=possessio-it-postgres dbname=possessio user=possessio_gate sslmode=verify-ca sslrootcert=/tls/ca.crt" -c 'select 1'
  case "$H_OUT" in *"(1 row)"*) h_failed "PostgreSQL recusa cliente sem certificado" "$H_OUT" ;; *) h_pass "PostgreSQL recusa cliente sem certificado" ;; esac

  img=possessio-hardening/gate-go:test
  # Sem -q nem >/dev/null: se a imagem não compila, o erro do go build aparece no relatório.
  h_run "$docker" build -f "$H_DIR/images/gate-go.Dockerfile" -t "$img" "$H_ROOT"
  H_OUT=$(printf '%s\n' "$H_OUT" | tail -40)
  h_expect "imagem do gate compila no builder fixado (images.lock)" 0 ""
  h_run "$docker" run --rm --read-only --cap-drop ALL -u 65532:65532 -e POSSESSIO_REDIS_URL=redis://possessio-gate@redis:6379 "$img"
  h_expect "gate de produção no contêiner recusa subir sem mTLS" 2 "não subo"
  # O lab não tem CA de aparelhos: a raiz do lab faz o papel só para validar a sintaxe (BK-EX20, BK-EX23).
  [ -f "$P/envoy/device-ca.crt" ] || { chmod u+w "$P/envoy"; cp "$P/envoy/ca.crt" "$P/envoy/device-ca.crt"; }
  # Certificado público da borda (edge.crt): no lab, o mesmo par do Envoy só para validar a sintaxe.
  [ -f "$P/envoy/edge.crt" ] || { chmod u+w "$P/envoy"; cp "$P/envoy/envoy.crt" "$P/envoy/edge.crt"; cp "$P/envoy/envoy.key" "$P/envoy/edge.key"; }
  # Camada de runtime do L7 (disk_layer em /etc/envoy/runtime/current): o Envoy vigia a pasta já na validação, e em
  # produção o instalador a cria antes de subir o Envoy; aqui, vazia e legível pelo usuário do Envoy.
  mkdir -p "$H_TMP/envoy-runtime" && chmod 0755 "$H_TMP/envoy-runtime"
  h_run "$docker" run --rm --network none -v "$M/envoy-production.yaml:/etc/envoy/envoy.yaml:ro" -v "$P/envoy:/etc/possessio/tls:ro" \
    -v "$H_TMP/envoy-runtime:/etc/envoy/runtime:ro" "$(dg envoy)" --mode validate -c /etc/envoy/envoy.yaml
  h_expect "Envoy valida a configuração de produção (TLS de borda restrito, WAF, ext_authz em mTLS)" 0 "OK"
  [ "${POSSESSIO_HARDENING_KEEP:-0}" = 1 ] || cleanup_docker
else
  echo "  (pulado) prova em Docker: POSSESSIO_HARDENING_DOCKER=1"
fi
h_done

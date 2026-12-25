#!/usr/bin/env bash
# Copyright 2026 Under Protection
# SPDX-License-Identifier: AGPL-3.0-only
#
# Mede a troca de componentes com tráfego contínuo (S-0047, BK-OP61..BK-OP68, ST-1222): sobe gate, waf, envoy e redis do Compose
# de produção em contêineres de verdade, com a borda de produção, troca cada um e conta o que cada cliente recebeu. Não
# entra na CI: precisa de root, Docker, iptables e uns dois minutos.
#
#   deploy/hardening/test/rollover.real.sh [gate] [waf] [envoy] [bad] [redis] [inplace]     (padrão: todos)
#
# O gate roda no perfil de laboratório (memória, sem KMS); o resto é o que vai para produção. inplace mede, para
# comparar, o que o up do Compose faz sem a troca lado a lado.
set -u
cd "$(dirname "$0")/../../.." || exit 1
root=$PWD
[ "$(id -u)" = 0 ] || { echo "rode como root" >&2; exit 1; }
cases=${*:-gate waf envoy bad redis inplace}
t=$(mktemp -d /tmp/rollover-real.XXXXXX)
echoimg=mendhak/http-https-echo:37@sha256:f55000d9196bd3c853d384af7315f509d21ffb85de315c26e9874033b9f83e15
export COMPOSE_PROJECT_NAME=possessio-rollover-real
export POSSESSIO_CONFIG_DIR=$t/conf POSSESSIO_DATA_DIR=$t/data POSSESSIO_PKI_DIR=$t/pki POSSESSIO_SECRETS_DIR=$t/secrets
export POSSESSIO_SECCOMP_DIR=$root/deploy/hardening/seccomp POSSESSIO_ENVOY_CONFIG=$t/conf/envoy.yaml
# Sem AppArmor na máquina do ensaio; label=disable não muda nada onde não há SELinux.
export POSSESSIO_SECOPT_DEFAULT=label=disable POSSESSIO_SECOPT_ENVOY=label=disable POSSESSIO_SECOPT_WAF=label=disable
export POSSESSIO_GATE_IMAGE=rollover-gate:1 POSSESSIO_WAF_IMAGE=rollover-waf:1
for k in COLLECTOR CONSOLE TELEMETRY; do export "POSSESSIO_${k}_IMAGE=unused"; done
dc=(docker compose)
files=(-f "$root/deploy/hardening/compose/compose.production.yaml" -f "$t/override.yaml")
edge_changed="" acl_migrated="" edge_pending=$t/pending fail=0
# shellcheck source=deploy/hardening/compose/rollover.sh
. "$root/deploy/hardening/compose/rollover.sh"
finish() {
  page_off 2>/dev/null; zd_edge_cleanup
  "${dc[@]}" "${files[@]}" down -v --timeout 1 >/dev/null 2>&1
  docker rm -f rollover-client >/dev/null 2>&1; docker network rm rollover-client >/dev/null 2>&1
  docker image rm -f rollover-gate:1 rollover-gate:2 rollover-gate:bad rollover-waf:1 rollover-waf:2 >/dev/null 2>&1
  [ -n "${KEEP:-}" ] && echo "guardado em $t" || rm -rf "$t"
}
trap finish EXIT

echo "== imagens"
mkdir -p "$t/img" "$t/conf/keys" "$t/conf/risk" "$t/data/gate-log" "$t/secrets" "$t/load"
(cd go && CGO_ENABLED=0 go build -trimpath -o "$t/img/possessio-gate" ./cmd/possessio-gate \
  && CGO_ENABLED=0 go build -tags no_fs_access -trimpath -o "$t/img/possessio-waf" ./cmd/possessio-waf) || exit 1
for v in 1 2; do for c in gate waf; do
  printf 'FROM scratch\nCOPY possessio-%s /possessio-%s\nLABEL v=%s\nUSER 65532:65532\nENTRYPOINT ["/possessio-%s"]\n' "$c" "$c" "$v" "$c" \
    | docker build -q -t "rollover-$c:$v" -f - "$t/img" >/dev/null || exit 1
done; done
printf 'FROM rollover-gate:1\nENTRYPOINT ["/possessio-gate", "check-ssf-redis", "x"]\n' | docker build -q -t rollover-gate:bad - >/dev/null || exit 1

echo "== configuração"
deploy/hardening/mtls/lab-ca.sh "$t/pki" envoy gate waf redis >/dev/null || exit 1
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout "$t/pki/envoy/edge.key" -out "$t/pki/envoy/edge.crt" \
  -days 2 -subj /CN=edge -addext subjectAltName=DNS:api.example.com 2>/dev/null
cp "$t/pki/ca.crt" "$t/pki/envoy/device-ca.crt"
cp "$t/pki/gate/gate.key" "$t/secrets/gate-tls.key"; cp "$t/pki/redis/redis.key" "$t/secrets/redis-tls.key"
printf 'user default off\nuser health on nopass -@all +ping\n' >"$t/secrets/redis-users.acl"
for s in vault-token redis-gate-password postgres-gate-password challenge-secret; do echo x >"$t/secrets/$s"; done
echo '{"mode":"monitor"}' >"$t/conf/possessio-waf.json"
sed "s/\"mode\": \"enforce\"/\"mode\": \"monitor\", \"owner\": \"ensaio\", \"setAt\": \"$(date -u +%FT%TZ)\", \"expiresAt\": \"$(date -u -d +2days +%FT%TZ)\"/" deploy/lab/possessio-gate.lab.json >"$t/conf/possessio-gate.json"
# A borda de produção; só o destino muda, para um eco sem TLS na rede public.
awk '/possessio:backends-begin/ { print; skip = 1
    print "    - name: backend\n      type: STRICT_DNS\n      connect_timeout: 1s\n      load_assignment:\n        cluster_name: backend\n        endpoints:\n          - lb_endpoints:\n              - endpoint: { address: { socket_address: { address: backend, port_value: 8080 } } }" }
  /possessio:backends-end/ { skip = 0 } !skip' deploy/hardening/mtls/envoy-production.yaml | awk '!/backends-begin/' >"$t/conf/envoy.yaml"
cat >"$t/override.yaml" <<Y
services:
  backend: { image: "$echoimg", networks: [public], environment: { DISABLE_REQUEST_LOGS: "true" } }
  gate:
    environment: { POSSESSIO_GATE_PROFILE: lab, POSSESSIO_REPLAY: memory, POSSESSIO_REGISTRY: memory, POSSESSIO_GATE_ASSERTION_KEY: generate }
  redis:
    image: redis:8-alpine
    entrypoint: ["redis-server", "/etc/redis/redis.conf"]
  waf: { logging: !override { driver: json-file } }
  envoy: { logging: !override { driver: json-file } }
Y
install -d -m 2750 -o 65532 -g 1729 "$t/data/envoy-runtime"
chown -R 65532:65532 "$t/data/gate-log" "$t/pki" "$t/secrets" "$t/conf/keys" "$t/conf/risk"; chmod 755 "$t" "$t/pki"
"${dc[@]}" "${files[@]}" up -d --no-deps backend redis gate waf envoy >"$t/up.log" 2>&1 || { cat "$t/up.log"; exit 1; }
docker network create rollover-client >/dev/null; docker run -d --name rollover-client --network rollover-client "$echoimg" >/dev/null
POSSESSIO_EDGE_WAIT=25 zd_edge_ready "$(zd_ids envoy)" || { "${dc[@]}" "${files[@]}" logs --tail 4 gate waf; exit 1; }
for _ in {1..20}; do zd_ready gate "$(zd_ids gate)" && break; sleep 1; done

host=$(hostname -I | awk '{ print $1 }')
far=$(docker inspect -f '{{.State.Pid}}' rollover-client)
# load <nome> <de fora?> <curl...>: 15 pedidos por segundo até o arquivo stop aparecer; uma linha por pedido.
load() {
  local n=$1 where=$2 in=(); shift 2
  [ "$where" = far ] && in=(nsenter -t "$far" -n)
  "${in[@]}" stdbuf -oL curl -sk --noproxy '*' --resolve "api.example.com:8443:$host" -m 10 --rate 15/s -o /dev/null \
    -w '%{time_total} %{http_code} %{errormsg}\n' "$@" "https://api.example.com:8443/v1/accounts/x[1-100000]" >"$t/load/$n" 2>/dev/null &
  pids+=($!)
}
measure() { # measure <nome> <comando...>: o comando roda no meio do tráfego
  local name=$1 rc=0 s; shift
  rm -f "$t"/load/*; pids=()
  load h2-far far --http2
  load h1-far far --http1.1
  load new-far far --http1.1 -H 'connection: close'
  load new-host near --http1.1 -H 'connection: close'
  load slow-far far --http1.1 -H 'x-set-response-delay-ms: 3000' # pedido demorado atravessa a troca
  sleep 2; s=$(date +%s)
  "$@" >"$t/$name.log" 2>&1 || rc=$?
  s=$(($(date +%s) - s)); sleep 4
  kill "${pids[@]}" 2>/dev/null; wait "${pids[@]}" 2>/dev/null
  echo "-- $name: saída $rc em ${s}s; pedidos por resposta (000 = sem resposta):"
  cat "$t"/load/* | awk 'NF > 1 { c = $2; $1 = $2 = ""; k[c $0]++; n++ } END { for (i in k) printf "     %6d  %s\n", k[i], i; printf "     %6d  total\n", n }' | sort -k2
  lost=$(cat "$t"/load/* | awk 'NF > 1 && $2 != 200' | wc -l)
  [ "$(cat "$t"/load/* | wc -l)" -ge $((s * 40)) ] || { echo "     tráfego de menos: a medida não vale"; return 99; }
  return "$rc"
}
check() { if [ "$1" = ok ]; then echo "   ok: $2"; else echo "   FALHOU: $2"; fail=1; sed 's/^/     | /' "$t/$3.log" | tail -25; fi; }

for c in $cases; do
  case "$c" in
    gate|waf)
      export "POSSESSIO_$(echo "$c" | tr a-z A-Z)_IMAGE=rollover-$c:2"
      measure "$c" zd_plan "$c" && [ "$lost" = 0 ] && [ "$(zd_ids "$c" | wc -l)" = 1 ] && ! zd_changed "$c" && r=ok || r=no
      check "$r" "$c trocado, nenhum pedido sem resposta 200, um contêiner só no fim" "$c"
      if [ "$c" = gate ]; then
        # Uma corrente só, com as linhas dos dois gates: o prev de cada linha é o hash da anterior.
        sed 's/.*"prev":"\([^"]*\)".*"hash":"\([^"]*\)".*/\1 \2/' "$t/data/gate-log/decisions.log" \
          | awk 'NR > 1 && $1 != h { bad = 1 } { h = $2 } END { print NR " linhas"; exit bad || NR < 100 }' >>"$t/gate.log" \
          && ! ls "$t"/data/gate-log/*handover* >/dev/null 2>&1 && r=ok || r=no
        check "$r" "registro de decisões: $(tail -1 "$t/gate.log"), uma corrente só" gate
      fi
      before=$(zd_ids "$c"); "${dc[@]}" "${files[@]}" up -d --no-deps "$c" >/dev/null 2>&1
      [ "$before" = "$(zd_ids "$c")" ] && r=ok || r=no; check "$r" "o up seguinte não recria o $c" "$c" ;;
    envoy)
      measure envoy zd_plan --force-recreate envoy && [ "$lost" = 0 ] && [ "$up_skip" = 1 ] && r=ok || r=no
      check "$r" "envoy trocado, nenhum pedido sem resposta 200" envoy
      ! iptables-save | grep -q possessio-edge-swap && [ -z "$(docker ps -aq --filter name=possessio-edge-next)" ] && r=ok || r=no
      check "$r" "nem regra nem contêiner sobrando" envoy ;;
    bad)
      keep=$POSSESSIO_GATE_IMAGE; export POSSESSIO_GATE_IMAGE=rollover-gate:bad; before=$(zd_ids gate)
      ! measure bad zd_plan gate && [ "$lost" = 0 ] && [ "$before" = "$(zd_ids gate)" ] && r=ok || r=no
      check "$r" "gate novo que não sobe: recusado, o antigo continuou atendendo tudo" bad
      export POSSESSIO_GATE_IMAGE=$keep ;;
    redis)
      measure redis zd_plan --force-recreate redis; r=no
      cat "$t"/load/* | awk 'NF > 1 && $2 != 200 && $2 != 503 { b = 1 } $2 == 503 { m++ } END { exit !(m && !b) }' && r=ok
      check "$r" "redis trocado: só 200 ou a página de manutenção" redis
      page_off; sleep 1; curl -sk --noproxy '*' --resolve "api.example.com:8443:$host" -o /dev/null -w '%{http_code}' https://api.example.com:8443/v1/accounts/x | grep -qx 200 && r=ok || r=no
      check "$r" "a página saiu" redis ;;
    inplace)
      measure inplace-gate "${dc[@]}" "${files[@]}" up -d --no-deps --force-recreate gate
      measure inplace-envoy "${dc[@]}" "${files[@]}" up -d --no-deps --force-recreate envoy ;;
  esac
done
exit "$fail"

#!/usr/bin/env bash
# Copyright 2026 Under Protection
# SPDX-License-Identifier: AGPL-3.0-only
#
# End to end on one machine, real binaries, no container (S-0041): a throwaway CA, the reference
# possessio-collector writing -out, one possessio-sensor (run --once, a few rounds, plus a new
# web shell between rounds) and possessio-console reading the collector file. Leaves the console
# running in the foreground at http://localhost:9440 until Ctrl-C, then stops everything.
#
#   go/console/test/local-e2e.sh            # from the repository root
#   KEEP=0 go/console/test/local-e2e.sh     # check only: start, fetch, stop (CI and quick checks)
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/../../.." && pwd)
W=$(cd "$(mktemp -d "${TMPDIR:-/tmp}/possessio-console-e2e.XXXXXX")" && pwd -P) # caminho limpo: a telemetria só aceita file: canônico
PORT=${PORT:-18443} CPORT=${CPORT:-9440} KEEP=${KEEP:-1}
pids=()
cleanup() { for p in "${pids[@]:-}"; do kill "$p" 2>/dev/null || true; done; rm -rf "$W"; }
trap cleanup EXIT INT TERM

echo "build" >&2
(cd "$ROOT/go/sensor" && CGO_ENABLED=0 go build -o "$W/bin/" ./cmd/possessio-collector ./cmd/possessio-sensor ./test/feeder)
(cd "$ROOT/go" && CGO_ENABLED=0 go build -o "$W/bin/" ./cmd/possessio-console ./cmd/possessio-telemetry ./cmd/possessio-l7 ./console/test/gatelog ./console/test/fakeidp)

echo "pki" >&2
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 1 -subj /CN=e2e-ca -keyout "$W/ca.key" -out "$W/ca.crt" 2>/dev/null
for n in srv cli possessio-console; do
  cn="e2e-$n"; [ "$n" = possessio-console ] && cn=possessio-console
  openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj "/CN=$cn" -keyout "$W/$n.key" -out "$W/$n.csr" 2>/dev/null
  printf 'subjectAltName=DNS:localhost,IP:127.0.0.1\n' > "$W/$n.ext"
  openssl x509 -req -in "$W/$n.csr" -CA "$W/ca.crt" -CAkey "$W/ca.key" -CAcreateserial -days 1 -extfile "$W/$n.ext" -out "$W/$n.crt" 2>/dev/null
done
# minimal enrollment CA (S-0042): the collector signs enrolled sensors' client certificates with it
printf 'basicConstraints=critical,CA:TRUE,pathlen:0\nkeyUsage=critical,keyCertSign\n' > "$W/enrollca.ext"
openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj /CN=e2e-enroll-ca -keyout "$W/enrollca.key" -out "$W/enrollca.csr" 2>/dev/null
openssl x509 -req -in "$W/enrollca.csr" -CA "$W/ca.crt" -CAkey "$W/ca.key" -CAcreateserial -days 1 -extfile "$W/enrollca.ext" -out "$W/enrollca.crt" 2>/dev/null
openssl pkcs8 -topk8 -nocrypt -in "$W/enrollca.key" -out "$W/enrollca.p8" 2>/dev/null
mkdir -p "$W/enroll" "$W/packages"
cp "$W/bin/possessio-sensor" "$W/packages/possessio-sensor_0.1.0-1_e2e.tar.gz"
PIN=$(openssl x509 -in "$W/srv.crt" -pubkey -noout | openssl pkey -pubin -outform der | shasum -a 256 | cut -d' ' -f1)

ID=e2e-web-01
pub=$("$W/bin/possessio-sensor" keygen --out "$W/sensor.key" | sed 's/.*: //')
printf '{"%s":"%s"}' "$ID" "$pub" > "$W/keys.json"
mkdir -p "$W/www" "$W/state" "$W/log"
echo '<?php echo "ok";' > "$W/www/index.php"
echo '10.0.0.5 - - [29/Nov/2026:18:00:00 +0000] "GET / HTTP/1.1" 200 2' > "$W/log/access.log"
cat > "$W/sensor.json" <<JSON
{"sensor_id":"$ID","state_dir":"$W/state","key_file":"$W/sensor.key",
 "collector":{"url":"https://localhost:$PORT/v1/envelopes","pin_sha256":"$PIN","client_cert":"$W/cli.crt","client_key":"$W/cli.key"},
 "roots":[{"path":"$W/www","docroot":true}],"logs":["$W/log/access.log"]}
JSON
chmod 600 "$W/sensor.key" "$W/cli.key"

echo "collector" >&2
"$W/bin/possessio-collector" -listen "127.0.0.1:$PORT" -cert "$W/srv.crt" -key "$W/srv.key" -client-ca "$W/ca.crt" \
  -keys "$W/keys.json" -heartbeat 60s -out "$W/collector.jsonl" -chain-state "$W/chains.json" \
  -enroll-dir "$W/enroll" -enroll-ca-cert "$W/enrollca.crt" -enroll-ca-key "$W/enrollca.p8" 2> "$W/collector.err" &
pids+=($!)
sleep 1

echo "sensor" >&2
if [ "$(uname -s)" = Linux ]; then # the real sensor: two rounds with a new web shell between them
  "$W/bin/possessio-sensor" run --config "$W/sensor.json" --once > "$W/sensor.out" 2>&1 || { cat "$W/sensor.out"; exit 1; }
  printf '<?php eval(base64_decode($_POST["x"]));' > "$W/www/upload.php"
  "$W/bin/possessio-sensor" run --config "$W/sensor.json" --once >> "$W/sensor.out" 2>&1 || { cat "$W/sensor.out"; exit 1; }
else # the sensor refuses macOS: the feeder seals real envelopes with the sensor's code (heartbeats, web shell, gap)
  "$W/bin/feeder" -url "https://localhost:$PORT/v1/envelopes" -pin "$PIN" -cert "$W/cli.crt" -key "$W/cli.key" \
    -sensor-key "$W/sensor.key" -id "$ID"
fi
accepted=$(grep -c '"result":"accepted"' "$W/collector.jsonl" || true)
refused=$(grep -c '"result":"refused"' "$W/collector.jsonl" || true)
echo "collector: $accepted accepted, $refused refused" >&2
[ "$accepted" -gt 0 ] && [ "$refused" -eq 0 ]
grep -q '"host":{' "$W/collector.jsonl" || { echo "no heartbeat metadata in the collector log" >&2; exit 1; }

echo "telemetry" >&2 # the SIEM screen drives its real panel API over mTLS
TPORT=$((CPORT + 1))
openssl genpkey -algorithm ed25519 -out "$W/audit-sign.pem" 2>/dev/null
head -c 32 /dev/urandom > "$W/pseudo.key"
mkdir -p "$W/tel/audit" "$W/tel/spool"
cat > "$W/telemetry.json" <<JSON
{"tenant":"e2e","host":"e2e-host","lab":true,"pseudonym_key_ref":"file:$W/pseudo.key",
 "audit":{"dir":"$W/tel/audit","id":"telemetry","key_id":"e2e-telemetry","signing_key_ref":"file:$W/audit-sign.pem","retention_days":7},
 "store":"$W/tel/siem.json","spool_dir":"$W/tel/spool",
 "panel":{"listen":"127.0.0.1:$TPORT","cert_ref":"file:$W/srv.crt","key_ref":"file:$W/srv.key","client_ca_ref":"file:$W/ca.crt","delegating_clients":["possessio-console"]},
 "inputs":{"collector":"$W/collector.jsonl"},"poll_ms":500}
JSON
"$W/bin/possessio-telemetry" run -config "$W/telemetry.json" 2> "$W/telemetry.err" &
pids+=($!)
sleep 1

echo "posture" >&2 # the layer the gate writes from the signed bundle; here written by possessio-l7 directly
mkdir -p -m 700 "$W/posture"
"$W/bin/possessio-l7" runtime -posture "${POSTURE:-normal}" -root "$W/posture"

cat > "$W/possessio-gate.json" <<JSON
{"defaultOrigin":"https://api.example.com","routes":[{"id":"login","match":"/login"},{"id":"pix","match":"/pix/**","require":"dpop+device","stepUp":["passkey"],"backend":"legacy-web"},{"id":"accounts","match":"/accounts/**","mode":"monitor","owner":"team-accounts","setAt":"2026-11-29T00:00:00Z","expiresAt":"2026-12-20T00:00:00Z"}]}
JSON

# Protected applications as the installer writes them (deploy/container/apps.sh reads the same file).
cat > "$W/apps.env" <<APPS
POSSESSIO_APPS=3
POSSESSIO_APP_1_NAME=pix
POSSESSIO_APP_1_HOST=api.example.com
POSSESSIO_APP_1_UPSTREAM=http://10.0.0.10:8080
POSSESSIO_APP_1_PREFIX=/pix
POSSESSIO_APP_1_MODE=enforce
POSSESSIO_APP_2_NAME=accounts
POSSESSIO_APP_2_HOST=accounts.example.com
POSSESSIO_APP_2_UPSTREAM=https://10.0.0.11:8443
POSSESSIO_APP_2_PREFIX=/accounts
POSSESSIO_APP_2_MODE=monitor
POSSESSIO_APP_2_OWNER=team-accounts@example.com
POSSESSIO_APP_2_SET_AT=2026-11-29T00:00:00Z
POSSESSIO_APP_2_EXPIRES=2026-12-20T00:00:00Z
POSSESSIO_APP_3_NAME=intranet
POSSESSIO_APP_3_HOST=intranet.example.com
POSSESSIO_APP_3_UPSTREAM=http://legacy-01.internal
POSSESSIO_APP_3_PREFIX=/intranet
POSSESSIO_APP_3_MODE=enforce
APPS

echo "gate and WAF logs" >&2 # written by the real gate writer; WAF lines in possessio-waf's exact format
"$W/bin/gatelog" > "$W/gate-decisions.log"
d() { date -u -v-"$1"M '+%Y/%m/%d %H:%M:%S' 2>/dev/null || date -u -d "-$1 min" '+%Y/%m/%d %H:%M:%S'; }
{
  echo "$(d 300) possessio-waf: mode=monitor rule_set=coraza-3.8.1+crs-4.25.0+possessio-1"
  echo "$(d 200) possessio-waf rule=942100 severity=critical disruptive=false tx=\"req-1\" path=\"/login\""
  echo "$(d 200) possessio-waf rule=949110 severity=unknown disruptive=false tx=\"req-1\" path=\"/login\""
  echo "$(d 120) possessio-waf: mode change monitor -> enforce"
  echo "$(d 30) possessio-waf rule=941100 severity=critical disruptive=false tx=\"req-2\" path=\"/pix/transfer\""
  echo "$(d 30) possessio-waf rule=949110 severity=unknown disruptive=true tx=\"req-2\" path=\"/pix/transfer\""
  echo "$(d 5) possessio-waf rule=932160 severity=critical disruptive=false tx=\"req-3\" path=\"/accounts\""
} > "$W/waf.log"

echo "company sign-in (test provider on loopback)" >&2
IPORT=$((CPORT + 2))
head -c 24 /dev/urandom | base64 | tr -d "/+=" > "$W/oidc.secret"; chmod 600 "$W/oidc.secret"
"$W/bin/fakeidp" -listen "127.0.0.1:$IPORT" -secret "$(cat "$W/oidc.secret")" -redirect "http://localhost:$CPORT/oidc/callback" &
pids+=($!)

echo "console" >&2
"$W/bin/possessio-console" -listen "127.0.0.1:$CPORT" -origin "http://localhost:$CPORT" -collector-log "$W/collector.jsonl" \
  -state "$W/console" -heartbeat 60s -audit-dir "$W/tel/audit" -posture-root "$W/posture" -gate-config "$W/possessio-gate.json" -apps-file "$W/apps.env" -gate-sources 10.0.0.5/32 -gate-log "$W/gate-decisions.log" -waf-log "$W/waf.log" \
  -enroll-dir "$W/enroll" -collector-url "https://localhost:$PORT" -collector-pin "$PIN" -packages-dir "$W/packages" \
  -telemetry-url "https://localhost:$TPORT" -telemetry-cert "$W/possessio-console.crt" -telemetry-key "$W/possessio-console.key" -telemetry-ca "$W/ca.crt" \
  -oidc-issuer "http://127.0.0.1:$IPORT" -oidc-client-id possessio-console -oidc-client-secret-file "$W/oidc.secret" -oidc-label "Corp (test)" 2> >(tee "$W/console.err" >&2) &
pids+=($!)
sleep 1
code=$(curl --noproxy '*' -s -o /dev/null -w '%{http_code}' "http://localhost:$CPORT/api/sensors")
[ "$code" = 401 ] || { echo "sensors without session answered $code" >&2; exit 1; }
page=$(curl --noproxy '*' -sf "http://localhost:$CPORT/")
grep -q 'Possessio Console' <<<"$page"
echo "ok: collector log read by the console, API closed without a session" >&2
if [ "$KEEP" = 1 ]; then
  echo "workdir: $W (sensor binary: $W/bin/possessio-sensor)" >&2
  echo "open the enrollment link printed above (Ctrl-C stops collector and console)" >&2
  wait "${pids[3]}"
fi

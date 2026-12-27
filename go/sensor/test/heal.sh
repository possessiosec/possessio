#!/bin/bash
# Copyright 2026 Under Protection
# SPDX-License-Identifier: AGPL-3.0-only
#
# possessio-heal on a real Linux file system (host-containment.md,
# BK-N220..N243, NT-94..NT-98): the legacy-linux binary as root in a centos:6
# container, the reference collector with -heal-dir, a web root owned by the
# web server's account. Also runs the LinuxFS unit tests there, as root.
# Every container runs with --rm; the network is removed at the end.
#   test/heal.sh            (needs docker and openssl; prints "HL <step> ok|FAIL")
set -u
cd "$(dirname "$0")/.."
W="$(mktemp -d)"
P=pheal
NET=172.30.91
IMG=centos:6
PLAT=linux/amd64
fail=0
ok() { echo "HL $1 ok"; }
bad() { echo "HL $1 FAIL ${2:-}"; fail=1; }
check() { if eval "$2"; then ok "$1"; else bad "$1" "${3:-}"; fi; }
cleanup() {
  for c in heal col; do docker rm -f "$P-$c" >/dev/null 2>&1; done
  docker network rm "$P-net" >/dev/null 2>&1
}
trap cleanup EXIT
cleanup

echo "== build"
GOTOOLCHAIN="${LEGACY_LINUX_GO:-go1.23.12}" CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -o "$W/possessio-heal" ./cmd/possessio-heal || exit 1
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -o "$W/possessio-collector" ./cmd/possessio-collector || exit 1
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go test -c -o "$W/heal.test" ./internal/heal || exit 1
go build -o "$W/signer" ./cmd/possessio-heal || exit 1

echo "== LinuxFS unit tests on a real kernel, as root"
out=$(docker run --rm --platform "$PLAT" -v "$W:/w:ro" "$IMG" /w/heal.test -test.count=1 -test.v 2>&1)
echo "$out" | grep -E '^(--- |ok|FAIL|PASS)' | sed 's/^/  /'
check linuxfs-tests "echo \"\$out\" | grep -q '^PASS' && echo \"\$out\" | grep -q 'TestLinuxNeverFollowsLinks' && ! echo \"\$out\" | grep -q -- '--- FAIL'"

echo "== keys and certificates"
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 1 -subj /CN=heal-ca -keyout "$W/ca.key" -out "$W/ca.crt" 2>/dev/null
for n in srv cli; do
  openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj "/CN=heal-$n" -keyout "$W/$n.key" -out "$W/$n.csr" 2>/dev/null
  openssl x509 -req -in "$W/$n.csr" -CA "$W/ca.crt" -CAkey "$W/ca.key" -CAcreateserial -days 1 -out "$W/$n.crt" 2>/dev/null
done
chmod 644 "$W"/*.key
PIN="$(openssl x509 -in "$W/srv.crt" -pubkey -noout | openssl pkey -pubin -outform der | shasum -a 256 | cut -d' ' -f1)"
HPUB=$("$W/signer" keygen --out "$W/heal.key" | sed 's/.*: //')
APUB=$("$W/signer" keygen --out "$W/ana.key" | sed 's/.*: //')
BPUB=$("$W/signer" keygen --out "$W/bruno.key" | sed 's/.*: //')
"$W/signer" keygen --out "$W/mallory.key" >/dev/null
chmod 644 "$W/heal.key"
printf '{"web-01-heal":"%s"}' "$HPUB" > "$W/keys.json"
mkdir -p "$W/heal-dir/web-01" "$W/heal-dir/lists"
: > "$W/collector.out"
cat > "$W/heal.json" <<JSON
{"heal_id":"web-01-heal","host":"web-01","state_dir":"/var/lib/possessio-heal","quarantine_dir":"/var/possessio-heal/quarantine",
 "key_file":"/cfg/heal.key","operators":{"ana":"$APUB","bruno":"$BPUB"},
 "roots":[{"path":"/var/www/html","mutable":["uploads"]}],"poll_seconds":10,"cycle_seconds":5,
 "collector":{"url":"https://$NET.10:8443/v1/envelopes","commands_url":"https://$NET.10:8443/v1/heal/commands",
   "lists_url":"https://$NET.10:8443/v1/heal/lists","pin_sha256":"$PIN","client_cert":"/cfg/cli.crt","client_key":"/cfg/cli.key"}}
JSON

echo "== collector and host"
docker network create --subnet "$NET.0/24" "$P-net" >/dev/null || exit 1
docker run -d --rm --platform "$PLAT" --name "$P-col" --network "$P-net" --ip "$NET.10" -v "$W:/w" "$IMG" \
  sh -c "/w/possessio-collector -listen 0.0.0.0:8443 -cert /w/srv.crt -key /w/srv.key -client-ca /w/ca.crt -keys /w/keys.json -heal-dir /w/heal-dir -heartbeat 1h >> /w/collector.out 2>/w/collector.err" >/dev/null || exit 1
docker run -d --rm --platform "$PLAT" --name "$P-heal" --network "$P-net" --ip "$NET.2" -v "$W:/cfg:ro" "$IMG" sleep 3600 >/dev/null || exit 1
hx() { docker exec "$P-heal" "$@"; }
hx sh -c 'useradd -u 48 -M -s /sbin/nologin web 2>/dev/null; mkdir -p /var/www/html/lib /var/www/html/uploads /etc/possessio-heal
  printf "<?php include \"lib/db.php\"; echo \"v1\";" > /var/www/html/index.php
  printf "<?php \$db = 1;" > /var/www/html/lib/db.php
  printf "body{}" > /var/www/html/site.css
  ln -s lib /var/www/html/current
  chown -R 48:48 /var/www/html; chmod 0640 /var/www/html/lib/db.php
  cp /cfg/possessio-heal /usr/sbin/possessio-heal; cp /cfg/heal.json /etc/possessio-heal/heal.json'

seq=0
# cmd ARGS... -> a signed heal command dropped in the queue (ana; TWO=1 adds bruno; KEY=mallory forges)
cmd() {
  seq=$((seq+1))
  "$W/signer" sign --key "$W/${KEY:-ana}.key" --key-id ana --host web-01 --seq "$seq" "$@" > "$W/c.json"
  if [ -n "${TWO:-}" ]; then "$W/signer" add-signature --key "$W/bruno.key" --key-id bruno --in "$W/c.json" > "$W/c2.json"; mv "$W/c2.json" "$W/c.json"; fi
  cp "$W/c.json" "$W/heal-dir/web-01/$(printf %04d $seq).json"
}
mark=0
setmark() { mark=$(wc -l < "$W/collector.out"); }
wait_line() {
  for _ in $(seq 1 40); do
    l=$(tail -n +$((mark+1)) "$W/collector.out" | grep -E "$1" | head -1)
    [ -n "$l" ] && { echo "$l"; return 0; }
    sleep 1
  done
  return 1
}
# The heal report of the last command: heal envelopes carry the command id; the console line has action and result.
cmdline() { wait_line "\"event\":\"heal_command\".*\"seq\":$seq[,}]|\"seq\":$seq[,}].*\"event\":\"heal_command\"|\"action\":\"$1\""; }
release() { # source reason -> manifest of the disk now, published, release notice
  sha=$(hx /usr/sbin/possessio-heal manifest --root /var/www/html --source "$1" --out /tmp/list.json)
  hx cat /tmp/list.json > "$W/heal-dir/lists/$sha.json"
  setmark; cmd --action release --list-sha256 "$sha" --source "$1" --reason "$2"
  wait_line '"heal_result":"ok".*"action":"release"|"action":"release".*"heal_result":"ok"' >/dev/null
}
plan_of() { echo "$1" | sed -n 's/.*"plan_hash":"\([0-9a-f]*\)".*/\1/p'; }

echo "== start"
docker exec -d "$P-heal" sh -c '/usr/sbin/possessio-heal run --config /etc/possessio-heal/heal.json >/var/log/heal.log 2>&1'
check started "wait_line '\"event\":\"heal_start\"' >/dev/null"
release pipeline "release 1.0"; check release "[ -n \"$sha\" ]"
L1=$sha

echo "== NT-95: a shell planted before the freeze shows in the plan and goes on apply"
hx sh -c 'printf "<?php system(\$_GET[\"c\"]);" > /var/www/html/lib/up.php; chown 48:48 /var/www/html/lib/up.php'
setmark; cmd --action simulate --list-sha256 "$L1" --posture paranoia
l=$(wait_line '"plan_hash":"[0-9a-f]{64}"'); h=$(plan_of "$l")
check nt95-in-plan "[ -n \"$h\" ]" "$l"
setmark; cmd --action simulate --list-sha256 "$L1" --posture normal
check freeze-needs-paranoia "wait_line 'not_in_paranoia' >/dev/null"
setmark; cmd --action freeze --list-sha256 "$L1" --posture paranoia --plan-hash "$h"
check frozen "wait_line '\"action\":\"freeze\".*\"frozen\":true|\"frozen\":true.*\"action\":\"freeze\"' >/dev/null"
check nt95-quarantined "! hx test -e /var/www/html/lib/up.php"

echo "== NT-94: frozen, a new shell and an altered script are healed within a cycle"
hx sh -c 'printf "<?php eval(base64_decode(\$_POST[1]));" > /var/www/html/x.php; printf "<?php system(\$_GET[1]);" > /var/www/html/index.php; chmod 0666 /var/www/html/index.php'
hx sh -c 'printf "photo" > /var/www/html/uploads/a.jpg'
sleep 7
check nt94-shell-gone "! hx test -e /var/www/html/x.php"
check nt94-script-restored "[ \"\$(hx cat /var/www/html/index.php)\" = '<?php include \"lib/db.php\"; echo \"v1\";' ]"
check nt94-mode-owner "[ \"\$(hx stat -c '%a %u' /var/www/html/index.php)\" = '644 48' ]"
check mutable-left-alone "hx test -e /var/www/html/uploads/a.jpg"
check quarantine-mode "[ \"\$(hx stat -c '%a %u' /var/possessio-heal/quarantine)\" = '700 0' ]"
check quarantine-records "[ \"\$(hx sh -c 'ls /var/possessio-heal/quarantine/*.json | wc -l')\" -ge 3 ]"
check acted-reported "wait_line '\"alarm\":\"heal_acted\"' >/dev/null"

echo "== NT-96: a link to /etc/passwd is quarantined as a link"
hx ln -s /etc/passwd /var/www/html/lib/pw
hx sh -c 'rm -f /var/www/html/current; ln -s /etc /var/www/html/current'
sleep 7
check nt96-link-gone "! hx test -L /var/www/html/lib/pw"
check nt96-link-restored "[ \"\$(hx readlink /var/www/html/current)\" = lib ]"
check nt96-passwd-intact "hx grep -q '^root:' /etc/passwd"
check nt96-quarantined-as-link "[ \"\$(hx sh -c 'find /var/possessio-heal/quarantine -maxdepth 1 -type l | wc -l')\" -ge 2 ]"

echo "== NT-97: a deploy without the notice is undone; with it, applied"
hx sh -c 'printf "<?php echo \"v2\";" > /var/www/html/index.php'
sleep 7
check nt97-without-notice-undone "hx grep -q v1 /var/www/html/index.php"
hx sh -c 'printf "<?php echo \"v2\";" > /var/www/html/index.php; chown 48:48 /var/www/html/index.php'
release pipeline "release 2.0"; L2=$sha
setmark; cmd --action simulate --list-sha256 "$L2" --posture paranoia; h=$(plan_of "$(wait_line '"plan_hash":"[0-9a-f]{64}"')")
setmark; cmd --action freeze --list-sha256 "$L2" --posture paranoia --plan-hash "$h"; wait_line '"action":"freeze"' >/dev/null
sleep 7
check nt97-with-notice-kept "hx grep -q v2 /var/www/html/index.php"

echo "== NT-98: forged, expired and replayed commands"
setmark; KEY=mallory; cmd --action thaw --reason x; unset KEY
check nt98-forged "wait_line 'bad_signature' >/dev/null"
setmark; cmd --action thaw --reason x --ttl 1s; sleep 1
check nt98-expired "wait_line '\"reason\":\"expired\"|validity|expired' >/dev/null"
seq=$((seq+1)); cp "$W/heal-dir/web-01/$(printf %04d $((seq-2))).json" "$W/heal-dir/web-01/$(printf %04d $seq).json"
setmark; TWO=1; cmd --action thaw --reason "incident closed"; unset TWO
cp "$W/c.json" "$W/heal-dir/web-01/9999.json"
check nt98-thaw-two "wait_line '\"action\":\"thaw\".*\"heal_result\":\"ok\"|\"heal_result\":\"ok\".*\"action\":\"thaw\"' >/dev/null"
check thawed "hx grep -q '\"frozen\":false' /var/lib/possessio-heal/state.json"

echo "== BK-N240 and BK-N242: thaw with one signature refused; local thaw"
setmark; cmd --action simulate --list-sha256 "$L2" --posture paranoia; h=$(plan_of "$(wait_line '"plan_hash":"[0-9a-f]{64}"')")
setmark; cmd --action freeze --list-sha256 "$L2" --posture paranoia --plan-hash "$h"; wait_line '"action":"freeze"' >/dev/null
setmark; cmd --action thaw --reason x
check thaw-one-refused "wait_line 'not_enough_signatures' >/dev/null"
hx /usr/sbin/possessio-heal thaw --config /etc/possessio-heal/heal.json >/dev/null
check local-thaw-reported "wait_line '\"alarm\":\"heal_thawed_locally\"' >/dev/null"
hx sh -c 'printf "<?php echo 1;" > /var/www/html/after-thaw.php'
sleep 7
check thawed-no-healing "hx test -e /var/www/html/after-thaw.php"
check no-envelope-refused "[ ! -s '$W/collector.err' ] || ! grep -qi 'refus' '$W/collector.err'"

echo "== result: $([ $fail = 0 ] && echo green || echo FAILED) (work dir $W)"
exit $fail

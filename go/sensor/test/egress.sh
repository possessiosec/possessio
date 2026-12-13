#!/bin/bash
# Copyright 2026 Under Protection
# SPDX-License-Identifier: AGPL-3.0-only
#
# Egress capability of possessio-fence on a real iptables (host-containment.md,
# BK-N210..N219, NT-90..NT-93), in the mould of NT-40: the legacy-linux fence
# binary in a centos:6 container with NET_ADMIN, iptables 1.4.7 from the
# Oracle Linux 6 repository (same RHEL 6 source), the reference collector with
# -fence-dir, a laboratory resolver, an internal network (172.30.90.0/24) and
# an "internet" one (198.51.100.0/24, TEST-NET-2, outside the internal ranges).
# Every container runs with --rm; the networks are removed at the end.
#   test/egress.sh            (needs docker and openssl; prints "EG <step> ok|FAIL")
set -u
cd "$(dirname "$0")/.."
W="$(mktemp -d)"
P=pegress
LAN=172.30.90 WAN=198.51.100
IMG=centos:6
PLAT=linux/amd64
fail=0
ok() { echo "EG $1 ok"; }
bad() { echo "EG $1 FAIL ${2:-}"; fail=1; }
check() { if eval "$2"; then ok "$1"; else bad "$1" "${3:-}"; fi; }

cleanup() {
  for c in fence col dns db lat api api2 evil cli; do docker rm -f "$P-$c" >/dev/null 2>&1; done
  docker network rm "$P-lan" "$P-wan" >/dev/null 2>&1
}
trap cleanup EXIT
cleanup

echo "== build"
GOTOOLCHAIN="${LEGACY_LINUX_GO:-go1.23.12}" CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -o "$W/possessio-fence" ./cmd/possessio-fence || exit 1
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -o "$W/possessio-collector" ./cmd/possessio-collector || exit 1
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -o "$W/dnsstub" ./test/dnsstub || exit 1
go build -o "$W/signer" ./cmd/possessio-fence || exit 1

echo "== keys and certificates"
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 1 -subj /CN=egress-ca -keyout "$W/ca.key" -out "$W/ca.crt" 2>/dev/null
for n in srv cli; do
  openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj "/CN=egress-$n" -keyout "$W/$n.key" -out "$W/$n.csr" 2>/dev/null
  openssl x509 -req -in "$W/$n.csr" -CA "$W/ca.crt" -CAkey "$W/ca.key" -CAcreateserial -days 1 -out "$W/$n.crt" 2>/dev/null
done
chmod 644 "$W"/*.key
PIN="$(openssl x509 -in "$W/srv.crt" -pubkey -noout | openssl pkey -pubin -outform der | shasum -a 256 | cut -d' ' -f1)"
FPUB=$("$W/signer" keygen --out "$W/fence.key" | sed 's/.*: //')
APUB=$("$W/signer" keygen --out "$W/ana.key" | sed 's/.*: //')
BPUB=$("$W/signer" keygen --out "$W/bruno.key" | sed 's/.*: //')
chmod 644 "$W/fence.key"
printf '{"web-01-fence":"%s"}' "$FPUB" > "$W/keys.json"
mkdir -p "$W/fence-dir/web-01"
: > "$W/collector.out"
cat > "$W/fence.json" <<JSON
{"fence_id":"web-01-fence","host":"web-01","state_dir":"/var/lib/possessio-fence","key_file":"/cfg/fence.key",
 "ports":[8080],"operators":{"ana":"$APUB","bruno":"$BPUB"},"required_apply":1,"confirm_window_seconds":60,
 "backend":"iptables","no_ipv6":true,"poll_seconds":10,"paths":{"iptables":"/sbin/iptables"},
 "collector":{"url":"https://$LAN.10:8443/v1/envelopes","commands_url":"https://$LAN.10:8443/v1/fence/commands",
   "pin_sha256":"$PIN","client_cert":"/cfg/cli.crt","client_key":"/cfg/cli.key"},
 "egress":{"enabled":true,"resolvers":["$LAN.53"]}}
JSON
echo "relay.example.com $WAN.25 60" > "$W/answers.txt"
cat > "$W/normal.json" <<JSON
{"posture":"normal","dests":[{"addr":"$LAN.20","port":5432,"proto":"tcp","state":"established"},
 {"name":"relay.example.com","port":587,"proto":"tcp","state":"learned"}]}
JSON
sed 's/"normal"/"paranoia"/' "$W/normal.json" > "$W/paranoia.json"
sed 's/"normal"/"normal","reason":"incident closed"/' "$W/normal.json" > "$W/back.json"
cat > "$W/nx.json" <<JSON
{"posture":"normal","dests":[{"name":"nx.example.com","port":5432,"proto":"tcp","state":"established"}]}
JSON

echo "== networks and peers"
docker network create --subnet "$LAN.0/24" "$P-lan" >/dev/null || exit 1
docker network create --subnet "$WAN.0/24" "$P-wan" >/dev/null || exit 1
listener() { # name net ip port
  docker run -d --rm --platform "$PLAT" --name "$P-$1" --network "$P-$2" --ip "$3" "$IMG" python -c "
import socket,threading
s=socket.socket(); s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1); s.bind(('0.0.0.0',$4)); s.listen(50)
def h(c):
  try:
    while c.recv(100): pass
  except Exception: pass
while True:
  c,_=s.accept(); t=threading.Thread(target=h,args=(c,)); t.daemon=True; t.start()
" >/dev/null || exit 1
}
docker run -d --rm --platform "$PLAT" --name "$P-col" --network "$P-lan" --ip "$LAN.10" -v "$W:/w" "$IMG" \
  sh -c "/w/possessio-collector -listen 0.0.0.0:8443 -cert /w/srv.crt -key /w/srv.key -client-ca /w/ca.crt -keys /w/keys.json -fence-dir /w/fence-dir -heartbeat 1h >> /w/collector.out 2>/w/collector.err" >/dev/null || exit 1
docker run -d --rm --platform "$PLAT" --name "$P-dns" --network "$P-lan" --ip "$LAN.53" -v "$W:/w:ro" "$IMG" /w/dnsstub -answers /w/answers.txt >/dev/null || exit 1
listener db lan "$LAN.20" 5432
listener lat lan "$LAN.30" 9999
listener api wan "$WAN.25" 587
listener api2 wan "$WAN.26" 587
listener evil wan "$WAN.66" 4444

echo "== iptables 1.4.7 from the Oracle Linux 6 repository (signature checked, files mounted read-only)"
RPM=iptables-1.4.7-19.0.1.el6.x86_64.rpm
curl -fsS --max-time 60 -o "$W/$RPM" "https://yum.oracle.com/repo/OracleLinux/OL6/latest/x86_64/getPackage/$RPM" || exit 1
curl -fsS --max-time 30 -o "$W/ol6.key" https://yum.oracle.com/RPM-GPG-KEY-oracle-ol6 || exit 1
docker run --rm --platform "$PLAT" --tmpfs /tmp -v "$W:/w" "$IMG" sh -c "rpm --dbpath /tmp/db --initdb && rpm --dbpath /tmp/db --import /w/ol6.key &&
  rpm --dbpath /tmp/db -K /w/$RPM | grep -q 'pgp.*OK' && mkdir -p /w/ipt && cd /w/ipt && rpm2cpio /w/$RPM | cpio -idm 2>/dev/null" || { echo "EG rpm-signature FAIL"; exit 1; }
ok rpm-signature
I=$W/ipt
# The image's disk is not touched: binaries, libraries and state live on mounts and tmpfs.
docker run -d --rm --platform "$PLAT" --name "$P-fence" --cap-add NET_ADMIN --cap-add NET_RAW --network "$P-lan" --ip "$LAN.2" \
  -v "$W:/cfg:ro" -v "$I/sbin/iptables-multi-1.4.7:/sbin/iptables:ro" -v "$I/lib64/xtables:/lib64/xtables:ro" \
  -v "$I/lib64/libxtables.so.4.0.0-1.4.7:/lib64/libxtables.so.4:ro" -v "$I/lib64/libip4tc.so.0.0.0-1.4.7:/lib64/libip4tc.so.0:ro" \
  -v "$I/lib64/libip6tc.so.0.0.0-1.4.7:/lib64/libip6tc.so.0:ro" -v "$I/lib64/libiptc.so.0.0.0-1.4.7:/lib64/libiptc.so.0:ro" \
  --tmpfs /var/lib/possessio-fence --tmpfs /tmp --tmpfs /var/log "$IMG" sleep 3600 >/dev/null || exit 1
docker network connect --ip "$WAN.2" "$P-wan" "$P-fence" || exit 1
fx() { docker exec "$P-fence" "$@"; }
check iptables-version "fx /sbin/iptables --version | grep -q 'v1.4.7'" "$(fx /sbin/iptables --version 2>&1)"
docker exec -d "$P-fence" python -c "
import socket,threading
s=socket.socket(); s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1); s.bind(('0.0.0.0',8080)); s.listen(50)
def h(c):
  try: c.sendall(b'hello\n'); c.recv(10)
  except Exception: pass
  c.close()
while True:
  c,_=s.accept(); threading.Thread(target=h,args=(c,)).start()
"
docker exec -d "$P-fence" sh -c '/cfg/possessio-fence run --config /cfg/fence.json >/var/log/fence.log 2>&1'

# reach IP PORT -> ok | refused | timeout
reach() {
  out=$(fx timeout 4 bash -c "exec 3<>/dev/tcp/$1/$2" 2>&1); rc=$?
  if [ $rc -eq 0 ]; then echo ok; elif [ $rc -eq 124 ]; then echo timeout; elif echo "$out" | grep -q refused; then echo refused; else echo "other:$out"; fi
}
seq=0
# cmd ACTION POLICY [PLAN] [SECOND-SIGNER] -> drops a signed command into the queue
cmd() {
  seq=$((seq+1))
  a=(sign --key "$W/ana.key" --key-id ana --host web-01 --seq "$seq" --action "$1")
  if [ "$2" = remove ]; then a+=(--egress); else a+=(--egress-file "$W/$2.json"); fi
  [ -n "${3:-}" ] && a+=(--plan-hash "$3")
  "$W/signer" "${a[@]}" > "$W/c.json"
  if [ -n "${4:-}" ]; then "$W/signer" add-signature --key "$W/bruno.key" --key-id bruno --in "$W/c.json" > "$W/c2.json"; mv "$W/c2.json" "$W/c.json"; fi
  cp "$W/c.json" "$W/fence-dir/web-01/$(printf %04d $seq).json"
}
# wait_line PATTERN -> the first collector line after the mark that matches, within 40 s
mark=0
wait_line() {
  for _ in $(seq 1 40); do
    l=$(tail -n +$((mark+1)) "$W/collector.out" | grep -E "$1" | head -1)
    [ -n "$l" ] && { echo "$l"; return 0; }
    sleep 1
  done
  return 1
}
setmark() { mark=$(wc -l < "$W/collector.out"); }
cmdline() { wait_line "\"command_seq\":$seq[,}]"; }
planhash() { echo "$1" | sed -n 's/.*"plan_hash":"\([0-9a-f]*\)".*/\1/p'; }

echo "== start"
check policy-reported "wait_line '\"event\":\"policy\"' >/dev/null" "no policy event"
check before-db "[ \"\$(reach $LAN.20 5432)\" = ok ]"
check before-evil "[ \"\$(reach $WAN.66 4444)\" = ok ]"
# A connection the host keeps open to the attacker before any rule (cut on apply).
docker exec -d "$P-fence" bash -c "exec 3<>/dev/tcp/$WAN.66/4444; while echo x >&3 2>/dev/null; do sleep 1; done; echo cut > /tmp/beacon.done"
sleep 12 # one fence cycle samples it

echo "== NT-90: simulate shows what would be blocked, by executable; apply"
setmark; cmd simulate normal
l=$(cmdline); h=$(planhash "$l")
check sim-plan "[ -n \"$h\" ]" "$l"
check sim-would-block-beacon "echo '$l' | grep -q '\"dst\":\"$WAN.66\",\"port\":4444'" "$l"
check sim-executable "echo '$l' | grep -q '\"exes\":\[\"/'" "$l" # /bin/bash on a host; /run/rosetta/rosetta under Apple's emulation
setmark; cmd apply normal "$h"
l=$(cmdline)
check apply-ok "echo '$l' | grep -q '\"fence_result\":\"ok\"'" "$l"
check chain-in-output "fx /sbin/iptables -S OUTPUT | grep -q -- '-j POSSESSIO-FENCE-EGRESS *\$'"
check db-established "[ \"\$(reach $LAN.20 5432)\" = ok ]"
check api-by-name "[ \"\$(reach $WAN.25 587)\" = ok ]"
check new-internal-allowed-normal "[ \"\$(reach $LAN.30 9999)\" = ok ]"
check internet-unseen-blocked "[ \"\$(reach $WAN.66 4444)\" = refused ]"
check metadata-blocked "[ \"\$(reach 169.254.169.254 80)\" = refused ]"
check control-plane-kept "fx timeout 4 bash -c 'exec 3<>/dev/tcp/$LAN.10/8443'"
sleep 3
check beacon-cut "fx test -f /tmp/beacon.done"
check inbound-replies-pass "docker run --rm --platform $PLAT --network $P-lan --ip $LAN.40 $IMG timeout 4 bash -c 'exec 3<>/dev/tcp/$LAN.2/8080; read -t 3 l <&3; [ \"\$l\" = hello ]'"
fx python -c "import socket; s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); s.sendto(b'x'*20,('$WAN.66',53))" 2>/dev/null
check foreign-dns-dropped "[ \"\$(fx /sbin/iptables -L POSSESSIO-FENCE-EGRESS-D -n -v -x 2>/dev/null | awk 'NR==3{print \$1}')\" -ge 1 ]"
check block-logged "[ \"\$(fx /sbin/iptables -L POSSESSIO-FENCE-EGRESS-B -n -v -x 2>/dev/null | awk 'NR==3{print \$1}')\" -ge 1 ]"
check newint-logged "[ \"\$(fx /sbin/iptables -L POSSESSIO-FENCE-EGRESS-I -n -v -x 2>/dev/null | awk 'NR==3{print \$1}')\" -ge 1 ]"
check meta-logged "[ \"\$(fx /sbin/iptables -L POSSESSIO-FENCE-EGRESS-M -n -v -x 2>/dev/null | awk 'NR==3{print \$1}')\" -ge 1 ]"
setmark; cmd confirm normal; check confirm "cmdline | grep -q '\"fence_result\":\"ok\"'"

echo "== NT-91: an established destination that would be blocked refuses apply"
setmark; cmd simulate nx; l=$(cmdline); h=$(planhash "$l")
check nt91-plan-says-so "echo '$l' | grep -q 'established_blocked'" "$l"
setmark; cmd apply nx "$h"
check nt91-apply-refused "cmdline | grep -q 'established_destination_blocked'"
check nt91-normal-kept "[ \"\$(reach $WAN.25 587)\" = ok ]"

echo "== NT-92: paranoia"
setmark; cmd simulate paranoia; h=$(planhash "$(cmdline)")
setmark; cmd apply paranoia "$h"; check para-apply-one-signature "cmdline | grep -q '\"fence_result\":\"ok\"'"
setmark; cmd confirm paranoia; cmdline >/dev/null
check para-db-established "[ \"\$(reach $LAN.20 5432)\" = ok ]"
check para-learned-blocked "[ \"\$(reach $WAN.25 587)\" = refused ]"
check para-lateral-blocked "[ \"\$(reach $LAN.30 9999)\" = refused ]"

echo "== BK-N218: leaving paranoia takes two signatures and a reason"
setmark; cmd simulate back; h=$(planhash "$(cmdline)")
setmark; cmd apply back "$h"; check loosen-one-refused "cmdline | grep -q 'not_enough_signatures'"
setmark; cmd simulate back; h=$(planhash "$(cmdline)")
setmark; cmd apply back "$h" two; check loosen-two-ok "cmdline | grep -q '\"fence_result\":\"ok\"'"
setmark; cmd confirm back; cmdline >/dev/null
check back-to-normal "[ \"\$(reach $LAN.30 9999)\" = ok ]"

echo "== drift"
setmark; fx /sbin/iptables -D OUTPUT -j POSSESSIO-FENCE-EGRESS
check drift-reapplied "wait_line '\"alarm\":\"fence_drift\".*\"capability\":\"egress\"|\"capability\":\"egress\".*\"alarm\":\"fence_drift\"' >/dev/null"
check drift-blocks-again "[ \"\$(reach $WAN.66 4444)\" = refused ]"

echo "== NT-93: the allowed name moves"
echo "relay.example.com $WAN.26 60" > "$W/answers.txt"
moved=no
for _ in $(seq 1 15); do [ "$(reach $WAN.26 587)" = ok ] && { moved=yes; break; }; sleep 6; done
check nt93-new-address "[ $moved = yes ]"
check nt93-old-address-blocked "[ \"\$(reach $WAN.25 587)\" = refused ]"

echo "== rollback without confirm (60 s window)"
setmark; cmd simulate paranoia; h=$(planhash "$(cmdline)")
setmark; cmd apply paranoia "$h"; cmdline >/dev/null
check provisional-paranoia "[ \"\$(reach $LAN.30 9999)\" = refused ]"
rb=no
for _ in $(seq 1 20); do grep -q '"alarm":"fence_rolled_back".*not_confirmed\|not_confirmed.*"alarm":"fence_rolled_back"' "$W/collector.out" && { rb=yes; break; }; sleep 5; done
check rolled-back "[ $rb = yes ]"
check back-to-confirmed-normal "[ \"\$(reach $LAN.30 9999)\" = ok ] && [ \"\$(reach $WAN.66 4444)\" = refused ]"

echo "== clear while running"
fx /cfg/possessio-fence clear --config /cfg/fence.json >/dev/null
sleep 12
check cleared "! fx /sbin/iptables -S OUTPUT | grep -q POSSESSIO-FENCE-EGRESS"
check clear-not-reapplied "[ \"\$(reach $WAN.66 4444)\" = ok ]"
check clear-reported "grep -q '\"alarm\":\"fence_cleared\"' '$W/collector.out'"
check no-envelope-refused "[ ! -s '$W/collector.err' ] || ! grep -qi 'refus' '$W/collector.err'"

echo "== result: $([ $fail = 0 ] && echo green || echo FAILED) (work dir $W)"
exit $fail

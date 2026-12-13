#!/bin/sh
# Copyright 2026 Under Protection
# SPDX-License-Identifier: AGPL-3.0-only
#
# NT-44 and NT-45 (BK-N16, BK-N18). Needs docker, openssl and dist/ from
# build.sh; arm platforms need qemu-user registered in binfmt_misc
# (docker run --privileged tonistiigi/binfmt --install arm64,arm).
#   test/distros.sh [DIST] [MATRIX]
set -eu
cd "$(dirname "$0")/.."
DIST="$(cd "${1:-dist}" && pwd)"
MATRIX="${2:-test/distros.txt}"
W="$(mktemp -d)"
VERSION="$(ls "$DIST/bin" | sed -n 's/^possessio-collector-\(.*\)-linux-amd64$/\1/p')"
PORT="${PORT:-18445}"
GW="$(docker network inspect bridge -f '{{(index .IPAM.Config 0).Gateway}}')"

# A throwaway CA, collector and client certificate.
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 1 -subj /CN=nt44-ca -keyout "$W/ca.key" -out "$W/ca.crt" 2>/dev/null
for n in srv cli; do
  openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj "/CN=nt44-$n" -keyout "$W/$n.key" -out "$W/$n.csr" 2>/dev/null
  openssl x509 -req -in "$W/$n.csr" -CA "$W/ca.crt" -CAkey "$W/ca.key" -CAcreateserial -days 1 -out "$W/$n.crt" 2>/dev/null
done
chmod 644 "$W"/*.key
PIN="$(openssl x509 -in "$W/srv.crt" -pubkey -noout | openssl pkey -pubin -outform der | sha256sum | cut -d' ' -f1)"
SENSOR_BIN="$DIST/bin/possessio-sensor-$VERSION-modern-linux-amd64"

printf '{' > "$W/keys.json"; sep=""
i=0
grep -v '^#' "$MATRIX" | while read -r image platform fmt tier; do
  [ -n "$image" ] || continue
  i=$((i+1)); id="nt44-$i"
  mkdir -p "$W/$id"
  pub=$("$SENSOR_BIN" keygen --out "$W/$id/sensor.key" | sed 's/.*: //')
  printf '%s"%s":"%s"' "$sep" "$id" "$pub" >> "$W/keys.json"; sep=","
  cp "$W/cli.crt" "$W/cli.key" "$W/$id/"
  cat > "$W/$id/sensor.json" <<JSON
{"sensor_id":"$id","state_dir":"/var/lib/possessio-sensor","key_file":"/etc/possessio-sensor/sensor.key",
 "collector":{"url":"https://$GW:$PORT/v1/envelopes","pin_sha256":"$PIN","client_cert":"/etc/possessio-sensor/cli.crt","client_key":"/etc/possessio-sensor/cli.key"},
 "roots":[{"path":"/var/www/html","docroot":true}],"logs":["/var/log/web/access.log"],
 "bypass":{"ports":[80],"gate_sources":["10.0.0.5/32"]}}
JSON
  echo "$id $image $platform $fmt $tier" >> "$W/plan.txt"
done
printf '}' >> "$W/keys.json"

"$DIST/bin/possessio-collector-$VERSION-linux-amd64" -listen "0.0.0.0:$PORT" -cert "$W/srv.crt" -key "$W/srv.key" \
  -client-ca "$W/ca.crt" -keys "$W/keys.json" -heartbeat 1h > "$W/collector.out" 2> "$W/collector.err" &
CPID=$!
trap 'kill $CPID 2>/dev/null || true' EXIT
sleep 1

pkgname() { # component fmt platform tier
  case $3 in linux/amd64) a=amd64 d=amd64 r=x86_64 k=x86_64 ;; linux/386) a=386 d=i386 r=i686 k=x86 ;;
    linux/arm64) a=arm64 d=arm64 r=aarch64 k=aarch64 ;; linux/arm/v7) a=armv7 d=armhf r=armv7hl k=armv7 ;; esac
  case $2:$4 in
    rpm:legacy-linux) echo "$1-$VERSION-1.el6.$r.rpm" ;;
    rpm:*) echo "$1-$VERSION-1.$r.rpm" ;;
    deb:*) echo "${1}_$VERSION-1_$d.deb" ;;
    apk:*) echo "$1-$VERSION-r1.$k.apk" ;;
    tar:*) echo "$1-$VERSION-$4-linux-$a.tar.gz" ;;
  esac
}

fail=0
while read -r id image platform fmt tier; do
  s=$(pkgname possessio-sensor "$fmt" "$platform" "$tier"); f=$(pkgname possessio-fence "$fmt" "$platform" "$tier")
  if ! docker pull -q --platform "$platform" "$image" >/dev/null 2>&1; then
    echo "== $id $image $platform: image unavailable"; fail=1; continue
  fi
  out=$(docker run --rm --platform "$platform" -v "$DIST/packages:/p:ro" -v "$W/$id:/cfg:ro" -v "$PWD/test/inside.sh:/inside.sh:ro" \
    "$image" /bin/sh /inside.sh "$fmt" "$s" "$f" "$tier" 2>&1)
  sleep 1
  shipped=$(grep -c "\"sensor\":\"$id\"" "$W/collector.out" || true)
  status=ok
  echo "$out" | grep -q 'FAIL' && status=FAIL
  [ "$tier" = modern ] && [ "$shipped" -lt 3 ] && status=FAIL
  [ "$status" = ok ] || fail=1
  echo "== $id $image $platform $fmt $tier: $status (envelopes accepted: $shipped)"
  echo "$out" | grep -v ' ok$' | sed 's/^/  /'
done < "$W/plan.txt"

# NT-45: the binaries run in an empty file system: no libc, no shell, nothing.
for a in amd64 386 arm64 armv7; do
  case $a in amd64) p=linux/amd64 ;; 386) p=linux/386 ;; arm64) p=linux/arm64 ;; armv7) p=linux/arm/v7 ;; esac
  mkdir -p "$W/scratch-$a/www"
  cp "$DIST/bin/possessio-sensor-$VERSION-modern-linux-$a" "$W/scratch-$a/possessio-sensor"
  cp "$DIST/bin/possessio-fence-$VERSION-modern-linux-$a" "$W/scratch-$a/possessio-fence"
  echo '<?php echo 1;' > "$W/scratch-$a/www/index.php"
  img="possessio-nt45-$a"
  tar -C "$W/scratch-$a" -c . | docker import --platform "$p" - "$img" >/dev/null
  if docker run --rm --platform "$p" "$img" /possessio-sensor scan /www >/dev/null 2>&1 &&
     docker run --rm --platform "$p" "$img" /possessio-fence version >/dev/null 2>&1; then
    echo "== NT-45 empty file system $a: ok"
  else
    echo "== NT-45 empty file system $a: FAIL"; fail=1
  fi
  docker rmi -f "$img" >/dev/null 2>&1 || true
done
grep -c '"result":"refused"' "$W/collector.out" | sed 's/^/collector refusals: /'
exit $fail

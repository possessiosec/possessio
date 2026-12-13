#!/bin/sh
# Copyright 2026 Under Protection
# SPDX-License-Identifier: AGPL-3.0-only
#
# One-command install of the Possessio sensor on a legacy server (BK-N17, BK-N18). POSIX sh, curl or wget,
# sha256sum (coreutils or BusyBox) and the native package tool; no Python, no Perl, no cosign needed on the host.
#
#   curl -fsSL https://github.com/possessiosec/possessio/releases/latest/download/possessio-sensor-install.sh | sudo sh
#   ... | sudo sh -s -- --with-fence --config /root/sensor.json --start
#   ... | sudo sh -s -- --collector https://10.0.0.5:9443 --pin <hex> --code <code> --id web-01 --start
#        (the line the console shows on its enrollment screen: installs, enrolls, waits for your approval, starts)
#
# It detects the CPU (amd64, 386, arm64, armv7), the kernel tier (modern from Linux 3.2, legacy-linux on 2.6.32)
# and the package format (deb, rpm, apk, or tar.gz anywhere else), downloads the matching packages of THIS release
# and checks each one twice before installing: against possessio-sensor-SHA256SUMS signed with the Possessio release
# key pinned below (verified with openssl, ECDSA P-256), and against the SHA-256 written into this script by the
# release pipeline. The pinned key is in the repository (go/sensor/keys/) and at https://possessiosec.com/keys/; it
# never comes from the release itself. Without openssl the install stops unless --hash-only is given.
# The script itself is also signed (possessio-sensor-install.sh.sigstore.json, cosign keyless, release workflow).
#
# Options:
#   --with-fence         also install possessio-fence (optional, privileged firewall helper)
#   --component NAME     sensor (default), fence, tracer or heal; repeatable
#   --config FILE        copy FILE to /etc/possessio-sensor/sensor.json (mode 0640, group possessio-sensor)
#   --start              enable and start the sensor (needs a config)
#   --from DIR           use packages already in DIR (isolated networks); hashes are still checked
#   --base-url URL       download from URL instead of the release (mirror); HTTPS only
#   --hash-only          host without openssl: skip the signature, keep the embedded hashes (see INSTALL.md)
#   --pubkey FILE        trust FILE instead of the pinned key (only for builds you signed yourself)
#   --collector URL      enroll with the collector at URL (https://host:9443), with --pin, --code and --id
#   --pin HEX            SHA-256 of the collector's public key (shown by the console)
#   --code CODE          single-use enrollment code from the console (valid 30 minutes)
#   --id ID              this server's name in the console (letters, digits, . _ -)
#   --root DIR           web root to watch (repeatable; default: /var/www/html or /var/www if present)
#   --log FILE           access log to read (repeatable; default: the usual nginx, Apache and httpd logs present)
#   --wait DURATION      how long to wait for the approval in the console (default 15m)
#   --dry-run            print what would happen, change nothing
set -eu
PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:$PATH
export PATH

# Filled in by the release pipeline (.github/workflows/release.yml). Empty: an unreleased copy.
VERSION="@@VERSION@@"
REPO="@@REPO@@"
SUMS_EMBEDDED='
@@SUMS@@
'
# Possessio release signing key (ECDSA P-256). Fingerprint: SHA-256 of this PEM block, printed on every run.
PUBKEY='@@PUBKEY@@'

comps="" fence=0 config="" start=0 from="" base="" pubkey_file="" hash_only=0 dry=0
collector="" pin="" code="" sid="" roots="" logs="" wait=15m
while [ $# -gt 0 ]; do
  case "$1" in
    --with-fence) fence=1 ;;
    --component) comps="$comps ${2:-}"; shift ;;
    --config) config=${2:-}; shift ;;
    --start) start=1 ;;
    --from) from=${2:-}; shift ;;
    --base-url) base=${2:-}; shift ;;
    --hash-only) hash_only=1 ;;
    --pubkey) pubkey_file=${2:-}; shift ;;
    --collector) collector=${2:-}; shift ;;
    --pin) pin=${2:-}; shift ;;
    --code) code=${2:-}; shift ;;
    --id) sid=${2:-}; shift ;;
    --root) roots="$roots ${2:-}"; shift ;;
    --log) logs="$logs ${2:-}"; shift ;;
    --wait) wait=${2:-}; shift ;;
    --dry-run) dry=1 ;;
    -h|--help) sed -n '5,37p' "$0" 2>/dev/null | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) echo "possessio-sensor-install: unknown option $1" >&2; exit 2 ;;
  esac
  shift
done
say() { printf '%s\n' "possessio-sensor-install: $*"; }
die() { printf '%s\n' "possessio-sensor-install: $*" >&2; exit 1; }
run() { if [ "$dry" = 1 ]; then say "would run: $*"; else "$@"; fi; }

[ -n "$comps" ] || comps=sensor
# Enrollment (agent-enrollment.md): all four or none, checked before anything is downloaded.
enrolling=0
if [ -n "$collector$pin$code$sid" ]; then
  [ -n "$collector" ] && [ -n "$pin" ] && [ -n "$code" ] && [ -n "$sid" ] || die "--collector, --pin, --code and --id go together"
  [ -z "$config" ] || die "--config and enrollment are exclusive: enrollment writes the configuration"
  case "$collector" in https://*) ;; *) die "--collector must be https://host:port" ;; esac
  printf '%s' "${collector#https://}" | grep -Eq '^[]A-Za-z0-9.:[-]+$' || die "--collector must be https://host:port, nothing after the port"
  printf '%s' "$pin" | grep -Eq '^[0-9a-fA-F]{64}$' || die "--pin must be 64 hex characters"
  printf '%s' "$code" | grep -Eq '^[A-Z2-7]{4}(-[A-Z2-7]{4}){4}-[A-Z2-7]{2,8}$' || die "--code is not a console enrollment code"
  printf '%s' "$sid" | grep -Eq '^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$' || die "--id: letters, digits, . _ - (up to 64)"
  printf '%s' "$wait" | grep -Eq '^[0-9]+[smh]$' || die "--wait: a duration such as 15m"
  for x in $roots $logs; do
    case "$x" in /*) ;; *) die "--root and --log take absolute paths: $x" ;; esac
    printf '%s' "$x" | grep -Eq '^[A-Za-z0-9/._+@-]+$' || die "unsupported characters in path $x"
  done
  enrolling=1
fi
[ "$fence" = 1 ] && comps="$comps fence"
for c in $comps; do case "$c" in sensor|fence|tracer|heal) ;; *) die "unknown component $c" ;; esac; done
[ "$(uname -s)" = Linux ] || die "Linux only here; Windows binaries are in the release (possessio-sensor-*-windows-amd64.exe)"
[ "$dry" = 1 ] || [ "$(id -u)" = 0 ] || die "run as root (sudo)"
command -v sha256sum >/dev/null 2>&1 || die "sha256sum is missing (coreutils or BusyBox)"

# --- CPU and kernel tier (same rule as the sensor's own tier check, internal/tier)
case "$(uname -m)" in
  x86_64|amd64) arch=amd64 ;;
  i386|i486|i586|i686) arch=386 ;;
  aarch64|arm64) arch=arm64 ;;
  armv7l|armv7|armv8l) arch=armv7 ;;
  *) die "CPU $(uname -m) is not supported (amd64, 386, arm64, armv7)" ;;
esac
krel=$(uname -r)
kmaj=$(printf '%s' "$krel" | cut -d. -f1 | tr -cd 0-9); kmin=$(printf '%s' "$krel" | cut -d. -f2 | tr -cd 0-9)
kpat=$(printf '%s' "$krel" | cut -d. -f3 | sed 's/[^0-9].*//')
kmaj=${kmaj:-0} kmin=${kmin:-0} kpat=${kpat:-0}
if [ "$kmaj" -gt 3 ] || { [ "$kmaj" -eq 3 ] && [ "$kmin" -ge 2 ]; }; then tier=modern
elif [ "$kmaj" -eq 2 ] && [ "$kmin" -eq 6 ] && [ "$kpat" -ge 32 ]; then tier=legacy-linux
else die "kernel $krel is older than 2.6.32: not supported"; fi
[ "$tier" = modern ] || [ "$arch" = amd64 ] || [ "$arch" = 386 ] || die "kernel $krel on $arch: legacy builds exist only for amd64 and 386"

# --- package format
fmt=tar
if [ "$tier" = modern ]; then
  if [ -f /etc/alpine-release ] && command -v apk >/dev/null 2>&1; then fmt=apk
  elif [ -f /etc/debian_version ] && command -v dpkg >/dev/null 2>&1; then fmt=deb
  elif command -v rpm >/dev/null 2>&1 && { [ -f /etc/redhat-release ] || [ -f /etc/system-release ] || [ -f /etc/SuSE-release ] \
       || grep -qiE '^ID(_LIKE)?=.*(rhel|fedora|centos|suse|amzn)' /etc/os-release 2>/dev/null; }; then fmt=rpm
  fi
else
  # Kernel 2.6.32: EL6 and its rebuilds get the el6 rpm, anything else the tarball.
  if command -v rpm >/dev/null 2>&1 && grep -qE 'release 6' /etc/redhat-release 2>/dev/null; then fmt=rpm; fi
fi

# --- package names (cmd/possessio-pkg)
case "$arch" in amd64) deb=amd64 rpm=x86_64 apk=x86_64 ;; 386) deb=i386 rpm=i686 apk=x86 ;;
  arm64) deb=arm64 rpm=aarch64 apk=aarch64 ;; armv7) deb=armhf rpm=armv7hl apk=armv7 ;; esac
v=$VERSION; r=1
case "$v$PUBKEY" in *@@*|"") die "this copy was not produced by a release (render-installer.sh); download it from the release page" ;; esac
name_of() { # name_of <component>
  case "$fmt-$tier" in
    deb-modern) echo "possessio-$1_${v}-${r}_$deb.deb" ;;
    rpm-modern) echo "possessio-$1-$v-$r.$rpm.rpm" ;;
    apk-modern) echo "possessio-$1-$v-r$r.$apk.apk" ;;
    rpm-legacy-linux) echo "possessio-$1-$v-$r.el6.$rpm.rpm" ;;
    *) echo "possessio-$1-$v-$tier-linux-$arch.tar.gz" ;;
  esac
}
say "host: $arch, kernel $krel ($tier), format $fmt, release $v"

# --- trusted hashes
tmp=$(mktemp -d "${TMPDIR:-/tmp}/possessio-sensor.XXXXXX")
trap 'rm -rf "$tmp"' EXIT INT TERM
printf '%s\n' "$SUMS_EMBEDDED" | grep -E '^[0-9a-f]{64}  ' >"$tmp/EMB" || true
[ -s "$tmp/EMB" ] || die "no trusted hashes in this script"
if [ -n "$pubkey_file" ]; then cp "$pubkey_file" "$tmp/key.pem"; else printf '%s\n' "$PUBKEY" >"$tmp/key.pem"; fi
say "release key fingerprint: $(sha256sum "$tmp/key.pem" | cut -d' ' -f1) (compare with https://possessiosec.com/keys/ and go/sensor/keys/)"

[ -n "$base" ] || base="https://github.com/$REPO/releases/download/v$v"
base=${base%/}
fetch() { # fetch <url> <file>
  case "$1" in https://*) ;; *) die "HTTPS only: $1" ;; esac
  if command -v curl >/dev/null 2>&1; then curl -fsSL --retry 3 -o "$2" "$1"
  elif command -v wget >/dev/null 2>&1; then wget -q -O "$2" "$1"
  else die "curl or wget is needed (or use --from DIR)"; fi
}

# --- signed package list: verify the release key's signature before trusting any hash in it
S=possessio-sensor-SHA256SUMS
if [ -n "$from" ]; then
  { cp "$from/$S" "$tmp/SUMS" && cp "$from/$S.sig" "$tmp/SUMS.sig"; } || die "$S and $S.sig must be in $from"
else
  { fetch "$base/$S" "$tmp/SUMS" && fetch "$base/$S.sig" "$tmp/SUMS.sig"; } || die "download failed: $base/$S(.sig)"
fi
if command -v openssl >/dev/null 2>&1; then
  if openssl dgst -sha256 -verify "$tmp/key.pem" -signature "$tmp/SUMS.sig" "$tmp/SUMS" >/dev/null 2>&1; then
    say "package list signature verified with the pinned release key"
  else die "SIGNATURE CHECK FAILED for $S: nothing was installed"; fi
elif [ "$hash_only" = 1 ]; then
  say "WARNING: no openssl here; the signature was NOT checked, only the hashes embedded in this script (--hash-only)"
  cp "$tmp/EMB" "$tmp/SUMS"
else
  die "openssl is needed to check the release signature. Install it, or verify on another machine and use --from (INSTALL.md), or accept --hash-only"
fi

hash_in() { awk -v n="$1" '{p=$2; sub(/^.*\//, "", p); if (p == n) {print $1; exit}}' "$2"; }
files=""
for c in $comps; do
  n=$(name_of "$c"); f="$tmp/$n"
  want=$(hash_in "$n" "$tmp/SUMS"); emb=$(hash_in "$n" "$tmp/EMB")
  [ -n "$want" ] && [ -n "$emb" ] || die "no trusted hash for $n (component, CPU or format not in this release)"
  [ "$want" = "$emb" ] || die "the signed list and this script disagree on $n: nothing was installed"
  if [ -n "$from" ]; then cp "$from/$n" "$f" || die "$n not found in $from"
  else say "downloading $n"; fetch "$base/$n" "$f" || die "download failed: $base/$n"; fi
  got=$(sha256sum "$f" | cut -d' ' -f1)
  [ "$got" = "$want" ] || die "SHA-256 MISMATCH for $n: nothing was installed"
  say "verified $n"
  files="$files $f"
done

# --- install with the native tool
# shellcheck disable=SC2086
case "$fmt" in
  deb) run dpkg -i $files ;;
  rpm) run rpm -U --replacepkgs $files ;;
  apk) run apk add --allow-untrusted --no-network $files ;;  # unsigned apk: the hash above is the check
  tar)
    for f in $files; do run tar -xzf "$f" -C /; done
    for c in $comps; do run sh "/usr/share/possessio-$c/postinstall.sh"; done ;;
esac

# --- enrollment: keys made here as the sensor's account, request sent, the console's approval awaited
if [ "$enrolling" = 1 ]; then
  [ -n "$roots" ] || for x in /var/www/html /var/www /srv/www/htdocs /usr/share/nginx/html; do [ -d "$x" ] && { roots=$x; break; }; done
  [ -n "$logs" ] || for x in /var/log/nginx/access.log /var/log/apache2/access.log /var/log/httpd/access_log /var/log/apache2/access_log; do
    [ -f "$x" ] && logs="$logs $x"; done
  say "enrolling as $sid with $collector; approve it in the console when the fingerprint below appears (waiting up to $wait)"
  enr="/usr/bin/possessio-sensor enroll --collector $collector --pin $pin --code $code --id $sid --wait $wait"
  if [ "$dry" = 1 ]; then say "would run as possessio-sensor: $enr"
  else
    # su with an explicit shell: the account's own shell is nologin. Paths are the enroll defaults, owned by the account.
    su -s /bin/sh possessio-sensor -c "$enr" || die "enrollment did not finish: run the console's command again (a new code if it expired)"
  fi
  for x in $roots $logs; do
    [ "$dry" = 1 ] || su -s /bin/sh possessio-sensor -c "test -r $x" 2>/dev/null \
      || say "WARNING: the possessio-sensor account cannot read $x (give it read access, e.g. its group: usermod -aG adm possessio-sensor)"
  done
  # Paths were checked above (no quote, backslash or space), so they go into JSON as they are.
  rj="" lj=""
  for x in $roots; do rj="$rj${rj:+,}{\"path\":\"$x\",\"docroot\":true}"; done
  for x in $logs; do lj="$lj${lj:+,}\"$x\""; done
  D=/var/lib/possessio-sensor
  cfgtmp="$tmp/sensor.json"
  cat >"$cfgtmp" <<JSON
{
  "sensor_id": "$sid",
  "state_dir": "$D",
  "key_file": "$D/sensor.key",
  "collector": {
    "url": "${collector%/}/v1/envelopes",
    "pin_sha256": "$(printf '%s' "$pin" | tr 'A-F' 'a-f')",
    "client_cert": "$D/client.crt",
    "client_key": "$D/client.key",
    "renew": true
  },
  "roots": [$rj],
  "logs": [$lj]
}
JSON
  [ -f /etc/possessio-sensor/sensor.json ] && run cp /etc/possessio-sensor/sensor.json /etc/possessio-sensor/sensor.json.before-enroll
  config=$cfgtmp
  say "configuration: roots${roots:- none} ; logs${logs:- none} (edit /etc/possessio-sensor/sensor.json to change)"
fi

if [ -n "$config" ]; then
  [ -f "$config" ] || [ "$dry" = 1 ] || die "config $config not found"
  run mkdir -p /etc/possessio-sensor
  run cp "$config" /etc/possessio-sensor/sensor.json
  run chmod 0640 /etc/possessio-sensor/sensor.json
  run chgrp possessio-sensor /etc/possessio-sensor/sensor.json 2>/dev/null || true
fi
if [ "$start" = 1 ]; then
  [ -f /etc/possessio-sensor/sensor.json ] || [ "$dry" = 1 ] || die "--start needs /etc/possessio-sensor/sensor.json (use --config)"
  if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then run systemctl enable --now possessio-sensor
  elif command -v rc-service >/dev/null 2>&1; then run rc-update add possessio-sensor default; run rc-service possessio-sensor start
  elif [ -x /etc/init.d/possessio-sensor ]; then
    if command -v chkconfig >/dev/null 2>&1; then run chkconfig possessio-sensor on
    elif command -v update-rc.d >/dev/null 2>&1; then run update-rc.d possessio-sensor defaults; fi
    run /etc/init.d/possessio-sensor start
  else say "no service manager found: start /usr/bin/possessio-sensor run --config /etc/possessio-sensor/sensor.json yourself"; fi
fi
if [ "$enrolling" = 1 ]; then
  if [ "$start" = 1 ]; then say "done: $sid is enrolled and the sensor is running; it shows up in the console within a minute"
  else say "done: $sid is enrolled. Start the sensor with --start next time, or: systemctl enable --now possessio-sensor"; fi
  exit 0
fi
say "done. Write /etc/possessio-sensor/sensor.json (template: /etc/possessio-sensor/sensor.json.example), then check one cycle: possessio-sensor run --config /etc/possessio-sensor/sensor.json --once"

#!/bin/sh
# Copyright 2026 Under Protection
# SPDX-License-Identifier: AGPL-3.0-only
# Runs after the package is installed. POSIX sh and the base system only
# (BK-N16): it creates the unprivileged user and the state directory and
# starts nothing; the operator writes /etc/possessio-sensor/sensor.json first.
# The state directory is not a package entry: apk and rpm would reset its
# owner to root on install or upgrade, and the sensor could not write it.
set -e
U=possessio-sensor
D=/var/lib/possessio-sensor
# Minimal images (Amazon Linux and Fedora containers) have neither useradd
# nor adduser: then the system user is appended to the account files, which
# every distribution reads, with a free id below 1000.
add_to_files() {
  id_=999
  while [ "$id_" -gt 100 ]; do
    if ! grep -q "^[^:]*:[^:]*:$id_:" /etc/passwd && ! grep -q "^[^:]*:[^:]*:$id_:" /etc/group; then
      break
    fi
    id_=$((id_ - 1))
  done
  grep -q "^$U:" /etc/group || echo "$U:x:$id_:" >> /etc/group
  echo "$U:x:$id_:$id_:Possessio sensor:$D:/sbin/nologin" >> /etc/passwd
  if [ -f /etc/shadow ]; then echo "$U:!!:$(($(date +%s) / 86400))::::::" >> /etc/shadow; fi
  if [ -f /etc/gshadow ]; then grep -q "^$U:" /etc/gshadow || echo "$U:!::" >> /etc/gshadow; fi
}
if ! id "$U" >/dev/null 2>&1; then
  if command -v useradd >/dev/null 2>&1; then
    useradd -r -M -d "$D" -s /sbin/nologin "$U" 2>/dev/null || useradd -r -d "$D" -s /bin/false "$U"
  elif command -v adduser >/dev/null 2>&1; then
    # BusyBox: a bare system has no "nogroup", so the user gets its own group.
    addgroup -S "$U" 2>/dev/null || true
    adduser -S -D -H -h "$D" -s /sbin/nologin -G "$U" "$U" 2>/dev/null || add_to_files
  else
    add_to_files
  fi
fi
mkdir -p "$D"
chown "$U" "$D" 2>/dev/null || true
chmod 0700 "$D"
exit 0

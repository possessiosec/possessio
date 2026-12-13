#!/bin/sh
# Copyright 2026 Under Protection
# SPDX-License-Identifier: AGPL-3.0-only
# Runs inside one clean container of the NT-44 matrix. Installs with the
# distribution's own package tool, runs as the unprivileged user, ships one
# cycle to the collector, removes. Prints "NT44 <step> ok|FAIL".
FMT=$1 SENSOR=$2 FENCE=$3 TIER=$4
# Run as the unprivileged user with whatever the image has: su, or
# coreutils chroot --userspec on images without su (Fedora, Amazon Linux).
asuser() {
  if command -v su >/dev/null 2>&1; then su -s /bin/sh possessio-sensor -c "$1"
  else chroot --userspec=possessio-sensor:possessio-sensor / /bin/sh -c "$1"; fi
}
step() { if "$@" >/tmp/step.out 2>&1; then echo "NT44 $S ok"; else echo "NT44 $S FAIL"; sed 's/^/    /' /tmp/step.out | head -8; fi; }
S=install
case $FMT in
  deb) step dpkg -i /p/$SENSOR /p/$FENCE ;;
  rpm) step rpm -i /p/$SENSOR /p/$FENCE ;;
  apk) step apk add --allow-untrusted --no-network /p/$SENSOR /p/$FENCE ;;
  tar) step sh -c "tar -xzf /p/$SENSOR -C / && tar -xzf /p/$FENCE -C / && /usr/share/possessio-sensor/postinstall.sh && /usr/share/possessio-fence/postinstall.sh" ;;
esac
S=user; step id possessio-sensor
S=user-unprivileged; step sh -c '[ "$(id -u possessio-sensor)" != 0 ]'
S=state-dir; step sh -c '[ "$(stat -c %a /var/lib/possessio-sensor 2>/dev/null || stat -c %a /var/lib/possessio-sensor)" = 700 ]'
S=sensor-version; step /usr/bin/possessio-sensor version
S=fence-version; step /usr/sbin/possessio-fence version
mkdir -p /var/www/html /var/log/web
echo '<?php echo 1;' > /var/www/html/index.php
echo '10.0.0.5 - - [29/Nov/2026:01:00:00 +0000] "GET / HTTP/1.1" 200 1' > /var/log/web/access.log
chmod 644 /var/log/web/access.log
S=scan; step asuser '/usr/bin/possessio-sensor scan /var/www/html'
cp /cfg/sensor.json /cfg/sensor.key /cfg/cli.crt /cfg/cli.key /etc/possessio-sensor/
chown possessio-sensor /etc/possessio-sensor/sensor.key /etc/possessio-sensor/cli.key
chmod 600 /etc/possessio-sensor/sensor.key /etc/possessio-sensor/cli.key
if [ "$TIER" = modern ]; then
  S=run-once; step asuser '/usr/bin/possessio-sensor run --config /etc/possessio-sensor/sensor.json --once'
else
  # The container kernel is not 2.6.32, so the legacy binary must refuse (BK-N12).
  S=legacy-refuses; step sh -c '/usr/bin/possessio-sensor run --config /etc/possessio-sensor/sensor.json --once 2>&1 | grep -q tier_mismatch'
fi
S=remove
case $FMT in
  deb) step dpkg -r possessio-sensor possessio-fence ;;
  rpm) step rpm -e possessio-sensor possessio-fence ;;
  apk) step apk del --no-network possessio-sensor possessio-fence ;;
  tar) step true ;;
esac
[ "$FMT" = tar ] || { S=removed; step sh -c '! test -e /usr/bin/possessio-sensor && ! test -e /usr/sbin/possessio-fence'; }

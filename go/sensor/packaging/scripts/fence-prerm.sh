#!/bin/sh
# Copyright 2026 Under Protection
# SPDX-License-Identifier: AGPL-3.0-only
# Runs before removal (not on upgrade): stops the fence and removes its
# firewall rules, because nothing would roll them back afterwards (BK-N122).
case "$PKGFMT:$1" in
  deb:remove|rpm:0|apk:*|tar:*)
    if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
      systemctl stop possessio-fence >/dev/null 2>&1 || true
    elif [ -x /etc/init.d/possessio-fence ]; then
      /etc/init.d/possessio-fence stop >/dev/null 2>&1 || true
    fi
    if [ -f /etc/possessio-fence/fence.json ]; then
      /usr/sbin/possessio-fence clear --config /etc/possessio-fence/fence.json >/dev/null 2>&1 || true
    fi ;;
esac
exit 0

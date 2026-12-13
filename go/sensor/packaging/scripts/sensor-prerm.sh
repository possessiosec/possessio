#!/bin/sh
# Copyright 2026 Under Protection
# SPDX-License-Identifier: AGPL-3.0-only
# Runs before removal (not on upgrade): stops the sensor. State is kept.
case "$PKGFMT:$1" in
  deb:remove|rpm:0|apk:*|tar:*)
    if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
      systemctl stop possessio-sensor >/dev/null 2>&1 || true
    elif [ -x /etc/init.d/possessio-sensor ]; then
      /etc/init.d/possessio-sensor stop >/dev/null 2>&1 || true
    fi ;;
esac
exit 0

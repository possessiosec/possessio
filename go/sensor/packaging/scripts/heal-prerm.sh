#!/bin/sh
# Copyright 2026 Under Protection
# SPDX-License-Identifier: AGPL-3.0-only
# Runs before removal (not on upgrade): stops the healer. The quarantine and
# the state stay: quarantine is evidence and is never emptied (BK-N235).
case "$PKGFMT:$1" in
  deb:remove|rpm:0|apk:*|tar:*)
    if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
      systemctl stop possessio-heal >/dev/null 2>&1 || true
    elif [ -x /etc/init.d/possessio-heal ]; then
      /etc/init.d/possessio-heal stop >/dev/null 2>&1 || true
    fi ;;
esac
exit 0

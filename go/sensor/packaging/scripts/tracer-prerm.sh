#!/bin/sh
# Copyright 2026 Under Protection
# SPDX-License-Identifier: AGPL-3.0-only
# Runs before removal (not on upgrade): stops the tracer. The learning
# profile and the audit rules stay until "possessio-tracer learn-stop": a
# package removal never changes the confinement of the application.
case "$PKGFMT:$1" in
  deb:remove|rpm:0|apk:*|tar:*)
    if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
      systemctl stop possessio-tracer >/dev/null 2>&1 || true
    elif [ -x /etc/init.d/possessio-tracer ]; then
      /etc/init.d/possessio-tracer stop >/dev/null 2>&1 || true
    fi ;;
esac
exit 0

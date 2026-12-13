#!/bin/sh
# Copyright 2026 Under Protection
# SPDX-License-Identifier: AGPL-3.0-only
# possessio-heal is optional and privileged (host-containment.md): the
# package only creates its root-only state directory and starts nothing.
# The quarantine is created by the daemon on the web root's file system.
set -e
mkdir -p /var/lib/possessio-heal
chmod 0700 /var/lib/possessio-heal
exit 0

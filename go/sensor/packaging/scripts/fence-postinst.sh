#!/bin/sh
# Copyright 2026 Under Protection
# SPDX-License-Identifier: AGPL-3.0-only
# possessio-fence is optional and privileged (fence.md, BK-N110): the
# package only creates its root-only state directory and starts nothing.
set -e
mkdir -p /var/lib/possessio-fence
chmod 0700 /var/lib/possessio-fence
exit 0

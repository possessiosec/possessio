#!/bin/sh
# Copyright 2026 Under Protection
# SPDX-License-Identifier: AGPL-3.0-only
# possessio-tracer is optional and privileged (sensor-learn.md): the package
# creates its root-only state directory and starts nothing. Learning starts
# only when an administrator runs "possessio-tracer learn-start".
set -e
mkdir -p /var/lib/possessio-tracer
chmod 0700 /var/lib/possessio-tracer
exit 0

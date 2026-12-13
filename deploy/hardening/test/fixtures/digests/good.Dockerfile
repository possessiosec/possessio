# Copyright 2026 Under Protection
# SPDX-License-Identifier: AGPL-3.0-only
ARG BUILDER=cgr.dev/chainguard/go:latest@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
ARG BASE=cgr.dev/chainguard/static:latest@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
FROM --platform=$BUILDPLATFORM ${BUILDER} AS build
RUN true
FROM build AS test
FROM scratch AS empty
FROM ${BASE}
COPY --from=build /x /x

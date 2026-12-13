// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only
package dev.possessio.server.contract;

/** Um validador novo por caso: o estado (cache de replay) vale entre os passos do mesmo caso. */
@FunctionalInterface
public interface ValidatorSession {
  Outcome validate(StepRequest request);
}

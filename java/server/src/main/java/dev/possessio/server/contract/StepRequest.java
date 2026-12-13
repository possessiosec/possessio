// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only
package dev.possessio.server.contract;

import java.util.List;

/** Uma requisição de um caso do validador; {@code accessToken} e {@code expectedJkt} podem ser nulos. */
public record StepRequest(List<String> dpop, String method, String htu, String accessToken, String expectedJkt) {
  public StepRequest {
    dpop = List.copyOf(dpop);
  }
}

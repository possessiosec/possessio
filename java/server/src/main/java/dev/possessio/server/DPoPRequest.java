// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only
package dev.possessio.server;

import java.util.List;
import java.util.Objects;

/**
 * O que o validador precisa da requisição.
 *
 * @param dpopHeaders todos os valores do cabeçalho DPoP recebidos (para detectar duplicatas)
 * @param method método HTTP
 * @param htu URL pública da chamada (ver {@link PublicHtu})
 * @param accessToken token de {@code Authorization: DPoP}, ou {@code null} no token endpoint
 * @param expectedJkt {@code cnf.jkt} do token, ou {@code null} se não houver
 */
public record DPoPRequest(List<String> dpopHeaders, String method, String htu, String accessToken, String expectedJkt) {
  public DPoPRequest {
    dpopHeaders = List.copyOf(Objects.requireNonNull(dpopHeaders, "dpopHeaders"));
    Objects.requireNonNull(method, "method");
    Objects.requireNonNull(htu, "htu");
  }
}

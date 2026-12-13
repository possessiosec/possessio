// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only
package dev.possessio.guard;

import java.io.IOException;
import java.io.InputStream;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;

/** Contratos e requisições de exemplo usados pelos testes (só example.com e dados sintéticos). */
final class Fixtures {
  private Fixtures() {}

  static byte[] resource(String name) {
    try (InputStream in = Fixtures.class.getResourceAsStream("/" + name)) {
      if (in == null) throw new IllegalStateException("recurso ausente: " + name);
      return in.readAllBytes();
    } catch (IOException e) {
      throw new UncheckedIOException(e);
    }
  }

  static String text(String name) { return new String(resource(name), StandardCharsets.UTF_8); }

  /** Contrato "orders" com o modo trocado (enforce, monitor, off). */
  static ContractSet orders(String mode) {
    String json = text("orders.guard.json").replace("\"mode\": \"enforce\"", "\"mode\": \"" + mode + "\"");
    return ContractCompiler.compile(json.getBytes(StandardCharsets.UTF_8));
  }

  static ContractSet orders() { return orders("enforce"); }

  static ContractSet ordersPartial() {
    String json = text("orders.guard.json").replace("\"contract_set\": \"complete\"", "\"contract_set\": \"partial\"");
    return ContractCompiler.compile(json.getBytes(StandardCharsets.UTF_8));
  }

  static GuardRequest postOrder(String body) {
    return GuardRequest.builder("POST", "/orders").header("Content-Type", "application/json").body(body).build();
  }

  static final String VALID_ORDER =
      "{\"sku\":\"ABC-1234\",\"quantity\":2,\"note\":null,\"buyer_cpf\":\"52998224725\","
          + "\"delivery\":\"2026-12-01\",\"tags\":[\"gift\"]}";
}

// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only
package dev.possessio.guard;

/**
 * Uma violação: motivo tipado da resposta, status HTTP, tipo e caminho do campo. Nunca guarda o valor
 * (BK-G14, BK-G92).
 *
 * @param reason {@code contract_violation}, {@code ambiguous_input}, {@code unknown_route}, ...
 * @param status 400, 404, 405, 413, 415 ou 503
 * @param type tipo da violação ({@code additional_field}, {@code range}, {@code duplicate_key}, ...)
 * @param path ponteiro JSON ({@code /a/0/b}), {@code query:nome}, {@code path:nome}, {@code query}, {@code path},
 *     {@code header:nome} ou vazio
 */
public record Violation(String reason, int status, String type, String path) {
  static Violation contract(String type, String path) { return new Violation("contract_violation", 400, type, path); }

  static Violation ambiguous(String type, String path) { return new Violation("ambiguous_input", 400, type, path); }
}

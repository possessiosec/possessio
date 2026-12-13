// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only
package dev.possessio.guard;

/** Entrada que dois parsers poderiam ler de jeitos diferentes; recusada, nunca normalizada (BK-G20). */
public final class AmbiguousInputException extends RuntimeException {
  private static final long serialVersionUID = 1L;
  private final String type;
  private final String path;

  public AmbiguousInputException(String type, String path) {
    super(type + (path.isEmpty() ? "" : " em " + path));
    this.type = type;
    this.path = path;
  }

  /** Tipo da ambiguidade, por exemplo {@code duplicate_key} ou {@code encoded_slash}. */
  public String type() { return type; }

  /** Onde: ponteiro JSON, {@code query:nome}, {@code path} ou {@code header:nome}; nunca o valor. */
  public String path() { return path; }
}

// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only
package dev.possessio.server;

/** Nenhuma chave do JWKS com esse kid e algoritmo, mesmo depois da nova busca permitida. */
public final class UnknownKeyException extends Exception {
  private static final long serialVersionUID = 1L;

  public UnknownKeyException(String kid) { super("chave desconhecida: " + kid); }
}

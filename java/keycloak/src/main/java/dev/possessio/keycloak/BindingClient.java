// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only
package dev.possessio.keycloak;

/** Pergunta ao gate se a chave DPoP do {@code /token} pertence a um aparelho ativo do usuário (BK-I20, BK-I24). */
public interface BindingClient {
  /** Resposta do gate. */
  enum Status { REGISTERED, UNREGISTERED, REVOKED, MISMATCH }

  /** @param deviceId aparelho, quando o gate informa */
  record Result(Status status, String deviceId) {}

  /** Gate fora do ar, lento ou com resposta inválida: o token é recusado (BK-I50). */
  final class UnavailableException extends Exception {
    private static final long serialVersionUID = 1L;

    public UnavailableException(String message) { super(message, null, false, false); }
  }

  /** @param x5tS256 hash do certificado vindo da asserção da borda, ou {@code null} (BK-I22) */
  Result check(String subject, String jkt, String clientId, String x5tS256) throws UnavailableException;
}

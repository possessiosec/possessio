// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only
package dev.possessio.server;

import java.util.Arrays;
import java.util.regex.Pattern;

/**
 * Chave HMAC do nonce sem estado, com identificador que vai dentro do nonce.
 *
 * @param kid 1 a 16 caracteres [A-Za-z0-9_-], sem ponto
 * @param secret ao menos 32 bytes aleatórios, iguais em todos os nós
 */
public record NonceKey(String kid, byte[] secret) {
  private static final Pattern KID = Pattern.compile("^[A-Za-z0-9_-]{1,16}$");

  public NonceKey {
    if (kid == null || !KID.matcher(kid).matches()) throw new IllegalArgumentException("kid inválido");
    if (secret == null || secret.length < 32) throw new IllegalArgumentException("segredo precisa de 32 bytes ou mais");
    secret = secret.clone();
  }

  @Override
  public byte[] secret() { return secret.clone(); }

  @Override
  public boolean equals(Object o) { return o instanceof NonceKey k && k.kid.equals(kid) && Arrays.equals(k.secret, secret); }

  @Override
  public int hashCode() { return kid.hashCode(); }

  @Override
  public String toString() { return "NonceKey[" + kid + "]"; }
}

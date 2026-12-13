// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only
package dev.possessio.server.attest;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.regex.Pattern;

/** BK-B8 e BK-B15: o servidor recalcula o {@code clientDataHash}; nunca o aceita do cliente. */
public final class AttestationBinding {
  private static final String PREFIX = "possessio-attest-v1";
  private static final Pattern B64U = Pattern.compile("[A-Za-z0-9_-]+");

  private AttestationBinding() {}

  /**
   * SHA-256 de {@code "possessio-attest-v1.<challenge>.<jkt>.<spki>"}.
   *
   * @param spkiS256 base64url(SHA-256(SPKI)) da chave mTLS da sessão, ou {@code null}/{@code "-"} sem mTLS
   * @throws IllegalArgumentException se alguma entrada não for base64url não vazio
   */
  public static byte[] clientDataHash(String challenge, String jkt, String spkiS256) {
    String spki = spkiS256 == null ? "-" : spkiS256;
    if (!isB64u(challenge) || !isB64u(jkt) || !("-".equals(spki) || isB64u(spki))) {
      throw new IllegalArgumentException("entradas da atestação devem ser base64url");
    }
    return sha256((PREFIX + "." + challenge + "." + jkt + "." + spki).getBytes(StandardCharsets.US_ASCII));
  }

  static boolean isB64u(String s) { return s != null && B64U.matcher(s).matches(); }

  static byte[] sha256(byte[]... parts) {
    try {
      MessageDigest md = MessageDigest.getInstance("SHA-256");
      for (byte[] p : parts) md.update(p);
      return md.digest();
    } catch (NoSuchAlgorithmException e) {
      throw new IllegalStateException(e);
    }
  }
}

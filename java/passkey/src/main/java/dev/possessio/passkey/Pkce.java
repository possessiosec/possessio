// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only
package dev.possessio.passkey;

import java.nio.charset.StandardCharsets;

/** PKCE S256 (RFC 7636) nos formatos do §2.1; {@code plain} não existe aqui. */
public final class Pkce {
  private Pkce() {}

  /** 43 a 128 caracteres de {@code A-Z a-z 0-9 - . _ ~}. */
  public static boolean isValidVerifier(String v) {
    if (v == null || v.length() < 43 || v.length() > 128) return false;
    for (int i = 0; i < v.length(); i++) {
      char c = v.charAt(i);
      boolean ok = (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')
          || c == '-' || c == '.' || c == '_' || c == '~';
      if (!ok) return false;
    }
    return true;
  }

  /** base64url(SHA-256(ASCII(verifier))). */
  public static String challengeS256(String verifier) {
    if (!isValidVerifier(verifier)) throw new IllegalArgumentException("code_verifier fora do formato");
    return Text.B64U.encodeToString(Text.sha256(verifier.getBytes(StandardCharsets.US_ASCII)));
  }

  /** Confere o verifier do pedido de token com o challenge guardado, em tempo constante. */
  public static boolean verify(String verifier, String storedChallenge) {
    if (!isValidVerifier(verifier) || storedChallenge == null) return false;
    return Text.constantTimeEquals(challengeS256(verifier), storedChallenge);
  }
}

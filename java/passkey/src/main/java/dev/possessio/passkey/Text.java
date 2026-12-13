// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only
package dev.possessio.passkey;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.Base64;

final class Text {
  private Text() {}

  static final Base64.Encoder B64U = Base64.getUrlEncoder().withoutPadding();

  static byte[] sha256(byte[] in) {
    try {
      return MessageDigest.getInstance("SHA-256").digest(in);
    } catch (NoSuchAlgorithmException e) {
      throw new IllegalStateException(e);
    }
  }

  /** Comparação em tempo constante; {@code null} nunca confere. */
  static boolean constantTimeEquals(String a, String b) {
    if (a == null || b == null) return false;
    return MessageDigest.isEqual(a.getBytes(StandardCharsets.UTF_8), b.getBytes(StandardCharsets.UTF_8));
  }

  /** Thumbprint SHA-256 em base64url: 43 caracteres do alfabeto de URL (BK-J3). */
  static boolean isThumbprint(String s) {
    if (s == null || s.length() != 43) return false;
    for (int i = 0; i < s.length(); i++) {
      char c = s.charAt(i);
      boolean ok = (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_';
      if (!ok) return false;
    }
    // o último caractere carrega só 4 bits: os 2 de sobra precisam ser zero (forma canônica)
    return "AEIMQUYcgkosw048".indexOf(s.charAt(42)) >= 0;
  }
}

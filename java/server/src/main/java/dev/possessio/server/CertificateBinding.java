// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only
package dev.possessio.server;

import java.util.regex.Pattern;

/** {@code x5t#S256} (RFC 8705 §3.1): base64url(SHA-256(certificado DER)). */
public final class CertificateBinding {
  private CertificateBinding() {}

  private static final Pattern HEX64 = Pattern.compile("^[0-9a-fA-F]{64}$");

  public static String x5tS256(byte[] der) { return Jwk.b64(Jwk.sha256(der)); }

  /** Converte um SHA-256 hexadecimal (campo {@code Hash} do XFCC) para {@code x5t#S256}. */
  public static String x5tS256FromHex(String hex) {
    if (hex == null || !HEX64.matcher(hex).matches()) throw new IllegalArgumentException("hash não é SHA-256 hex");
    byte[] b = new byte[32];
    for (int i = 0; i < 32; i++) b[i] = (byte) Integer.parseInt(hex.substring(i * 2, i * 2 + 2), 16);
    return Jwk.b64(b);
  }
}

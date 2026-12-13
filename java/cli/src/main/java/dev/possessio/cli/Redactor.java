// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only
package dev.possessio.cli;

import java.util.regex.Pattern;

/** Remove de qualquer saída tokens, proofs, cookies e chaves privadas (BK-L25). */
public final class Redactor {
  private Redactor() {}

  private static final Pattern PRIVATE_KEY = Pattern.compile("-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----", Pattern.DOTALL);
  private static final Pattern JWT = Pattern.compile("eyJ[A-Za-z0-9_-]*\\.[A-Za-z0-9_-]+\\.[A-Za-z0-9_-]*");
  private static final Pattern AUTH = Pattern.compile("(?i)\\b(DPoP|Bearer|Basic)\\s+[A-Za-z0-9._~+/=-]{12,}");
  private static final Pattern COOKIE = Pattern.compile("(?im)\\b((?:set-)?cookie)\\s*:\\s*[^\\r\\n]*");

  public static String redact(String s) {
    if (s == null) return null;
    String r = PRIVATE_KEY.matcher(s).replaceAll("[redacted private key]");
    r = COOKIE.matcher(r).replaceAll("$1: [redacted]");
    r = AUTH.matcher(r).replaceAll("$1 [redacted]");
    r = JWT.matcher(r).replaceAll("[redacted jwt]");
    return r;
  }
}

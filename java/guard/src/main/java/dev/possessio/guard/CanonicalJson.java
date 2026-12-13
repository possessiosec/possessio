// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only
package dev.possessio.guard;

import java.math.BigDecimal;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;

/** Serialização canônica (chaves em ordem, sem espaços, UTF-8) usada para digest e assinatura. */
final class CanonicalJson {
  private CanonicalJson() {}

  static byte[] write(Object v) {
    StringBuilder sb = new StringBuilder();
    write(sb, v);
    return sb.toString().getBytes(StandardCharsets.UTF_8);
  }

  private static void write(StringBuilder sb, Object v) {
    if (v == null) { sb.append("null"); return; }
    if (v instanceof Map<?, ?> m) {
      TreeMap<String, Object> t = new TreeMap<>();
      for (Map.Entry<?, ?> e : m.entrySet()) t.put((String) e.getKey(), e.getValue());
      sb.append('{');
      boolean first = true;
      for (Map.Entry<String, Object> e : t.entrySet()) {
        if (!first) sb.append(',');
        first = false;
        str(sb, e.getKey());
        sb.append(':');
        write(sb, e.getValue());
      }
      sb.append('}');
    } else if (v instanceof List<?> l) {
      sb.append('[');
      for (int k = 0; k < l.size(); k++) {
        if (k > 0) sb.append(',');
        write(sb, l.get(k));
      }
      sb.append(']');
    } else if (v instanceof String s) {
      str(sb, s);
    } else if (v instanceof BigDecimal d) {
      sb.append(d.stripTrailingZeros().toString());
    } else if (v instanceof Number || v instanceof Boolean) {
      sb.append(v);
    } else {
      throw new IllegalArgumentException("tipo sem forma canônica");
    }
  }

  private static void str(StringBuilder sb, String s) {
    sb.append('"');
    for (int k = 0; k < s.length(); k++) {
      char c = s.charAt(k);
      if (c == '"' || c == '\\') sb.append('\\').append(c);
      else if (c < 0x20) sb.append(String.format("\\u%04x", (int) c));
      else sb.append(c);
    }
    sb.append('"');
  }

  static String sha256Hex(byte[] b) {
    try {
      return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(b));
    } catch (NoSuchAlgorithmException e) {
      throw new IllegalStateException(e);
    }
  }
}

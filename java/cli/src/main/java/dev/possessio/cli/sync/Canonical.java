// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only
package dev.possessio.cli.sync;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Map;

/**
 * JSON canônico da RFC 8785 restrito do control-plane-sync §4.2: nomes ASCII ordenados, sem espaços,
 * só inteiros seguros e strings escapadas como {@code JSON.stringify}. Os mesmos bytes do {@code
 * cpsync.Canonical} do gate.
 */
public final class Canonical {
  /** ±(2^53 − 1). */
  public static final long MAX_SAFE_INTEGER = (1L << 53) - 1;

  private Canonical() {}

  /** @throws IllegalArgumentException para fração, inteiro fora da faixa, nome não ASCII ou tipo estranho */
  public static String write(Object v) {
    StringBuilder sb = new StringBuilder();
    write(sb, v);
    return sb.toString();
  }

  private static void write(StringBuilder sb, Object v) {
    if (v == null) {
      sb.append("null");
    } else if (v instanceof Boolean b) {
      sb.append(b ? "true" : "false");
    } else if (v instanceof Long || v instanceof Integer) {
      long n = ((Number) v).longValue();
      if (n > MAX_SAFE_INTEGER || n < -MAX_SAFE_INTEGER) throw new IllegalArgumentException("inteiro fora da faixa segura");
      sb.append(n);
    } else if (v instanceof String s) {
      quote(sb, s);
    } else if (v instanceof List<?> l) {
      sb.append('[');
      for (int i = 0; i < l.size(); i++) {
        if (i > 0) sb.append(',');
        write(sb, l.get(i));
      }
      sb.append(']');
    } else if (v instanceof Map<?, ?> m) {
      List<String> keys = new ArrayList<>();
      for (Object k : m.keySet()) {
        String s = (String) k;
        for (int i = 0; i < s.length(); i++) if (s.charAt(i) >= 0x80) throw new IllegalArgumentException("nome de membro não ASCII");
        keys.add(s);
      }
      Collections.sort(keys);
      sb.append('{');
      for (int i = 0; i < keys.size(); i++) {
        if (i > 0) sb.append(',');
        quote(sb, keys.get(i));
        sb.append(':');
        write(sb, m.get(keys.get(i)));
      }
      sb.append('}');
    } else {
      throw new IllegalArgumentException("valor fora do JSON canônico restrito: " + v.getClass().getSimpleName());
    }
  }

  private static final char[] HEX = "0123456789abcdef".toCharArray();

  static void quote(StringBuilder sb, String s) {
    sb.append('"');
    for (int i = 0; i < s.length(); i++) {
      char c = s.charAt(i);
      switch (c) {
        case '"' -> sb.append("\\\"");
        case '\\' -> sb.append("\\\\");
        case '\b' -> sb.append("\\b");
        case '\f' -> sb.append("\\f");
        case '\n' -> sb.append("\\n");
        case '\r' -> sb.append("\\r");
        case '\t' -> sb.append("\\t");
        default -> {
          if (c < 0x20) sb.append("\\u00").append(HEX[c >> 4]).append(HEX[c & 0xf]);
          else sb.append(c);
        }
      }
    }
    sb.append('"');
  }
}

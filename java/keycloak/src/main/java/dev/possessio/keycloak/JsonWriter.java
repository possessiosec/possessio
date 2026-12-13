// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only
package dev.possessio.keycloak;

import java.util.Map;

/** Escrita mínima de objetos JSON planos (strings e inteiros), sem dependência. */
final class JsonWriter {
  private JsonWriter() {}

  static String object(Map<String, ?> fields) {
    StringBuilder b = new StringBuilder("{");
    boolean first = true;
    for (Map.Entry<String, ?> e : fields.entrySet()) {
      if (e.getValue() == null) continue;
      if (!first) b.append(',');
      first = false;
      string(b, e.getKey());
      b.append(':');
      Object v = e.getValue();
      if (v instanceof Long || v instanceof Integer) b.append(v);
      else if (v instanceof String s) string(b, s);
      else throw new IllegalArgumentException("tipo não suportado: " + v.getClass().getSimpleName());
    }
    return b.append('}').toString();
  }

  private static void string(StringBuilder b, String s) {
    b.append('"');
    for (int i = 0; i < s.length(); i++) {
      char c = s.charAt(i);
      switch (c) {
        case '"' -> b.append("\\\"");
        case '\\' -> b.append("\\\\");
        case '\n' -> b.append("\\n");
        case '\r' -> b.append("\\r");
        case '\t' -> b.append("\\t");
        default -> {
          if (c < 0x20 || c == 0x2028 || c == 0x2029) b.append(String.format("\\u%04x", (int) c));
          else b.append(c);
        }
      }
    }
    b.append('"');
  }
}

// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only
package dev.possessio.passkey;

import dev.possessio.server.Json;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.AbstractMap;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;

/** Vetores do possessio-passkey (spec/vectors/passkey.json), gerados por tools/vectors/passkey.ts. */
final class PasskeyVectors {
  private PasskeyVectors() {}

  static final Map<String, Object> V = load();

  private static Map<String, Object> load() {
    try {
      return Json.parseObject(Files.readString(Path.of(System.getProperty("possessio.passkeyVectors"))));
    } catch (Exception e) {
      throw new IllegalStateException("vetores indisponíveis", e);
    }
  }

  @SuppressWarnings("unchecked")
  static List<Map<String, Object>> objects(String k) { return (List<Map<String, Object>>) V.get(k); }

  @SuppressWarnings("unchecked")
  static List<String> strings(String k) { return (List<String>) V.get(k); }

  @SuppressWarnings("unchecked")
  static List<Map.Entry<String, String>> fields(Map<String, Object> o) {
    List<Map.Entry<String, String>> out = new ArrayList<>();
    for (Object pair : (List<Object>) o.get("fields")) {
      List<String> p = (List<String>) pair;
      out.add(new AbstractMap.SimpleImmutableEntry<>(p.get(0), p.get(1)));
    }
    return out;
  }
}

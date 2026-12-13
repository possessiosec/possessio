// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only
package dev.possessio.server;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;

/** Vetores compartilhados (spec/vectors/vectors.json), lidos com o próprio parser estrito. */
final class Vectors {
  private Vectors() {}

  static Map<String, Object> load() {
    try {
      return Json.parseObject(Files.readString(Path.of(System.getProperty("possessio.vectors"))));
    } catch (Exception e) {
      throw new IllegalStateException("vetores indisponíveis", e);
    }
  }

  @SuppressWarnings("unchecked")
  static Map<String, Object> obj(Map<String, Object> m, String k) { return (Map<String, Object>) m.get(k); }

  @SuppressWarnings("unchecked")
  static List<Object> arr(Map<String, Object> m, String k) { return (List<Object>) m.get(k); }
}

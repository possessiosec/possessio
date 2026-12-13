// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only
package dev.possessio.cli;

import java.util.List;
import java.util.Map;

/** Status de uma checagem na saída {@code doctor --json}. */
final class DoctorStatus {
  private DoctorStatus() {}

  @SuppressWarnings("unchecked")
  static String of(String json, String id) {
    Map<String, Object> m = (Map<String, Object>) new JsonIn(json).parse();
    for (Object o : (List<Object>) m.get("checks")) {
      Map<String, Object> c = (Map<String, Object>) o;
      if (c.get("id").equals(id)) return (String) c.get("status");
    }
    return "absent";
  }
}

// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only
package dev.possessio.cli;

import static org.junit.jupiter.api.Assertions.assertEquals;

import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;

class JsonInTest {
  @Test
  void readsWhatJsonOutWrites() {
    Map<String, Object> m = new java.util.LinkedHashMap<>();
    m.put("a", List.of(1L, "x\n\"", true, Map.of()));
    m.put("b", null);
    assertEquals(m, new JsonIn(JsonOut.write(m)).parse());
  }
}

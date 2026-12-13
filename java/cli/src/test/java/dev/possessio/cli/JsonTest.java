// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only
package dev.possessio.cli;

import static org.junit.jupiter.api.Assertions.assertEquals;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;

class JsonTest {
  @Test
  void writesStableCompactJson() {
    Map<String, Object> m = new LinkedHashMap<>();
    m.put("ok", false);
    m.put("n", 3L);
    m.put("s", "a\"b\\c\n\u0001");
    m.put("l", List.of(1L, "x"));
    m.put("z", null);
    assertEquals("{\"ok\":false,\"n\":3,\"s\":\"a\\\"b\\\\c\\n\\u0001\",\"l\":[1,\"x\"],\"z\":null}", JsonOut.write(m));
  }
}

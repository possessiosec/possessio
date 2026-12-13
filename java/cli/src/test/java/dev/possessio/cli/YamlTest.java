// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only
package dev.possessio.cli;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;

class YamlTest {
  @Test
  void parsesNestedMapsListsAndScalars() {
    String text = String.join("\n",
        "# comment",
        "version: 1",
        "name: possessio # trailing",
        "enabled: true",
        "nothing: null",
        "quoted: \"a: b # c\"",
        "single: 'it''s'",
        "\"@type\": type.googleapis.com/x",
        "routes:",
        "  - host: api.example.com",
        "    mode: enforce",
        "    tags: [a, b]",
        "  - host: web.example.com",
        "empty: []",
        "obj: {}",
        "list:",
        "- one",
        "- 2",
        "");
    Map<String, Object> m = Yaml.parseMap(text);
    assertEquals(1L, m.get("version"));
    assertEquals("possessio", m.get("name"));
    assertEquals(true, m.get("enabled"));
    assertEquals(null, m.get("nothing"));
    assertEquals(true, m.containsKey("nothing"));
    assertEquals("a: b # c", m.get("quoted"));
    assertEquals("it's", m.get("single"));
    assertEquals("type.googleapis.com/x", m.get("@type"));
    List<?> routes = (List<?>) m.get("routes");
    assertEquals(2, routes.size());
    assertEquals(Map.of("host", "api.example.com", "mode", "enforce", "tags", List.of("a", "b")), routes.get(0));
    assertEquals(List.of(), m.get("empty"));
    assertEquals(Map.of(), m.get("obj"));
    assertEquals(List.of("one", 2L), m.get("list"));
  }

  @Test
  void parsesLiteralBlocks() {
    Map<String, Object> m = Yaml.parseMap("pem: |\n  line1\n  line2\nnext: x\n");
    assertEquals("line1\nline2\n", m.get("pem"));
    assertEquals("x", m.get("next"));
  }

  @Test
  void refusesWhatItDoesNotUnderstand() {
    // Âncoras, tags e chaves duplicadas mudam o significado: falha fechada.
    assertThrows(Yaml.YamlException.class, () -> Yaml.parseMap("a: &x 1\nb: *x\n"));
    assertThrows(Yaml.YamlException.class, () -> Yaml.parseMap("a: !!str 1\n"));
    assertThrows(Yaml.YamlException.class, () -> Yaml.parseMap("a: 1\na: 2\n"));
    assertThrows(Yaml.YamlException.class, () -> Yaml.parseMap("a:\n\tb: 1\n"));
    assertThrows(Yaml.YamlException.class, () -> Yaml.parseMap("<<: {}\n"));
  }

  @Test
  void emitThenParseRoundTrips() {
    Map<String, Object> m = new LinkedHashMap<>();
    m.put("version", 1L);
    m.put("tricky", "yes: no # not a comment");
    m.put("looks_like_bool", "true");
    m.put("looks_like_number", "0443");
    m.put("empty_string", "");
    m.put("multi", "a\nb\n");
    m.put("routes", List.of(Map.of("host", "api.example.com"), Map.of("host", "b.example.com", "mode", "monitor")));
    m.put("none", List.of());
    m.put("flag", false);
    String text = Yaml.emit(m);
    assertEquals(m, Yaml.parseMap(text));
  }
}

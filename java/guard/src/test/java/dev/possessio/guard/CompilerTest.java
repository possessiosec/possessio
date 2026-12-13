// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only
package dev.possessio.guard;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTimeoutPreemptively;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.charset.StandardCharsets;
import java.time.Duration;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

/** GT-07 e BK-G10, BK-G11: forma intermediária canônica, padrões em tempo linear, custo checado na compilação. */
class CompilerTest {
  static String withSkuPattern(String pattern) {
    return Fixtures.text("orders.guard.json").replace("\"[A-Z]{3}-[0-9]{4}\"", "\"" + pattern.replace("\\", "\\\\") + "\"");
  }

  static CompileException refuse(String json) {
    return assertThrows(CompileException.class, () -> ContractCompiler.compile(json.getBytes(StandardCharsets.UTF_8)));
  }

  @ParameterizedTest
  @ValueSource(strings = {"(a+)\\1", "(?=a)a", "(?!a)b", "(?<=a)b", "a*+", "a++", "(?<n>a)", "\\p{L}", "a{1,100000}"})
  void nonLinearOrUnsupportedPatternsAreRefused(String p) { // GT-07
    CompileException e = refuse(withSkuPattern(p));
    assertTrue(e.getMessage().contains("pattern"), e.getMessage());
  }

  @Test
  void patternAboveTheRouteCostIsRefused() { // GT-07, BK-G11
    CompileException e = refuse(withSkuPattern("((a{1,40}){1,40}){1,40}"));
    assertTrue(e.getMessage().contains("cost"), e.getMessage());
  }

  @Test
  void celPredicatesAreRefusedUntilTheCostCheckerExists() { // BK-G11 (CEL pendente, falha fechada)
    String json = Fixtures.text("orders.guard.json").replace("\"required\": [\"sku\", \"quantity\"],",
        "\"required\": [\"sku\", \"quantity\"], \"cel\": \"size(self.sku) > 1\",");
    assertTrue(refuse(json).getMessage().contains("cel"));
  }

  @Test
  void unknownKeysAndBadModesFailClosed() {
    refuse(Fixtures.text("orders.guard.json").replace("\"max_body_bytes\": 4096", "\"max_body_byte\": 4096"));
    refuse(Fixtures.text("orders.guard.json").replace("\"mode\": \"enforce\"", "\"mode\": \"allow\""));
    refuse(Fixtures.text("orders.guard.json").replace("\"format\": \"possessio-guard/1\"", "\"format\": \"possessio-guard/9\""));
    refuse(Fixtures.text("orders.guard.json").replace("\"format\": \"uuid\"", "\"format\": \"uuidish\""));
    refuse(Fixtures.text("orders.guard.json").replace("\"maximum\": 100", "\"maximum\": 0"));
  }

  @Test
  void linearPatternsStayLinear() {
    LinearRegex r = LinearRegex.compile("(a+)+b");
    String s = "a".repeat(100_000);
    assertTimeoutPreemptively(Duration.ofSeconds(2), () -> assertEquals(false, r.matches(s)));
    assertTrue(r.matches("aaab"));
  }

  @ParameterizedTest
  @ValueSource(strings = {"abc|abc", "[a-c]{2}|ab", "\\d{3}|123", "[^x]+|abc", "a?b*c+|cc", "(ab|cd){2}|abcd",
      "\\.|.", "[\\w-]+|a_b-9", "x{2,}|xxx", ".|\u00e9", "\\s|\t"})
  void patternSyntaxWorks(String c) {
    String[] p = c.split("\\|(?=[^|]*$)");
    assertTrue(LinearRegex.compile(p[0]).matches(p[1]), c);
  }

  @Test
  void patternsAreAnchoredFullMatch() {
    assertEquals(false, LinearRegex.compile("[0-9]+").matches("12a"));
    assertEquals(false, LinearRegex.compile("ab").matches("xab"));
  }

  @Test
  void canonicalFormIsIndependentOfKeyOrderAndWhitespace() { // BK-G10
    ContractSet a = Fixtures.orders();
    String reordered = Fixtures.text("orders.guard.json")
        .replace("\"application\": \"orders\",\n  \"release\": \"2026.11.1\",", "\"release\": \"2026.11.1\", \"application\": \"orders\",")
        .replace("\n", " ");
    ContractSet b = ContractCompiler.compile(reordered.getBytes(StandardCharsets.UTF_8));
    assertArrayEquals(a.canonicalBytes(), b.canonicalBytes());
    assertEquals(a.digest(), b.digest());
    ContractSet c = ContractCompiler.compile(a.canonicalBytes());
    assertArrayEquals(a.canonicalBytes(), c.canonicalBytes());
  }

  @Test
  void openApiImportCompilesToTheSameIntermediateForm() { // BK-G10
    byte[] ir = OpenApiImporter.toIntermediate(Fixtures.resource("orders.openapi.json"),
        new OpenApiImporter.Options("orders", "2026.11.1", true, "enforce"));
    ContractSet set = ContractCompiler.compile(ir);
    Guard g = new Guard(new RecordingTelemetry());
    assertEquals(Decision.Action.ALLOW, g.evaluate(Policy.of(set), Fixtures.postOrder("{\"sku\":\"ABC-1234\",\"quantity\":2}")).action());
    Decision d = g.evaluate(Policy.of(set), Fixtures.postOrder("{\"sku\":\"ABC-1234\",\"quantity\":2,\"admin\":true}"));
    assertEquals("additional_field", d.violation());
    Decision q = g.evaluate(Policy.of(set), Fixtures.postOrder("{\"sku\":\"ABC-1234\",\"quantity\":500}"));
    assertEquals("/quantity", q.fieldPath());
    Decision id = g.evaluate(Policy.of(set), GuardRequest.builder("GET", "/orders/nope").build());
    assertEquals("path:id", id.fieldPath());
    assertEquals(404, g.evaluate(Policy.of(set), GuardRequest.builder("GET", "/other").build()).status());
  }

  @Test
  void openApiCompositionAndCyclesAreRefused() {
    String doc = Fixtures.text("orders.openapi.json");
    assertThrows(CompileException.class, () -> OpenApiImporter.toIntermediate(
        doc.replace("\"$ref\": \"#/components/schemas/Order\"", "\"oneOf\": [{\"type\": \"string\"}]").getBytes(StandardCharsets.UTF_8),
        new OpenApiImporter.Options("orders", "r", true, "enforce")));
    assertThrows(CompileException.class, () -> OpenApiImporter.toIntermediate(
        doc.replace("\"note\": {\"type\": \"string\", \"maxLength\": 140, \"nullable\": true}",
            "\"note\": {\"$ref\": \"#/components/schemas/Order\"}").getBytes(StandardCharsets.UTF_8),
        new OpenApiImporter.Options("orders", "r", true, "enforce")));
    assertThrows(CompileException.class, () -> OpenApiImporter.toIntermediate(
        doc.replace("\"$ref\": \"#/components/schemas/Order\"", "\"$ref\": \"https://example.com/x.json\"").getBytes(StandardCharsets.UTF_8),
        new OpenApiImporter.Options("orders", "r", true, "enforce")));
  }
}

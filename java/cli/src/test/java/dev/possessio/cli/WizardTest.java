// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only
package dev.possessio.cli;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.file.Files;
import java.nio.file.Path;
import java.time.LocalDate;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class WizardTest {
  @TempDir Path dir;

  static Map<String, Object> answers(Object... kv) {
    Map<String, Object> m = new java.util.LinkedHashMap<>(Map.of(
        "cdn", "none", "load_balancer", "none", "lb_tls", "unknown", "api_gateway", "none",
        "idp", "keycloak", "device_ca", "no", "hosts", List.of("api.example.com"), "web_app", false));
    for (int i = 0; i < kv.length; i += 2) m.put((String) kv[i], kv[i + 1]);
    return m;
  }

  @Test
  void noProxyDeploysEnvoyInL1() {
    // BK-L18.
    Wizard.Recommendation r = Wizard.recommend(answers());
    assertEquals("l1", r.layout());
    assertEquals("envoy", r.proxy());
    assertTrue(r.deviations().isEmpty(), r.deviations().toString());
  }

  @Test
  void balancerThatTerminatesTlsGetsL2WithTheHopRisk() {
    Wizard.Recommendation r = Wizard.recommend(answers("load_balancer", "cloud-l7", "lb_tls", "terminates"));
    assertEquals("l2", r.layout());
    assertTrue(r.deviations().stream().anyMatch(d -> d.threats().contains("ST-31")), r.deviations().toString());
  }

  @Test
  void l4BalancerKeepsL1AndAsksForProxyProtocol() {
    Wizard.Recommendation r = Wizard.recommend(answers("load_balancer", "cloud-l4", "lb_tls", "passthrough"));
    assertEquals("l1", r.layout());
    assertTrue(r.deviations().stream().anyMatch(d -> d.threats().contains("ST-30")));
  }

  @Test
  void cdnInFrontRecommendsL4a() {
    // BK-L19.
    Wizard.Recommendation r = Wizard.recommend(answers("cdn", "cloudflare"));
    assertEquals("l4a", r.recommendedLayout());
    assertEquals("l1", r.layout()); // o host mTLS de aparelhos não passa pela CDN
    assertTrue(r.deviations().stream().anyMatch(d -> d.threats().contains("ST-38")));
  }

  @Test
  void existingGatewayIsKept() {
    // BK-L18: com nginx ou Kong, gera o adaptador e mantém o componente.
    assertEquals("nginx", Wizard.recommend(answers("load_balancer", "nginx", "lb_tls", "terminates")).proxy());
    assertEquals("kong", Wizard.recommend(answers("api_gateway", "kong")).proxy());
  }

  @Test
  void unknownAnswersAreLeftForDoctor() {
    // BK-L16: "não sei" vira sonda do doctor depois.
    Wizard.Recommendation r = Wizard.recommend(answers("cdn", "unknown", "lb_tls", "unknown", "load_balancer", "unknown"));
    assertTrue(r.toProbe().contains("cdn"));
    assertTrue(r.toProbe().contains("load_balancer"));
  }

  @Test
  void interactiveRunShowsTheArchitectureAndNeedsConfirmation() throws Exception {
    // BK-L17: mostra recomendado e diferença antes de gerar; sem confirmação, nada é gravado.
    TestIo io = new TestIo(dir);
    io.stdin = String.join("\n", "none", "cloud-l7", "terminates", "none", "keycloak", "no", "api.example.com", "/", "no", "lab", "n", "");
    assertEquals(1, io.run("init"));
    assertTrue(io.err().contains("Recommended architecture"), io.err());
    assertTrue(io.err().contains("ST-31"), io.err());
    assertFalse(Files.exists(dir.resolve("possessio.yaml")));

    io.stdin = String.join("\n", "none", "cloud-l7", "terminates", "none", "keycloak", "no", "api.example.com", "/v1, /v2", "no", "lab", "y", "");
    assertEquals(0, io.run("init"), io.err());
    assertTrue(Files.readString(dir.resolve("ARCHITECTURE.md")).contains("ST-31"));
    Config cfg = Config.load(dir.resolve("possessio.yaml"), LocalDate.of(2026, 11, 28));
    assertEquals("l2", cfg.layout());
    assertEquals(2, cfg.routes().size());
    assertEquals("cloud-l7", cfg.section("answers").get("load_balancer"));
  }

  @Test
  void invalidChoiceIsAskedAgain() throws Exception {
    TestIo io = new TestIo(dir);
    io.stdin = String.join("\n", "akamai?", "none", "none", "none", "keycloak", "no", "api.example.com", "/", "no", "lab", "y", "");
    assertEquals(0, io.run("init"), io.err());
  }

  @Test
  void replayFromPossessioYamlIsNonInteractive() throws Exception {
    // BK-L26: init --from possessio.yaml repete as respostas sem perguntar (CI).
    TestIo io = new TestIo(dir);
    io.stdin = String.join("\n", "none", "cloud-l7", "terminates", "none", "keycloak", "no", "api.example.com", "/", "no", "lab", "y", "");
    assertEquals(0, io.run("init"), io.err());
    Files.copy(dir.resolve("possessio.yaml"), dir.resolve("answers.yaml"));
    String envoyBefore = Files.readString(dir.resolve("envoy/envoy.yaml"));
    io.stdin = "";
    assertEquals(0, io.run("init", "--from", "answers.yaml", "--force"), io.err());
    assertEquals(envoyBefore, Files.readString(dir.resolve("envoy/envoy.yaml")));
    assertEquals("cloud-l7", Config.load(dir.resolve("possessio.yaml"), LocalDate.of(2026, 11, 28)).section("answers").get("load_balancer"));
  }
}

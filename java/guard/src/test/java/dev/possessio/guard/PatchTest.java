// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only
package dev.possessio.guard;

import static dev.possessio.guard.Fixtures.VALID_ORDER;
import static dev.possessio.guard.Fixtures.postOrder;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

/** Patches virtuais que só restringem: GT-08, GT-09, GT-10, GT-11 (BK-G30..G35). */
class PatchTest {
  static final String BASE = Fixtures.text("patch-note-sqli.json");
  final RecordingTelemetry telemetry = new RecordingTelemetry();
  final Guard guard = new Guard(telemetry);

  static VirtualPatch patch(String json) {
    return VirtualPatch.compile(json.getBytes(StandardCharsets.UTF_8), Fixtures.orders());
  }

  static String tighten(String body) {
    return BASE.replace("\"action\": \"deny_match\",\n  \"match\": {\"pattern\": \".*('|--|;).*\"},",
        "\"action\": \"tighten\",\n  \"tighten\": " + body + ",");
  }

  @Test
  void denyMatchPatchRefusesTheEvidenceAndKeepsValidTraffic() { // BK-G30
    VirtualPatch p = patch(BASE);
    Policy pol = Policy.of(Fixtures.orders(), List.of(p));
    Decision d = guard.evaluate(pol, p.evidence());
    assertEquals(Decision.Action.DENY, d.action());
    assertEquals("virtual_patch", d.reason());
    assertEquals("VP-0001", d.violation());
    assertEquals("/note", d.fieldPath());
    assertEquals(Decision.Action.ALLOW, guard.evaluate(pol, postOrder(VALID_ORDER)).action());
    assertFalse(telemetry.dump().contains("OR 1=1"));
  }

  @Test
  void tighteningPatchNarrowsAField() {
    VirtualPatch p = patch(tighten("{\"max_length\": 10}"));
    Policy pol = Policy.of(Fixtures.orders(), List.of(p));
    Decision d = guard.evaluate(pol, postOrder("{\"sku\":\"ABC-1234\",\"quantity\":1,\"note\":\"" + "a".repeat(11) + "\"}"));
    assertEquals("virtual_patch", d.reason());
    assertEquals("/note", d.fieldPath());
    assertEquals(Decision.Action.ALLOW,
        guard.evaluate(pol, postOrder("{\"sku\":\"ABC-1234\",\"quantity\":1,\"note\":\"short\"}")).action());
  }

  @Test
  void blockRouteAndStepUpRestrictTheWholeRoute() {
    String block = BASE.replace("\"action\": \"deny_match\",\n  \"match\": {\"pattern\": \".*('|--|;).*\"},", "\"action\": \"block_route\",")
        .replace(", \"field\": \"/note\"", "");
    Decision d = guard.evaluate(Policy.of(Fixtures.orders(), List.of(patch(block))), postOrder(VALID_ORDER));
    assertEquals(403, d.status());
    assertEquals("virtual_patch", d.reason());
    String step = block.replace("\"action\": \"block_route\"", "\"action\": \"step_up\"");
    Decision s = guard.evaluate(Policy.of(Fixtures.orders(), List.of(patch(step))), postOrder(VALID_ORDER));
    assertEquals(Decision.Action.STEP_UP, s.action());
    assertEquals(401, s.status());
  }

  @ParameterizedTest
  @CsvSource(delimiter = '|', value = {
    "{\"max_length\": 500}",
    "{\"enum\": [\"a\", \"b\"], \"max_length\": 200}",
    "{\"nullable\": true}",
    "{\"type\": \"integer\"}",
    "{\"additional_fields\": \"allow\"}",
    "{\"format\": \"uuid\", \"max_length\": 141}",
  })
  void wideningTightenIsRefusedByTheCompiler(String body) { // GT-08, BK-G31
    CompileException e = assertThrows(CompileException.class, () -> patch(tighten(body)));
    assertTrue(e.getMessage().contains("restrict"), e.getMessage());
  }

  @Test
  void rangeAndEnumMustNarrow() { // GT-08
    String q = BASE.replace("\"field\": \"/note\"", "\"field\": \"/quantity\"");
    assertThrows(CompileException.class, () -> patch(tighten("{\"maximum\": 1000}").replace("\"field\": \"/note\"", "\"field\": \"/quantity\"")));
    assertThrows(CompileException.class, () -> patch(tighten("{\"minimum\": 0}").replace("\"field\": \"/note\"", "\"field\": \"/quantity\"")));
    patch(tighten("{\"maximum\": 10}").replace("\"field\": \"/note\"", "\"field\": \"/quantity\""));
    assertTrue(q.contains("/quantity"));
    String tags = tighten("{\"enum\": [\"gift\", \"vip\"]}").replace("\"field\": \"/note\"", "\"field\": \"/tags/*\"");
    assertThrows(CompileException.class, () -> patch(tags));
    patch(tighten("{\"enum\": [\"gift\"]}").replace("\"field\": \"/note\"", "\"field\": \"/tags/*\""));
  }

  @ParameterizedTest
  @CsvSource(delimiter = '|', value = {
    "\"action\": \"deny_match\"|\"action\": \"allow\"",
    "\"action\": \"deny_match\"|\"action\": \"rewrite\"",
    "\"action\": \"deny_match\"|\"action\": \"budget\"",
    "\"expires_at\": \"2027-01-15T00:00:00Z\"|\"expires_at\": \"2027-06-01T00:00:00Z\"",
    "\"field\": \"/note\"|\"field\": \"/undeclared\"",
    "\"route\": \"POST /orders\"|\"route\": \"POST /nowhere\"",
    "\"release\": \"2026.11.1\"|\"release\": \"2026.10.9\"",
    "\"owner\": \"team-orders\",|",
    "\"reference\": \"CWE-89\",|",
  })
  void malformedPatchesAreRefused(String from, String to) { // BK-G30, BK-G31
    assertThrows(CompileException.class, () -> patch(BASE.replace(from, to == null ? "" : to)));
  }

  @Test
  void ciSignsOnlyWhenEvidenceIsRefusedAndRegressionCorpusPasses() { // GT-09, BK-G32
    VirtualPatch p = patch(BASE);
    List<GuardRequest> corpus = List.of(postOrder(VALID_ORDER),
        postOrder("{\"sku\":\"ABC-1234\",\"quantity\":3,\"note\":\"deliver after 6pm\"}"));
    PatchCi.Result ok = PatchCi.check(p, Policy.of(Fixtures.orders()), corpus);
    assertTrue(ok.signable(), ok.reasons().toString());

    List<GuardRequest> breaks = List.of(postOrder("{\"sku\":\"ABC-1234\",\"quantity\":3,\"note\":\"ring twice; thanks\"}"));
    PatchCi.Result bad = PatchCi.check(p, Policy.of(Fixtures.orders()), breaks);
    assertFalse(bad.signable());
    assertTrue(bad.reasons().get(0).contains("regression"));

    VirtualPatch weak = patch(BASE.replace("x' OR 1=1 --", "harmless"));
    PatchCi.Result notRefused = PatchCi.check(weak, Policy.of(Fixtures.orders()), corpus);
    assertFalse(notRefused.signable());
    assertTrue(notRefused.reasons().get(0).contains("evidence"));
  }

  @Test
  void monitorPatchOnlyRecords() {
    VirtualPatch p = patch(BASE.replace("\"mode\": \"enforce\"", "\"mode\": \"monitor\""));
    Decision d = guard.evaluate(Policy.of(Fixtures.orders(), List.of(p)), p.evidence());
    assertEquals(Decision.Action.ALLOW, d.action());
    assertEquals("VP-0001", d.wouldDeny().get(0).type());
  }

  @Test
  void refusalSpikeDemotesThePatchPagesTheOwnerAndAudits() { // GT-10, BK-G33
    RecordingTelemetry audit = new RecordingTelemetry();
    PatchLifecycle life = new PatchLifecycle(audit);
    VirtualPatch p = patch(BASE);
    assertEquals(Mode.ENFORCE, life.onRefusalRate(p, 0.02, 0.01).mode());
    VirtualPatch demoted = life.onRefusalRate(p, 0.05, 0.01);
    assertEquals(Mode.MONITOR, demoted.mode());
    assertTrue(audit.events().stream().anyMatch(e -> e.kind().equals("patch_demoted") && e.subject().equals("VP-0001")));
    assertTrue(audit.events().stream().anyMatch(e -> e.kind().equals("page_owner") && e.detail().equals("team-orders")));
  }

  @Test
  void expiredPatchStaysInForceAndOpensSecurityDebt() { // GT-11, BK-G34
    RecordingTelemetry audit = new RecordingTelemetry();
    PatchLifecycle life = new PatchLifecycle(audit);
    VirtualPatch p = patch(BASE);
    assertEquals(List.of(), life.expiryCheck(p, Instant.parse("2026-12-01T00:00:00Z")));
    assertEquals(List.of("patch_expiry_alarm_14d"), life.expiryCheck(p, Instant.parse("2027-01-02T00:00:00Z")));
    assertEquals(List.of("patch_expiry_alarm_3d"), life.expiryCheck(p, Instant.parse("2027-01-13T00:00:00Z")));
    assertEquals(List.of("security_debt_week_0"), life.expiryCheck(p, Instant.parse("2027-01-16T00:00:00Z")));
    assertEquals(List.of("security_debt_week_2"), life.expiryCheck(p, Instant.parse("2027-01-30T00:00:00Z")));
    Decision d = guard.evaluate(Policy.of(Fixtures.orders(), List.of(p)), p.evidence());
    assertEquals(Decision.Action.DENY, d.action());
  }

  @Test
  void fixDeployedMovesToMonitorAndQuietWindowRetires() { // BK-G35
    RecordingTelemetry audit = new RecordingTelemetry();
    PatchLifecycle life = new PatchLifecycle(audit);
    VirtualPatch p = patch(BASE);
    Instant t0 = Instant.parse("2026-12-10T00:00:00Z");
    VirtualPatch m = life.onFixDeployed(p, t0);
    assertEquals(Mode.MONITOR, m.mode());
    assertEquals(Mode.MONITOR, life.retireIfQuiet(m, 0, t0.plusSeconds(86400 * 3)).mode());
    assertEquals(Mode.MONITOR, life.retireIfQuiet(m, 2, t0.plusSeconds(86400 * 15)).mode());
    VirtualPatch retired = life.retireIfQuiet(m, 0, t0.plusSeconds(86400 * 15));
    assertTrue(retired.retired());
    assertEquals(Decision.Action.ALLOW, guard.evaluate(Policy.of(Fixtures.orders(), List.of(retired)), p.evidence()).action());
    assertEquals(3, audit.events().size());
  }
}

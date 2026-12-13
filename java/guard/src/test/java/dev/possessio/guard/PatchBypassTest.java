// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only
package dev.possessio.guard;

import static org.junit.jupiter.api.Assertions.assertEquals;

import java.nio.charset.StandardCharsets;
import java.util.List;
import org.junit.jupiter.api.Test;

/**
 * Patch de corpo em {@code enforce} não se contorna pela ordem das checagens (A1 da avaliação, ST-117) e segue o
 * próprio modo numa rota com contrato {@code off} (P-E).
 */
class PatchBypassTest {
  static final String ATTACK = "{\"sku\":\"ABC-1234\",\"quantity\":1,\"note\":\"x' OR 1=1 --\"}";
  final Guard guard = new Guard(new RecordingTelemetry());
  final VirtualPatch patch = VirtualPatch.compile(Fixtures.resource("patch-note-sqli.json"), Fixtures.orders());

  static GuardRequest post(String target, String body) {
    return GuardRequest.builder("POST", target).header("Content-Type", "application/json").body(body).build();
  }

  static ContractSet routeOff() {
    String json = Fixtures.text("orders.guard.json").replace("\"max_body_bytes\": 4096,", "\"max_body_bytes\": 4096, \"mode\": \"off\",");
    return ContractCompiler.compile(json.getBytes(StandardCharsets.UTF_8));
  }

  Decision run(ContractSet set, GuardRequest r) { return guard.evaluate(Policy.of(set, List.of(patch)), r); }

  @Test
  void extraQueryParameterDoesNotSkipTheBodyPatch() {
    Decision d = run(Fixtures.orders("monitor"), post("/orders?x=1", ATTACK));
    assertEquals(Decision.Action.DENY, d.action());
    assertEquals("VP-0001", d.violation());
  }

  @Test
  void invalidPathOrQueryInMonitorStillReadsTheBody() {
    Decision d = run(Fixtures.orders("monitor"), post("/orders?x=1&x=2", ATTACK));
    assertEquals(Decision.Action.DENY, d.action());
  }

  @Test
  void duplicateKeyBodyIsRefusedWhenABodyPatchIsEnforced() {
    String dup = "{\"sku\":\"ABC-1234\",\"quantity\":1,\"note\":\"ok\",\"note\":\"x' OR 1=1 --\"}";
    Decision d = run(Fixtures.orders("monitor"), post("/orders", dup));
    assertEquals(Decision.Action.DENY, d.action());
    assertEquals("VP-0001", d.violation());
  }

  @Test
  void headersOnlyRequestWithBodyIsRefusedWhenABodyPatchIsEnforced() {
    GuardRequest r = GuardRequest.builder("POST", "/orders").header("Content-Type", "application/json")
        .header("Content-Length", "52").headersOnly().build();
    Decision d = run(Fixtures.orders("monitor"), r);
    assertEquals(Decision.Action.DENY, d.action());
    assertEquals("VP-0001", d.violation());
  }

  @Test
  void headersOnlyRequestWithoutBodyStillPasses() {
    GuardRequest r = GuardRequest.builder("POST", "/orders").header("Content-Type", "application/json")
        .header("Content-Length", "0").headersOnly().build();
    assertEquals(Decision.Action.ALLOW, run(Fixtures.orders("monitor"), r).action());
  }

  @Test
  void headersOnlyRequestWithoutLengthIsRefusedWhenABodyPatchIsEnforced() { // BAT-GATE-03: HTTP/2 com corpo
    for (String m : List.of("monitor", "enforce")) {
      GuardRequest r = GuardRequest.builder("POST", "/orders").header("Content-Type", "application/json").headersOnly().build();
      Decision d = run(Fixtures.orders(m), r);
      assertEquals(Decision.Action.DENY, d.action(), m);
      assertEquals("VP-0001", d.violation(), m);
    }
  }

  @Test
  void ambiguousHeadersInMonitorStillApplyEnforcedPatches() { // BAT-GATE-04, BAT-GATE-07, P-E
    for (GuardRequest r : List.of(
        GuardRequest.builder("POST", "/orders").header("Content-Type", "application/json").header("Content-Encoding", "gzip").body(ATTACK).build(),
        GuardRequest.builder("POST", "/orders").header("Content-Type", "application/json").header("Content-Length", "5").body(ATTACK).build(),
        GuardRequest.builder("POST", "/orders").header("Content-Type", "application/json").header("Content-Length", "52")
            .header("Transfer-Encoding", "chunked").body(ATTACK).build(),
        GuardRequest.builder("POST", "/orders").header("Content-Type", "application/json").header("Content-Type", "text/plain").body(ATTACK).build())) {
      Decision d = run(Fixtures.orders("monitor"), r);
      assertEquals(Decision.Action.DENY, d.action());
      assertEquals("VP-0001", d.violation());
    }
  }

  @Test
  void ambiguousTargetInMonitorIsRefusedWhenAPatchIsEnforced() {
    Decision d = run(Fixtures.orders("monitor"), post("/x/../orders", ATTACK));
    assertEquals(Decision.Action.DENY, d.action());
    assertEquals("VP-0001", d.violation());
    Decision get = run(Fixtures.orders("monitor"), GuardRequest.builder("GET", "/x/../orders").build());
    assertEquals(Decision.Action.ALLOW, get.action());
    assertEquals(1, get.wouldDeny().size());
  }

  @Test
  void ambiguousHeadersInMonitorWithoutPatchOnlyRecords() {
    GuardRequest r = GuardRequest.builder("POST", "/orders").header("Content-Type", "application/json")
        .header("Content-Encoding", "gzip").body(Fixtures.VALID_ORDER).build();
    Decision d = guard.evaluate(Policy.of(Fixtures.orders("monitor"), List.of()), r);
    assertEquals(Decision.Action.ALLOW, d.action());
    assertEquals(1, d.wouldDeny().size());
  }

  @Test
  void enforcedPatchStillAppliesOnARouteWithContractOff() { // P-E, variante A
    assertEquals(Decision.Action.DENY, run(routeOff(), post("/orders", ATTACK)).action());
    assertEquals(Decision.Action.ALLOW, run(routeOff(), post("/orders", Fixtures.VALID_ORDER)).action());
  }

  @Test
  void applicationOffStillTurnsEverythingOff() { // P-E: só a aplicação inteira em off desliga os patches
    assertEquals(Decision.Action.ALLOW, run(Fixtures.orders("off"), post("/orders", ATTACK)).action());
  }

  @Test
  void validTrafficIsUntouched() {
    assertEquals(Decision.Action.ALLOW, run(Fixtures.orders("monitor"), post("/orders", Fixtures.VALID_ORDER)).action());
    assertEquals(Decision.Action.ALLOW, run(Fixtures.orders(), post("/orders", Fixtures.VALID_ORDER)).action());
  }
}

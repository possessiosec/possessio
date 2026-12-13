// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only
package dev.possessio.cli.sync;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import dev.possessio.server.Json;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.stream.Stream;
import org.junit.jupiter.api.DynamicTest;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestFactory;

/** Casos de spec/contract/control-plane-sync-cases.json: os mesmos que o TestContract do go/cpsync roda. */
class SyncContractTest {
  static Map<String, Object> contract() throws Exception {
    return Json.parseObject(Files.readString(Path.of(System.getProperty("possessio.syncContract"))));
  }

  @SuppressWarnings("unchecked")
  static Map<String, Object> map(Object o) { return (Map<String, Object>) o; }

  @TestFactory
  Stream<DynamicTest> contractCases() throws Exception {
    Map<String, Object> c = contract();
    Floor floor = Floor.fromJson(map(c.get("floor")), (String) c.get("org"));
    long now = (Long) c.get("now");
    List<DynamicTest> tests = new ArrayList<>();
    List<?> cases = (List<?>) c.get("cases");
    assertTrue(cases.size() >= 60, "poucos casos: " + cases.size());
    for (Object o : cases) {
      Map<String, Object> k = map(o);
      tests.add(DynamicTest.dynamicTest((String) k.get("id"), () -> {
        State st = State.fromJson(map(k.containsKey("state") ? k.get("state") : c.get("initialState")));
        long at = k.containsKey("now") ? (Long) k.get("now") : now;
        Decision d = Verifier.verify((String) k.get("bundle"), st, floor, Instant.ofEpochSecond(at));
        Map<String, Object> exp = map(k.get("expect"));
        assertEquals(exp.get("decision"), d.kind(), () -> d.kind() + " " + d.reason());
        if (exp.containsKey("reason")) assertEquals(exp.get("reason"), d.reason());
        if (exp.containsKey("loosening")) assertEquals(exp.get("loosening"), d.loosening(), () -> d.loosened().toString());
        if (d.kind().equals(Decision.REFUSE)) assertNull(d.bundle());
        else assertNotNull(d.bundle().digest());
      }));
    }
    return tests.stream();
  }

  @Test
  void stateFromAppliedBundleMakesResendIdempotentAndOldRollback() throws Exception {
    Map<String, Object> c = contract();
    Floor floor = Floor.fromJson(map(c.get("floor")), "acme");
    Instant now = Instant.ofEpochSecond((Long) c.get("now"));
    String v6 = null;
    String v1 = null;
    for (Object o : (List<?>) c.get("cases")) {
      Map<String, Object> k = map(o);
      if (k.get("id").equals("apply-newer-version")) v6 = (String) k.get("bundle");
      if (k.get("id").equals("apply-delegated")) v1 = (String) k.get("bundle");
    }
    Decision d = Verifier.verify(v6, State.fromJson(map(c.get("initialState"))), floor, now);
    assertEquals(Decision.APPLY, d.kind(), d.reason());
    State next = d.bundle().state();
    assertEquals(Decision.UNCHANGED, Verifier.verify(v6, next, floor, now).kind());
    assertEquals("bundle.ROLLBACK", Verifier.verify(v1, next, floor, now).reason());
  }

  @Test
  void canonicalMatchesGo() {
    Map<String, Object> m = Json.parseObject("{\"b\":[1,-2,true,null,\"x\\u0001\\n\\\"\\\\é\\u2028\"],\"a\":{\"z\":\"\",\"A\":9007199254740991}}");
    assertEquals("{\"a\":{\"A\":9007199254740991,\"z\":\"\"},\"b\":[1,-2,true,null,\"x\\u0001\\n\\\"\\\\é \"]}", Canonical.write(m));
    for (String bad : List.of("{\"a\":1.5}", "{\"a\":9007199254740992}", "{\"é\":1}")) {
      assertThrows(IllegalArgumentException.class, () -> Canonical.write(Json.parseObject(bad)), bad);
    }
  }

  @Test
  void floorRejectsOverlapCapAndBadOrg() throws Exception {
    Map<String, Object> f = map(contract().get("floor"));
    assertThrows(IllegalArgumentException.class, () -> Floor.fromJson(Map.of("roots", f.get("roots"), "secondSigners", f.get("roots")), "acme"));
    assertThrows(IllegalArgumentException.class, () -> Floor.fromJson(Map.of("roots", f.get("roots"), "maxGraceSeconds", 31L * 86400), "acme"));
    assertThrows(IllegalArgumentException.class, () -> Floor.fromJson(Map.of("roots", List.of()), "acme"));
    assertThrows(IllegalArgumentException.class, () -> Floor.fromJson(f, "Acme Corp"));
  }

  @Test
  void floorRefusesUnderAttackOneAndKeepsTwo() throws Exception {
    Map<String, Object> f = map(contract().get("floor"));
    // afrouxar pede sempre a segunda assinatura: o piso que pede a exceção antiga é recusado, não ignorado
    assertThrows(IllegalArgumentException.class, () -> Floor.fromJson(Map.of("roots", f.get("roots"), "underAttackLoosening", "one"), "acme"));
    assertThrows(IllegalArgumentException.class, () -> Floor.fromJson(Map.of("roots", f.get("roots"), "underAttackLoosening", "TWO"), "acme"));
    assertNotNull(Floor.fromJson(Map.of("roots", f.get("roots"), "underAttackLoosening", "two"), "acme"));
  }

  @Test
  void reloadAppliesTodaysRuleAndSalvageKeepsOnlyWhatTightens() throws Exception {
    Map<String, Object> c = contract();
    Floor floor = Floor.fromJson(map(c.get("floor")), (String) c.get("org"));
    int second = 0;
    for (Object o : (List<?>) c.get("cases")) {
      Map<String, Object> k = map(o);
      String id = (String) k.get("id"), raw = (String) k.get("bundle");
      State st = State.fromJson(map(k.containsKey("state") ? k.get("state") : c.get("initialState")));
      Instant at = Instant.ofEpochSecond(k.containsKey("now") ? (Long) k.get("now") : (Long) c.get("now"));
      Decision fresh = Verifier.verify(raw, st, floor, at, true);
      Decision re = Verifier.reload(raw, st, floor, at);
      // o reinício passa pela mesma regra: afrouxar sem a segunda assinatura é recusado também no bundle gravado
      assertEquals(fresh.kind(), re.kind(), id);
      assertEquals(fresh.reason(), re.reason(), id);
      Verifier.Bundle kept = Verifier.salvage(raw, floor, at);
      switch (fresh.reason()) {
        case "floor.SECOND_SIGNATURE" -> {
          second++;
          assertNull(re.bundle(), id);
          assertNotNull(kept, id);
        }
        case "bundle.MALFORMED", "bundle.NOT_CANONICAL", "bundle.SIGNATURE", "bundle.UNKNOWN_FIELD", "bundle.ORG_MISMATCH" -> assertNull(kept, id);
        default -> {
          if (fresh.accepted()) assertNotNull(kept, id);
        }
      }
    }
    assertTrue(second >= 5, "poucos casos de segunda assinatura: " + second);
  }

  @Test
  void salvageIgnoresLocalSignerTheFloorNoLongerKnows() throws Exception {
    Map<String, Object> c = contract();
    Map<String, Object> f = new java.util.LinkedHashMap<>(map(c.get("floor")));
    Floor with = Floor.fromJson(f, (String) c.get("org"));
    f.remove("secondSigners");
    Floor without = Floor.fromJson(f, (String) c.get("org"));
    int seen = 0;
    for (Object o : (List<?>) c.get("cases")) {
      Map<String, Object> k = map(o);
      String raw = (String) k.get("bundle");
      State st = State.fromJson(map(k.containsKey("state") ? k.get("state") : c.get("initialState")));
      Instant at = Instant.ofEpochSecond(k.containsKey("now") ? (Long) k.get("now") : (Long) c.get("now"));
      Decision d = Verifier.verify(raw, st, with, at, true);
      if (!d.accepted() || d.bundle().signers().stream().noneMatch(s -> s.role().equals("local"))) continue;
      seen++;
      // a chave local saiu do piso: o bundle gravado é recusado, mas a assinatura de controle ainda vale para o salvage
      assertEquals("bundle.UNTRUSTED", Verifier.reload(raw, st, without, at).reason(), (String) k.get("id"));
      assertNotNull(Verifier.salvage(raw, without, at), (String) k.get("id"));
    }
    assertTrue(seen >= 1, "nenhum caso com assinatura local aceita");
  }
}

// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only
package dev.possessio.updater;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import dev.possessio.updater.AuditEvent.Action;
import dev.possessio.updater.VirtualPatchAdmission.State;
import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.Signature;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

/** Canário, expiração, retirada e auditoria do patch virtual (BK-EX52, BK-EX53, BK-EX58, BK-EX59). */
class VirtualPatchAdmissionTest {
  static final Instant T0 = Instant.parse("2026-11-29T10:00:00Z");
  static final String RULE =
      "SecRule REQUEST_HEADERS:X-Edge-Probe \"@streq boom\" \"id:9500001,phase:1,deny,status:403,log\"";

  KeyPair kp;
  Map<String, byte[]> keys;
  World w;
  VirtualPatchAdmission adm;

  /** Canal, destino no WAF, métricas e auditoria falsos. */
  static final class World
      implements Ports.RulePatchChannel, Ports.RulePatchSink, Ports.PatchMetrics, Ports.Audit {
    List<byte[]> offered = new ArrayList<>();
    List<String> applied = new ArrayList<>();
    List<String> withdrawn = new ArrayList<>();
    List<AuditEvent> audit = new ArrayList<>();
    Ports.PatchWindow window = new Ports.PatchWindow(5000, 0);

    @Override public List<byte[]> fetchPatches() { return offered; }
    @Override public void apply(String id, byte[] pkg, VirtualPatch.Mode mode) { applied.add(id + ":" + mode); }
    @Override public void withdraw(String id, String reason) { withdrawn.add(id + ":" + reason); }
    @Override public Ports.PatchWindow window(String id, Instant from, Instant to) { return window; }
    @Override public void record(AuditEvent e) { audit.add(e); }

    List<Action> actions() { return audit.stream().map(AuditEvent::action).toList(); }
  }

  @BeforeEach
  void setUp() throws Exception {
    kp = KeyPairGenerator.getInstance("Ed25519").generateKeyPair();
    byte[] spki = kp.getPublic().getEncoded();
    keys = Map.of("vpatch-test-1", Arrays.copyOfRange(spki, spki.length - 32, spki.length));
    w = new World();
    adm = new VirtualPatchAdmission("production", keys, w, w, w, w);
  }

  byte[] pkg(int serial, String expires, String fixedIn, String... rules) throws Exception {
    StringBuilder rs = new StringBuilder();
    for (String r : rules) rs.append(rs.isEmpty() ? "" : ",").append(AuditEvent.quote(r));
    String payload = "{\"format\":\"possessio-vpatch/1\",\"id\":\"vp-1\",\"serial\":" + serial
        + ",\"issuedAt\":\"2026-11-29T10:00:00Z\",\"expiresAt\":\"" + expires + "\""
        + ",\"cves\":[\"CVE-2026-0001\"],\"components\":[\"envoy\"]"
        + (fixedIn == null ? "" : ",\"fixedIn\":\"" + fixedIn + "\"")
        + ",\"canary\":{\"monitorMinutes\":60,\"maxFalsePositiveRate\":0.001},\"rules\":[" + rs + "]}";
    Base64.Encoder b = Base64.getUrlEncoder().withoutPadding();
    String pl = b.encodeToString(payload.getBytes(StandardCharsets.UTF_8));
    Signature s = Signature.getInstance("Ed25519");
    s.initSign(kp.getPrivate());
    s.update(("possessio-vpatch/1." + pl).getBytes(StandardCharsets.US_ASCII));
    String env = "{\"format\":\"possessio-vpatch/1\",\"keyId\":\"vpatch-test-1\",\"payload\":\"" + pl
        + "\",\"signature\":\"" + b.encodeToString(s.sign()) + "\"}";
    return env.getBytes(StandardCharsets.UTF_8);
  }

  byte[] pkg(int serial) throws Exception {
    return pkg(serial, "2026-12-06T10:00:00Z", "1.4.2", RULE);
  }

  @Test
  void acceptedPatchStartsInMonitorAndIsAudited() throws Exception {
    w.offered = List.of(pkg(1));
    adm.tick(T0, Version.parse("1.4.1"));
    assertEquals(State.MONITOR, adm.patches().get("vp-1").state());
    assertEquals(List.of("vp-1:MONITOR"), w.applied);
    assertEquals(List.of(Action.VPATCH_ACCEPT), w.actions());
    assertEquals("vp-1#1", w.audit.get(0).version());
    assertTrue(w.audit.get(0).toJson().contains("\"action\":\"vpatch_accept\""));
    // O mesmo pacote no próximo tick não gera nova decisão.
    adm.tick(T0.plusSeconds(60), Version.parse("1.4.1"));
    assertEquals(1, w.audit.size());
  }

  @Test
  void enforceOnlyAfterMonitorMinutesAndUnderQuota() throws Exception {
    w.offered = List.of(pkg(1));
    adm.tick(T0, Version.parse("1.4.1"));
    adm.tick(T0.plus(Duration.ofMinutes(59)), Version.parse("1.4.1"));
    assertEquals(State.MONITOR, adm.patches().get("vp-1").state());
    adm.tick(T0.plus(Duration.ofMinutes(60)), Version.parse("1.4.1"));
    assertEquals(State.ENFORCE, adm.patches().get("vp-1").state());
    assertEquals(List.of("vp-1:MONITOR", "vp-1:ENFORCE"), w.applied);
    assertEquals(Action.VPATCH_ENFORCE, w.audit.get(w.audit.size() - 1).action());
  }

  @Test
  void falsePositivesAboveQuotaOrTooFewRequestsHold() throws Exception {
    w.offered = List.of(pkg(1));
    w.window = new Ports.PatchWindow(5000, 6); // 0,12 %, cota 0,1 %
    adm.tick(T0, null);
    adm.tick(T0.plus(Duration.ofHours(2)), null);
    adm.tick(T0.plus(Duration.ofHours(3)), null);
    assertEquals(State.MONITOR, adm.patches().get("vp-1").state());
    assertEquals(List.of(Action.VPATCH_ACCEPT, Action.VPATCH_HOLD), w.actions());
    w.window = new Ports.PatchWindow(VirtualPatchAdmission.MIN_GATE_ALLOWED - 1, 0);
    adm.tick(T0.plus(Duration.ofHours(4)), null);
    assertEquals(State.MONITOR, adm.patches().get("vp-1").state());
    w.window = new Ports.PatchWindow(VirtualPatchAdmission.MIN_GATE_ALLOWED, 1);
    adm.tick(T0.plus(Duration.ofHours(5)), null);
    assertEquals(State.ENFORCE, adm.patches().get("vp-1").state());
  }

  @Test
  void expiredPatchIsWithdrawn() throws Exception {
    w.offered = List.of(pkg(1));
    adm.tick(T0, null);
    adm.tick(Instant.parse("2026-12-06T10:00:00Z"), null);
    assertEquals(State.EXPIRED, adm.patches().get("vp-1").state());
    assertEquals(List.of("vp-1:vpatch.EXPIRED"), w.withdrawn);
    assertTrue(w.actions().contains(Action.VPATCH_EXPIRE));
  }

  @Test
  void promotedFixWithdrawsPatch() throws Exception {
    w.offered = List.of(pkg(1));
    adm.tick(T0, Version.parse("1.4.1"));
    adm.tick(T0.plusSeconds(60), Version.parse("1.4.2"));
    assertEquals(State.SUPERSEDED, adm.patches().get("vp-1").state());
    assertEquals(List.of("vp-1:superseded by 1.4.2"), w.withdrawn);
    assertEquals(Action.VPATCH_SUPERSEDE, w.audit.get(w.audit.size() - 1).action());
  }

  @Test
  void refusedPackagesAreAuditedOnceAndNeverApplied() throws Exception {
    w.offered = List.of(pkg(1, "2026-12-06T10:00:00Z", null,
        "SecRule ARGS \"@rx a\" \"id:9500001,phase:1,deny,ctl:ruleEngine=Off\""));
    adm.tick(T0, null);
    adm.tick(T0.plusSeconds(60), null);
    assertEquals(List.of(), w.applied);
    assertEquals(List.of(Action.VPATCH_REFUSE), w.actions());
    assertEquals("vpatch.FORBIDDEN_ACTION", w.audit.get(0).detail());
  }

  @Test
  void serialOnlyGrowsAndRenewalKeepsEnforce() throws Exception {
    w.offered = List.of(pkg(3));
    adm.tick(T0, null);
    adm.tick(T0.plus(Duration.ofHours(1)), null);
    assertEquals(State.ENFORCE, adm.patches().get("vp-1").state());
    w.offered = List.of(pkg(2));
    adm.tick(T0.plus(Duration.ofHours(2)), null);
    assertEquals("vpatch.ROLLBACK", w.audit.get(w.audit.size() - 1).detail());
    assertEquals(3, adm.lastSerial("vp-1"));
    // Renovação: novo serial e nova validade, mesmas regras: continua em enforce.
    w.offered = List.of(pkg(4, "2026-12-10T10:00:00Z", "1.4.2", RULE));
    adm.tick(T0.plus(Duration.ofHours(3)), null);
    assertEquals(State.ENFORCE, adm.patches().get("vp-1").state());
    assertEquals(4, adm.patches().get("vp-1").patch().serial());
    // Regras novas recomeçam o canário.
    w.offered = List.of(pkg(5, "2026-12-10T10:00:00Z", "1.4.2", RULE.replace("boom", "bang")));
    adm.tick(T0.plus(Duration.ofHours(4)), null);
    assertEquals(State.MONITOR, adm.patches().get("vp-1").state());
    assertEquals("vp-1:MONITOR", w.applied.get(w.applied.size() - 1));
  }

  @Test
  void sameSerialOtherContentIsRefusedAndCurrentStays() throws Exception {
    w.offered = List.of(pkg(3));
    adm.tick(T0, null);
    VirtualPatch accepted = adm.patches().get("vp-1").patch();
    int applied = w.applied.size();
    // Releitura do mesmo pacote: nada muda e nada é recusado.
    adm.tick(T0.plus(Duration.ofMinutes(1)), null);
    assertEquals(applied, w.applied.size());
    // Mesmo serial, outra regra: recusado com motivo próprio, o aceito continua.
    w.offered = List.of(pkg(3, "2026-12-06T10:00:00Z", "1.4.2", RULE.replace("boom", "bang")));
    adm.tick(T0.plus(Duration.ofMinutes(2)), null);
    assertEquals("vpatch.SERIAL_CONFLICT", w.audit.get(w.audit.size() - 1).detail());
    assertEquals(accepted, adm.patches().get("vp-1").patch());
    assertEquals(applied, w.applied.size());
    assertEquals(accepted.payloadDigest(), adm.last("vp-1").payloadDigest());
    // O serial seguinte troca o conteúdo.
    w.offered = List.of(pkg(4, "2026-12-06T10:00:00Z", "1.4.2", RULE.replace("boom", "bang")));
    adm.tick(T0.plus(Duration.ofMinutes(3)), null);
    assertEquals(4, adm.patches().get("vp-1").patch().serial());
  }

  @Test
  void verifyExposesPackage() throws Exception {
    byte[] raw = pkg(7);
    VirtualPatch p = VirtualPatchAdmission.verify(raw, keys, T0, id -> VirtualPatch.Last.NONE);
    assertEquals("vp-1", p.id());
    assertEquals(Version.parse("1.4.2"), p.fixedIn().orElseThrow());
    assertEquals(60, p.canary().monitorMinutes());
    assertEquals(List.of(9500001), p.ruleIds());
    assertEquals("vpatch-test-1", p.keyId());
    assertArrayEquals(raw, p.raw());
    VirtualPatch.Refused r = assertThrows(VirtualPatch.Refused.class,
        () -> VirtualPatchAdmission.verify(raw, Map.of("other", keys.get("vpatch-test-1")), T0, id -> VirtualPatch.Last.NONE));
    assertEquals("vpatch.KEY_UNKNOWN", r.reason());
  }
}

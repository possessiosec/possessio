// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only
package dev.possessio.cli;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import dev.possessio.server.Json;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/** {@code possessio sync sign}, {@code sync delegate}, {@code sync verify} e a checagem do doctor. */
class SyncCommandTest {
  @TempDir Path dir;
  TestIo io;

  static final String GATE = "{\"gate\":{\"issuer\":\"https://gate.internal.example.com\"},"
      + "\"token\":{\"issuer\":\"https://idp.example.com\",\"audience\":\"api\",\"jwks\":{\"keys\":[{\"kty\":\"EC\",\"crv\":\"P-256\",\"kid\":\"idp-1\","
      + "\"x\":\"8kqFcUbWzXKWxoAmWVe3F056lS-bAIYvmD-K_NFgzIs\",\"y\":\"NSpNL9do2xrFc6zP_cZb7jT4ZxvYHRsrTnsVdyePmrs\"}]}},"
      + "\"defaultOrigin\":\"https://api.example.com\",\"routes\":[{\"id\":\"pix\",\"match\":\"/pix/**\",\"require\":\"dpop+device\"}]}";

  @SuppressWarnings("unchecked")
  static Map<String, Object> map(Object o) { return (Map<String, Object>) o; }

  @BeforeEach
  void keys() throws Exception {
    io = new TestIo(dir);
    Map<String, Object> keys = map(SyncContractKeys.keys());
    Files.writeString(dir.resolve("root.jwk"), JsonOut.write(map(keys.get("rootPrivate"))));
    Files.writeString(dir.resolve("cp.jwk"), JsonOut.write(map(keys.get("controlPlanePrivate"))));
    Files.writeString(dir.resolve("local.jwk"), JsonOut.write(map(keys.get("localPrivate"))));
    Files.writeString(dir.resolve("floor.json"), JsonOut.write(map(SyncContractKeys.contract().get("floor"))));
    Files.writeString(dir.resolve("possessio-gate.json"), GATE);
  }

  int verify(String bundle, String... extra) {
    List<String> a = new java.util.ArrayList<>(List.of("sync", "verify", "--bundle", bundle, "--floor", "floor.json", "--org", "acme", "--json"));
    a.addAll(List.of(extra));
    return io.run(a.toArray(String[]::new));
  }

  @Test
  void signFromLocalConfigAndVerify() throws Exception {
    assertEquals(0, io.run("sync", "delegate", "--root", "root.jwk", "--key", "cp.jwk", "--org", "acme", "--valid-for", "30d", "--out", "cp.dlg"), io.err());
    assertEquals(0, io.run("sync", "sign", "--key", "cp.jwk", "--delegation", "cp.dlg", "--org", "acme", "--version", "1",
        "--valid-for", "24h", "--out", "b1.json"), io.err());
    Map<String, Object> env = Json.parseObject(Files.readString(dir.resolve("b1.json")));
    assertEquals(1, ((List<?>) env.get("signatures")).size());
    assertEquals(0, verify("b1.json"), io.out() + io.err());
    Map<String, Object> d = Json.parseObject(io.out().strip());
    assertEquals("apply", d.get("decision"));
    assertEquals(false, d.get("loosening"));
    assertEquals(1L, d.get("version"));
  }

  @Test
  void underAttackSignsParanoiaWithOneSignature() throws Exception {
    assertEquals(0, io.run("sync", "sign", "--key", "root.jwk", "--org", "acme", "--version", "3", "--posture", "paranoia",
        "--posture-owner", "soc-oncall", "--posture-review", "14", "--out", "b3.json"), io.err());
    assertEquals(0, verify("b3.json"), io.out() + io.err());
    Map<String, Object> d = Json.parseObject(io.out().strip());
    assertEquals("apply", d.get("decision"));
    assertEquals(false, d.get("loosening"));
    String payload = new String(java.util.Base64.getUrlDecoder().decode((String) Json.parseObject(Files.readString(dir.resolve("b3.json"))).get("payload")));
    assertTrue(payload.contains("\"posture\":{\"owner\":\"soc-oncall\",\"reviewBy\":"), payload);
    assertEquals(2, io.run("sync", "sign", "--key", "root.jwk", "--org", "acme", "--version", "4", "--posture", "paranoia",
        "--posture-owner", "soc-oncall", "--posture-review", "31", "--out", "b4.json"));
    assertEquals(2, io.run("sync", "sign", "--key", "root.jwk", "--org", "acme", "--version", "4", "--posture", "paranoia", "--out", "b4.json"));
    assertEquals(2, io.run("sync", "sign", "--key", "root.jwk", "--org", "acme", "--version", "4", "--posture", "panic", "--out", "b4.json"));
  }

  @Test
  void looseningNeedsSecondSigner() throws Exception {
    Files.writeString(dir.resolve("policy.json"), "{\"antiDowngrade\":true,\"routes\":[{\"id\":\"pix\",\"match\":\"/pix/**\",\"require\":\"dpop\"}]}");
    assertEquals(0, io.run("sync", "sign", "--key", "root.jwk", "--org", "acme", "--version", "2", "--policy", "policy.json", "--out", "b2.json"), io.err());
    assertEquals(1, verify("b2.json", "--gate-config", "possessio-gate.json"));
    assertEquals("floor.SECOND_SIGNATURE", Json.parseObject(io.out().strip()).get("reason"));
    // a segunda parte acrescenta a assinatura local ao mesmo payload
    assertEquals(0, io.run("sync", "sign", "--bundle", "b2.json", "--second-signer", "local.jwk", "--out", "b2s.json"), io.err());
    assertEquals(0, verify("b2s.json", "--gate-config", "possessio-gate.json"), io.out());
    Map<String, Object> d = Json.parseObject(io.out().strip());
    assertEquals(true, d.get("loosening"));
    assertTrue(d.get("signers").toString().contains("local"));
  }

  @Test
  void signRefusesLocalKeyAsControlAndAntiDowngradeOff() throws Exception {
    Files.writeString(dir.resolve("off.json"), "{\"antiDowngrade\":false,\"routes\":[]}");
    assertEquals(2, io.run("sync", "sign", "--key", "root.jwk", "--org", "acme", "--version", "3", "--policy", "off.json", "--out", "x.json"));
    assertTrue(io.err().contains("antiDowngrade"), io.err());
    assertFalse(Files.exists(dir.resolve("x.json")));
    assertEquals(2, io.run("sync", "sign", "--bundle", "missing.json", "--second-signer", "local.jwk", "--out", "y.json"));
  }

  @Test
  void verifyRefusesTamperedBundle() throws Exception {
    assertEquals(0, io.run("sync", "sign", "--key", "root.jwk", "--org", "acme", "--version", "1", "--out", "b.json"), io.err());
    String s = Files.readString(dir.resolve("b.json"));
    int i = s.indexOf("\"signature\":\"") + 13;
    Files.writeString(dir.resolve("t.json"), s.substring(0, i) + (s.charAt(i) == 'A' ? 'B' : 'A') + s.substring(i + 1));
    assertEquals(1, verify("t.json"));
    assertEquals("bundle.SIGNATURE", Json.parseObject(io.out().strip()).get("reason"));
    assertEquals(1, io.run("sync", "verify", "--bundle", "b.json", "--floor", "floor.json", "--org", "globex", "--json"));
    assertEquals("bundle.ORG_MISMATCH", Json.parseObject(io.out().strip()).get("reason"));
  }

  @Test
  void doctorChecksBundleAgeNextUpdateAndPinnedRoot() throws Exception {
    assertEquals(0, io.run("init", "--profile", "lab", "--adopt", "https://legacy.example.com/v1", "--owner", "team-legacy"), io.err());
    Files.writeString(dir.resolve("possessio-gate.json"), GATE);
    Path yaml = dir.resolve("possessio.yaml");
    Files.writeString(yaml, Files.readString(yaml) + "sync:\n  bundle: b.json\n  floor: floor.json\n  org: acme\n");
    assertEquals(0, io.run("sync", "sign", "--key", "root.jwk", "--org", "acme", "--version", "1", "--valid-for", "48h", "--out", "b.json"), io.err());
    io.run("doctor", "--json");
    assertEquals("pass", DoctorStatus.of(io.out(), "sync.floor"), io.out());
    assertEquals("pass", DoctorStatus.of(io.out(), "sync.bundle"), io.out());
    // nextUpdate perto: aviso
    assertEquals(0, io.run("sync", "sign", "--key", "root.jwk", "--org", "acme", "--version", "1", "--valid-for", "2h", "--out", "b.json"), io.err());
    io.run("doctor", "--json");
    assertEquals("warn", DoctorStatus.of(io.out(), "sync.bundle"), io.out());
    // vencido: falha
    io.clock = java.time.Clock.offset(io.clock, java.time.Duration.ofHours(3));
    io.run("doctor", "--json");
    assertEquals("fail", DoctorStatus.of(io.out(), "sync.bundle"), io.out());
    // sem raiz fixada: falha
    Files.writeString(dir.resolve("floor.json"), "{\"roots\":[]}");
    io.run("doctor", "--json");
    assertEquals("fail", DoctorStatus.of(io.out(), "sync.floor"), io.out());
  }

  @Test
  void doctorRefusesStoredBundleMissingTheSecondSignatureAndKeepsWhatTightens() throws Exception {
    assertEquals(0, io.run("init", "--profile", "lab", "--adopt", "https://legacy.example.com/v1", "--owner", "team-legacy"), io.err());
    Files.writeString(dir.resolve("possessio-gate.json"), GATE);
    Path yaml = dir.resolve("possessio.yaml");
    Files.writeString(yaml, Files.readString(yaml) + "sync:\n  bundle: b.json\n  floor: floor.json\n  org: acme\n");
    Files.writeString(dir.resolve("policy.json"), "{\"antiDowngrade\":true,\"routes\":[{\"id\":\"pix\",\"match\":\"/pix/**\",\"require\":\"dpop\"}]}");
    Files.writeString(dir.resolve("crl.json"), "{\"revoked\":[\"" + "A".repeat(43) + "\"]}");
    // afrouxa (dpop+device -> dpop) com uma assinatura só, em paranoia e com uma revogação
    assertEquals(0, io.run("sync", "sign", "--key", "root.jwk", "--org", "acme", "--version", "2", "--policy", "policy.json", "--crl", "crl.json",
        "--posture", "paranoia", "--posture-owner", "soc-oncall", "--posture-review", "14", "--valid-for", "48h", "--out", "b.json"), io.err());
    io.run("doctor", "--json");
    assertEquals("fail", DoctorStatus.of(io.out(), "sync.bundle"), io.out());
    assertFalse(io.out().contains("sync.second"), io.out());
    assertTrue(io.out().contains("floor.SECOND_SIGNATURE"), io.out());
    assertTrue(io.out().contains("1 revocation(s), paranoia posture"), io.out());
    // com a segunda assinatura, o mesmo bundle volta a valer
    assertEquals(0, io.run("sync", "sign", "--bundle", "b.json", "--second-signer", "local.jwk", "--out", "b.json"), io.err());
    io.run("doctor", "--json");
    assertEquals("pass", DoctorStatus.of(io.out(), "sync.bundle"), io.out());
  }

  // Âncora do reinício (go/cpsync, anchor.json): v1 de duas assinaturas afrouxa; v2 de uma assinatura com a mesma
  // política não afrouxa em relação a v1. O gate confere o v2 gravado contra a âncora v1 e ele vale; sem a âncora, o
  // v2 é conferido contra a configuração local e afrouxa com uma assinatura só.
  @Test
  void doctorChecksStoredBundleAgainstTheTwoSignatureAnchor() throws Exception {
    assertEquals(0, io.run("init", "--profile", "lab", "--adopt", "https://legacy.example.com/v1", "--owner", "team-legacy"), io.err());
    Files.writeString(dir.resolve("possessio-gate.json"), GATE);
    Path yaml = dir.resolve("possessio.yaml");
    Files.writeString(yaml, Files.readString(yaml) + "sync:\n  bundle: bundle.json\n  floor: floor.json\n  org: acme\n");
    Files.writeString(dir.resolve("policy.json"), "{\"antiDowngrade\":true,\"routes\":[{\"id\":\"pix\",\"match\":\"/pix/**\",\"require\":\"dpop\"}]}");
    assertEquals(0, io.run("sync", "sign", "--key", "root.jwk", "--second-signer", "local.jwk", "--org", "acme", "--version", "1",
        "--policy", "policy.json", "--valid-for", "48h", "--out", "anchor.json"), io.err());
    assertEquals(0, io.run("sync", "sign", "--key", "root.jwk", "--org", "acme", "--version", "2", "--policy", "policy.json",
        "--valid-for", "48h", "--out", "bundle.json"), io.err());
    io.run("doctor", "--json");
    assertEquals("pass", DoctorStatus.of(io.out(), "sync.bundle"), io.out());
    assertTrue(io.out().contains("v2"), io.out());
    // o gravado é a própria âncora
    Files.copy(dir.resolve("anchor.json"), dir.resolve("bundle.json"), java.nio.file.StandardCopyOption.REPLACE_EXISTING);
    io.run("doctor", "--json");
    assertEquals("pass", DoctorStatus.of(io.out(), "sync.bundle"), io.out());
    // bundle.json ausente com âncora: o estado se perdeu, o gate fica em espera (store.MISSING)
    Files.delete(dir.resolve("bundle.json"));
    io.run("doctor", "--json");
    assertEquals("fail", DoctorStatus.of(io.out(), "sync.bundle"), io.out());
    assertTrue(io.out().contains("store.MISSING"), io.out());
    // sem âncora, o v2 de uma assinatura afrouxa em relação à configuração local
    assertEquals(0, io.run("sync", "sign", "--key", "root.jwk", "--org", "acme", "--version", "2", "--policy", "policy.json",
        "--valid-for", "48h", "--out", "bundle.json"), io.err());
    Files.delete(dir.resolve("anchor.json"));
    io.run("doctor", "--json");
    assertEquals("fail", DoctorStatus.of(io.out(), "sync.bundle"), io.out());
    assertTrue(io.out().contains("floor.SECOND_SIGNATURE"), io.out());
  }

  @Test
  void doctorSkipsWithoutSyncSection() {
    assertEquals(0, io.run("init", "--profile", "lab", "--adopt", "https://legacy.example.com/v1", "--owner", "team-legacy"), io.err());
    io.run("doctor", "--json");
    assertEquals("skip", DoctorStatus.of(io.out(), "sync.bundle"), io.out());
  }
}

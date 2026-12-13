// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only
package dev.possessio.cli;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.sun.net.httpserver.HttpServer;
import java.net.InetSocketAddress;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Clock;
import java.time.Duration;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class DoctorTest {
  @TempDir Path dir;
  TestIo io;

  @BeforeEach
  void lab() {
    io = new TestIo(dir);
    assertEquals(0, io.run("init", "--profile", "lab", "--adopt", "https://legacy.example.com/v1", "--owner", "team-legacy"), io.err());
  }

  @SuppressWarnings("unchecked")
  Map<String, Object> json() {
    return (Map<String, Object>) new dev.possessio.cli.JsonIn(io.out()).parse();
  }

  @SuppressWarnings("unchecked")
  String status(String id) {
    for (Object o : (List<Object>) json().get("checks")) {
      Map<String, Object> c = (Map<String, Object>) o;
      if (c.get("id").equals(id)) return (String) c.get("status");
    }
    return "absent";
  }

  void replace(String file, String from, String to) throws Exception {
    Path p = dir.resolve(file);
    String s = Files.readString(p);
    assertTrue(s.contains(from), file + " contains " + from);
    Files.writeString(p, s.replace(from, to));
  }

  @Test
  void freshLabStackPasses() {
    // Lab recém-gerado: nada falha; tags sem digest são aviso no lab (BK-H21).
    assertEquals(0, io.run("doctor"), io.out() + io.err());
    assertEquals(0, io.run("doctor", "--json"));
    assertEquals(true, json().get("ok"));
    assertEquals("pass", status("crl.idp"));
    assertEquals("pass", status("crl.next-update"));
    assertEquals("pass", status("crl.signature"));
    assertEquals("pass", status("crl.number"));
    assertEquals("pass", status("pki.intermediate-overlap"));
    assertEquals("pass", status("pki.client-chain"));
    assertEquals("pass", status("adapter.fail-mode"));
    assertEquals("pass", status("adapter.identity-headers"));
    assertEquals("warn", status("images.digest"));
  }

  @Test
  void crlWithIssuingDistributionPointFails() throws Exception {
    // Critério de aceite 4: CRL com IDP é erro (BK-L20).
    LabPki pki = LabPki.generate(TestIo.NOW, new java.security.SecureRandom(), List.of("api.example.com"));
    Files.writeString(dir.resolve("pki/device.crl"), Pem.crl(pki.crlWithIdpForTest()));
    assertEquals(1, io.run("doctor", "--json"));
    assertEquals("fail", status("crl.idp"));
    assertEquals("fail", status("crl.signature")); // assinada por outra CA
  }

  @Test
  void twoCrlsOfTheSameIntermediateFail() throws Exception {
    // BK-A27, ST-193: com duas CRLs da mesma intermediária no arquivo publicado, a borda pode ficar com a mais velha.
    LabPki pki = LabPki.generate(TestIo.NOW, new java.security.SecureRandom(), List.of("api.example.com"));
    Path p = dir.resolve("bundle.crl");
    Files.writeString(p, Pem.crl(pki.deviceCrlForTest(7, TestIo.NOW)) + Pem.crl(pki.deviceCrl()) + Pem.crl(pki.deviceCrl2()));
    DoctorChecks.Result r = DoctorChecks.crlNumbers(DoctorChecks.crls(p), "bundle.crl");
    assertEquals(DoctorChecks.Status.FAIL, r.status(), r.message());
    assertTrue(r.message().contains("#7 and #1"), r.message());
    // a mesma CRL repetida não é regressão; uma por intermediária passa
    Files.writeString(p, Pem.crl(pki.deviceCrl()) + Pem.crl(pki.deviceCrl()) + Pem.crl(pki.deviceCrl2()));
    assertEquals(DoctorChecks.Status.PASS, DoctorChecks.crlNumbers(DoctorChecks.crls(p), "bundle.crl").status());
  }

  @Test
  void staleCrlFails() {
    io.clock = Clock.fixed(TestIo.NOW.plus(Duration.ofDays(8)), ZoneOffset.UTC);
    assertEquals(1, io.run("doctor", "--json"));
    assertEquals("fail", status("crl.next-update"));
  }

  @Test
  void failOpenAdapterFails() throws Exception {
    // Critério de aceite 4 e BK-L21.
    replace("envoy/envoy.yaml", "failure_mode_allow: false", "failure_mode_allow: true");
    assertEquals(1, io.run("doctor", "--json"));
    assertEquals("fail", status("adapter.fail-mode"));
  }

  @Test
  void statusOnErrorThatAllowsFails() throws Exception {
    replace("envoy/envoy.yaml", "code: ServiceUnavailable", "code: OK");
    assertEquals(1, io.run("doctor", "--json"));
    assertEquals("fail", status("adapter.fail-mode"));
  }

  @Test
  void identityHeadersNotStrippedFails() throws Exception {
    // BK-X13 e critério de aceite 4.
    replace("envoy/envoy.yaml", "remove: x-possessio-user", "remove: x-other");
    assertEquals(1, io.run("doctor", "--json"));
    assertEquals("fail", status("adapter.identity-headers"));
  }

  @Test
  void forwardedCertificateFromAnyoneFails() throws Exception {
    replace("envoy/envoy.yaml", "forward_client_cert_details: SANITIZE_SET", "forward_client_cert_details: APPEND_FORWARD");
    assertEquals(1, io.run("doctor", "--json"));
    assertEquals("fail", status("adapter.xfcc"));
  }

  @Test
  void clientChainWithoutIntermediateFails() throws Exception {
    Files.copy(dir.resolve("pki/sample-device.crt"), dir.resolve("pki/sample-device-chain.crt"), java.nio.file.StandardCopyOption.REPLACE_EXISTING);
    assertEquals(1, io.run("doctor", "--json"));
    assertEquals("fail", status("pki.client-chain"));
  }

  @Test
  void singleIntermediateWarns() throws Exception {
    replace("possessio.yaml", "    - pki/device-intermediate-2.crt\n", "");
    io.run("doctor", "--json"); // a CRL da I2 deixa de ter emissora declarada: crl.signature falha, com razão
    assertEquals("warn", status("pki.intermediate-overlap"));
  }

  @Test
  void inventoryAlarmsAtSevenDaysAndWithoutOwner() throws Exception {
    // BK-A41 e BK-A42.
    io.clock = Clock.fixed(TestIo.NOW.plus(Duration.ofDays(24)), ZoneOffset.UTC);
    io.run("doctor", "--json");
    assertEquals("fail", status("inventory.expiry"));
    io.clock = Clock.fixed(TestIo.NOW, ZoneOffset.UTC);
    replace("possessio.yaml", "    owner: lab\n", "");
    io.run("doctor", "--json");
    assertEquals("fail", status("inventory.owner"));
  }

  @Test
  void tagOnlyImageFailsInProduction() throws Exception {
    replace("possessio.yaml", "profile: lab", "profile: production");
    io.run("doctor", "--json");
    assertEquals("fail", status("images.digest"));
  }

  @Test
  void imageDigestOutsideTheLockFails() throws Exception {
    // BK-L42: com lock, cada imagem é um digest do lock.
    Files.writeString(dir.resolve("possessio.lock"), LockTest.sampleLock());
    replace("compose.yaml", "image: redis:7.4", "image: \"registry.example.com/redis@" + LockTest.digest('9') + "\"");
    io.run("doctor", "--json");
    assertEquals("fail", status("images.lock"));
  }

  @Test
  void gateConfigOutOfSyncFails() throws Exception {
    replace("possessio-gate.json", "\"mode\":\"monitor\"", "\"mode\":\"off\"");
    assertEquals(1, io.run("doctor", "--json"));
    assertEquals("fail", status("gate.config-sync"));
  }

  @SuppressWarnings("unchecked")
  @Test
  void modeReportListsOwnerAndDaysToExpiry() {
    // BK-L24.
    io.run("doctor", "--json");
    List<Object> routes = (List<Object>) json().get("routes");
    Map<String, Object> legacy = (Map<String, Object>) routes.stream()
        .filter(r -> ((Map<String, Object>) r).get("host").equals("legacy.example.com")).findFirst().orElseThrow();
    assertEquals("monitor", legacy.get("mode"));
    assertEquals("team-legacy", legacy.get("owner"));
    assertEquals(14L, legacy.get("days_to_expiry"));
    assertEquals(null, legacy.get("would_deny_rate"));
    io.run("doctor");
    assertTrue(io.out().contains("legacy.example.com/v1"), io.out());
    assertTrue(io.out().contains("team-legacy"), io.out());
  }

  @Test
  void monitorCloseToExpiryWarns() {
    io.clock = Clock.fixed(TestIo.NOW.plus(Duration.ofDays(8)), ZoneOffset.UTC);
    io.run("doctor", "--json");
    assertEquals("warn", status("modes.expiry"));
  }

  @Test
  void clockDriftOnADeclaredComponentFails() throws Exception {
    // BK-L20 e BK-E47: desvio acima de 2 s.
    HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
    server.createContext("/", ex -> {
      ex.getResponseHeaders().add("Date", DateTimeFormatter.RFC_1123_DATE_TIME.format(
          java.time.ZonedDateTime.ofInstant(TestIo.NOW.plusSeconds(10), ZoneOffset.UTC)));
      ex.sendResponseHeaders(204, -1);
      ex.close();
    });
    server.start();
    try {
      Files.writeString(dir.resolve("possessio.yaml"), Files.readString(dir.resolve("possessio.yaml"))
          + "components:\n  - name: gate\n    clock_url: http://127.0.0.1:" + server.getAddress().getPort() + "/healthz\n");
      assertEquals(1, io.run("doctor", "--json"));
      assertEquals("fail", status("clock.drift"));
    } finally {
      server.stop(0);
    }
  }

  @Test
  void clockCheckIsSkippedWithoutDeclaredComponents() {
    io.run("doctor", "--json");
    assertEquals("skip", status("clock.drift"));
  }

  @Test
  void missingConfigurationIsAUsageError() throws Exception {
    Files.delete(dir.resolve("possessio.yaml"));
    assertEquals(2, io.run("doctor"));
  }

  @Test
  void doctorChangesNothing() throws Exception {
    // BK-L20: só leitura.
    Map<String, String> before = snapshot();
    io.run("doctor", "--json");
    assertEquals(before, snapshot());
  }

  Map<String, String> snapshot() throws Exception {
    Map<String, String> m = new java.util.TreeMap<>();
    try (var s = Files.walk(dir)) {
      for (Path p : s.filter(Files::isRegularFile).toList()) {
        m.put(dir.relativize(p).toString(), Files.getLastModifiedTime(p) + ":" + Stack.sha256Hex(Files.readAllBytes(p)));
      }
    }
    return m;
  }

  @Test
  void humanOutputHasNoSecretsOrKeys() throws Exception {
    // BK-L25.
    io.run("doctor");
    String out = io.out() + io.err();
    assertFalse(out.contains("PRIVATE KEY"));
    for (String line : Files.readAllLines(dir.resolve(".env"))) {
      if (line.contains("=")) assertFalse(out.contains(line.substring(line.indexOf('=') + 1)));
    }
  }
}

// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only
package dev.possessio.cli;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermission;
import java.time.LocalDate;
import java.util.List;
import java.util.Map;
import java.util.stream.Stream;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class InitTest {
  @TempDir Path dir;

  static String read(Path p) throws Exception { return Files.readString(p); }

  @SuppressWarnings("unchecked")
  static Map<String, Object> m(Object o) { return (Map<String, Object>) o; }

  @Test
  void labProfileGeneratesTheWholeStack() throws Exception {
    // BK-L10.
    TestIo io = new TestIo(dir);
    assertEquals(0, io.run("init", "--profile", "lab", "--host", "api.example.com"), io.err());
    Map<String, Object> compose = Yaml.parseMap(read(dir.resolve("compose.yaml")));
    Map<String, Object> services = m(compose.get("services"));
    for (String s : List.of("gate", "redis", "postgres", "keycloak", "step-ca", "envoy", "sample-api", "sample-web")) {
      assertTrue(services.containsKey(s), "service " + s);
    }
    assertTrue(Files.exists(dir.resolve("possessio-gate.json")));
    assertTrue(Files.exists(dir.resolve("envoy/envoy.yaml")));
    assertTrue(Files.exists(dir.resolve("mobile/possessio-app.json")));
    assertTrue(Files.exists(dir.resolve("step-ca/config/ca.json")));
    assertTrue(Files.exists(dir.resolve("pki/device-intermediate-1.crt")));
    assertTrue(Files.exists(dir.resolve("pki/device-intermediate-2.crt")));
    Config cfg = Config.load(dir.resolve("possessio.yaml"), LocalDate.of(2026, 11, 28));
    assertEquals("lab", cfg.profile());
    assertEquals(Config.Mode.ENFORCE, cfg.routes().get(0).mode()); // BK-L13
  }

  @Test
  void generatedFilesHoldNoSecretsAndEnvIsIgnoredByGit() throws Exception {
    // BK-L14: segredos só no .env (fora do Git) ou em secrets/ (fora do Git).
    TestIo io = new TestIo(dir);
    assertEquals(0, io.run("init", "--profile", "lab"), io.err());
    String env = read(dir.resolve(".env"));
    List<String> secrets = env.lines().filter(l -> l.contains("=")).map(l -> l.substring(l.indexOf('=') + 1)).toList();
    assertFalse(secrets.isEmpty());
    for (String s : secrets) assertTrue(s.length() >= 24, "random secret");
    String gitignore = read(dir.resolve(".gitignore"));
    assertTrue(gitignore.lines().anyMatch(l -> l.equals(".env")));
    assertTrue(gitignore.lines().anyMatch(l -> l.equals("secrets/")));
    try (Stream<Path> files = Files.walk(dir)) {
      for (Path p : files.filter(Files::isRegularFile).toList()) {
        String rel = dir.relativize(p).toString();
        if (rel.equals(".env") || rel.startsWith("secrets/")) continue;
        String text = read(p);
        assertFalse(text.contains("PRIVATE KEY"), rel + " holds a private key");
        for (String s : secrets) assertFalse(text.contains(s), rel + " holds a secret from .env");
      }
    }
    assertEquals(java.util.Set.of(PosixFilePermission.OWNER_READ, PosixFilePermission.OWNER_WRITE),
        Files.getPosixFilePermissions(dir.resolve(".env")));
    assertTrue(Files.exists(dir.resolve("secrets/edge-server.key")));
  }

  @Test
  void existingGitignoreIsKeptAndExtendedOnce() throws Exception {
    Files.writeString(dir.resolve(".gitignore"), "node_modules/\n");
    TestIo io = new TestIo(dir);
    assertEquals(0, io.run("init", "--profile", "lab"), io.err());
    String g = read(dir.resolve(".gitignore"));
    assertTrue(g.startsWith("node_modules/\n"));
    assertEquals(1, g.lines().filter(".env"::equals).count());
  }

  @Test
  void refusesToOverwriteAnExistingConfiguration() throws Exception {
    TestIo io = new TestIo(dir);
    assertEquals(0, io.run("init", "--profile", "lab"));
    assertNotEquals(0, io.run("init", "--profile", "lab"));
    assertTrue(io.err().contains("--force"), io.err());
  }

  @Test
  void envoyFailsClosedAndStripsIdentityHeaders() throws Exception {
    // BK-L21 (o que o doctor verifica) e BK-X13 (cabeçalhos de identidade de fora são removidos).
    TestIo io = new TestIo(dir);
    assertEquals(0, io.run("init", "--profile", "lab"), io.err());
    String envoy = read(dir.resolve("envoy/envoy.yaml"));
    assertTrue(envoy.contains("failure_mode_allow: false"));
    assertTrue(envoy.contains("forward_client_cert_details: SANITIZE_SET"));
    for (String h : List.of("possessio-context", "x-possessio-user", "x-possessio-device", "x-possessio-mode")) {
      assertTrue(envoy.contains(h), h);
    }
  }

  @Test
  void adoptGeneratesAMonitorRouteWithOwnerAndFourteenDays() throws Exception {
    // BK-L13 e BK-L33.
    TestIo io = new TestIo(dir);
    assertEquals(0, io.run("init", "--profile", "lab", "--adopt", "https://legacy.example.com/v1/accounts", "--owner", "team-accounts"), io.err());
    Config cfg = Config.load(dir.resolve("possessio.yaml"), LocalDate.of(2026, 11, 28));
    Config.Route r = cfg.routes().stream().filter(x -> x.host().equals("legacy.example.com")).findFirst().orElseThrow();
    assertEquals(Config.Mode.MONITOR, r.mode());
    assertEquals("team-accounts", r.owner().orElseThrow());
    assertEquals(LocalDate.of(2026, 12, 12), r.expires().orElseThrow());
    assertEquals("/v1/accounts", r.path());
    String gate = read(dir.resolve("possessio-gate.json"));
    assertTrue(gate.contains("\"mode\":\"monitor\""), gate);
    assertTrue(gate.contains("\"expiresAt\":\"2026-12-12T00:00:00Z\""), gate);
    assertTrue(gate.contains("\"match\":\"/v1/accounts/**\""), gate);
  }

  @Test
  void adoptWithoutOwnerAsksAndRefusesAnEmptyAnswer() {
    TestIo io = new TestIo(dir);
    io.stdin = "\n";
    assertNotEquals(0, io.run("init", "--profile", "lab", "--adopt", "https://legacy.example.com/"));
    assertTrue(io.err().contains("owner"), io.err());
    io.stdin = "team-legacy\n";
    assertEquals(0, io.run("init", "--profile", "lab", "--adopt", "https://legacy.example.com/"), io.err());
  }

  @Test
  void adoptExpiryAboveThirtyDaysIsRefused() {
    TestIo io = new TestIo(dir);
    assertNotEquals(0, io.run("init", "--profile", "lab", "--adopt", "https://legacy.example.com/", "--owner", "t", "--expires-days", "31"));
  }

  @Test
  void layoutL2AddsTheHopMtlsFromTheBalancer() throws Exception {
    // BK-L15.
    TestIo io = new TestIo(dir);
    assertEquals(0, io.run("init", "--profile", "lab", "--layout", "l2"), io.err());
    String envoy = read(dir.resolve("envoy/envoy.yaml"));
    assertTrue(envoy.contains("require_client_certificate: true"));
    assertTrue(envoy.contains("forward_client_cert_details: FORWARD_ONLY"));
    assertTrue(Files.exists(dir.resolve("pki/hop-ca.crt")));
    assertTrue(Files.exists(dir.resolve("pki/balancer-client.crt")));
    assertEquals("l2", Config.load(dir.resolve("possessio.yaml"), LocalDate.of(2026, 11, 28)).layout());
  }

  @Test
  void unknownLayoutIsRefused() {
    TestIo io = new TestIo(dir);
    assertNotEquals(0, io.run("init", "--profile", "lab", "--layout", "l9"));
  }

  @Test
  void productionWithoutKmsStops() {
    // BK-L11 e critério de aceite 2.
    TestIo io = new TestIo(dir);
    assertEquals(2, io.run("init", "--profile", "production"));
    assertTrue(io.err().contains("KMS"), io.err());
    assertFalse(Files.exists(dir.resolve("compose.yaml")));
    assertEquals(2, io.run("init", "--profile", "production", "--kms-ca", "awskms:key-id=ca"));
  }

  @Test
  void productionRefusesAMalformedKmsReference() {
    TestIo io = new TestIo(dir);
    assertEquals(2, io.run("init", "--profile", "production", "--kms-ca", "/tmp/ca.key", "--kms-assertion", "awskms:key-id=a"));
  }

  @Test
  void productionWithoutLockStops() {
    // BK-L42: produção só referencia digests do possessio.lock.
    TestIo io = new TestIo(dir);
    assertEquals(2, io.run("init", "--profile", "production", "--kms-ca", "awskms:key-id=ca", "--kms-assertion", "awskms:key-id=as"));
    assertTrue(io.err().contains("possessio.lock"), io.err());
  }

  @Test
  void productionReferencesOnlyDigestsAndExternalSecrets() throws Exception {
    // BK-L11, BK-L42 e critério de aceite 6.
    Files.writeString(dir.resolve("possessio.lock"), LockTest.sampleLock());
    TestIo io = new TestIo(dir);
    assertEquals(0, io.run("init", "--profile", "production", "--kms-ca", "awskms:key-id=ca", "--kms-assertion", "pkcs11:token=gate;object=assertion"), io.err());
    Map<String, Object> compose = Yaml.parseMap(read(dir.resolve("compose.yaml")));
    Lock lock = Lock.parse(read(dir.resolve("possessio.lock")));
    for (Object svc : m(compose.get("services")).values()) {
      String image = String.valueOf(m(svc).get("image"));
      assertTrue(image.contains("@sha256:"), image);
      assertTrue(lock.components().stream().anyMatch(c -> image.equals(c.reference())), image);
    }
    assertFalse(m(compose.get("services")).containsKey("sample-api"));
    for (Object s : m(compose.get("secrets")).values()) assertEquals(true, m(s).get("external"));
    assertFalse(Files.exists(dir.resolve("secrets")));
    assertFalse(Files.exists(dir.resolve("pki")));
    assertFalse(Files.exists(dir.resolve(".env")) && read(dir.resolve(".env")).contains("PASSWORD="));
    String yaml = read(dir.resolve("possessio.yaml"));
    assertTrue(yaml.contains("awskms:key-id=ca"));
    String ca = read(dir.resolve("step-ca/config/ca.json"));
    assertTrue(ca.contains("awskms:key-id=ca"), ca);
  }

  @Test
  void productionNeverUsesPreviewChannel() {
    // BK-L40.
    TestIo io = new TestIo(dir);
    assertEquals(2, io.run("init", "--profile", "production", "--channel", "preview", "--kms-ca", "awskms:key-id=ca", "--kms-assertion", "awskms:key-id=as"));
  }
}

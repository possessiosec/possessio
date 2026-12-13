// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only
package dev.possessio.cli;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;
import java.util.function.Consumer;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * Critério 1 do hardening §4 (BK-H11, BK-H12, BK-H21, BK-H31, BK-H33): o {@code doctor} falha para contêiner da
 * suíte como root, com raiz gravável, com capabilities ou por tag, e relata Tetragon, Falco e Shirudo.
 */
class ContainerDoctorTest {
  static final String DIGEST = "sha256:" + "a".repeat(64);
  @TempDir Path dir;
  @TempDir Path host;
  TestIo io;

  @BeforeEach
  void lab() {
    io = new TestIo(dir);
    assertEquals(0, io.run("init", "--profile", "lab", "--adopt", "https://legacy.example.com/v1", "--owner", "team-legacy"), io.err());
  }

  int doctor(String... extra) {
    String[] args = new String[3 + extra.length];
    args[0] = "doctor";
    args[1] = "--json";
    args[2] = "--host-root=" + host;
    System.arraycopy(extra, 0, args, 3, extra.length);
    return io.run(args);
  }

  @SuppressWarnings("unchecked")
  Map<String, Object> check(String id) {
    Map<String, Object> m = (Map<String, Object>) new JsonIn(io.out()).parse();
    for (Object o : (List<Object>) m.get("checks")) {
      Map<String, Object> c = (Map<String, Object>) o;
      if (c.get("id").equals(id)) return c;
    }
    return Map.of("status", "absent", "message", "");
  }

  String status(String id) { return (String) check(id).get("status"); }

  String message(String id) { return (String) check(id).get("message"); }

  @SuppressWarnings("unchecked")
  void editService(String name, Consumer<Map<String, Object>> edit) throws Exception {
    Path p = dir.resolve("compose.yaml");
    Map<String, Object> compose = Yaml.parseMap(Files.readString(p));
    edit.accept((Map<String, Object>) ((Map<String, Object>) compose.get("services")).get(name));
    Files.writeString(p, Yaml.emit(compose));
  }

  Path inspect(String json) throws Exception {
    Path p = dir.resolve("inspect.json");
    Files.writeString(p, json);
    return p;
  }

  static String container(String name, String image, String user, boolean readOnly, String capDrop, String capAdd,
                          String securityOpt, boolean privileged, String component) {
    String labels = component == null ? "{}" : "{\"possessio.component\":\"" + component + "\"}";
    return "{\"Name\":\"/" + name + "\",\"Config\":{\"Image\":\"" + image + "\",\"User\":\"" + user + "\",\"Labels\":" + labels + "},"
        + "\"HostConfig\":{\"ReadonlyRootfs\":" + readOnly + ",\"Privileged\":" + privileged + ",\"CapDrop\":" + capDrop
        + ",\"CapAdd\":" + capAdd + ",\"SecurityOpt\":" + securityOpt + "}}";
  }

  static String hardened(String name, String image, String component) {
    return container(name, image, "65532:65532", true, "[\"ALL\"]", "null", "[\"no-new-privileges:true\"]", false, component);
  }

  @Test
  void generatedLabStackIsHardenedForSuiteContainers() {
    assertEquals(0, doctor(), io.out() + io.err());
    assertEquals("pass", status("container.user"));
    assertEquals("pass", status("container.read-only"));
    assertEquals("pass", status("container.capabilities"));
    assertEquals("pass", status("container.no-new-privileges"));
    // Terceiros sem o mesmo endurecimento são aviso, não falha (BK-H23 vale para eles, BK-H11 é meta).
    assertEquals("warn", status("container.third-party"));
  }

  @Test
  void suiteContainerAsRootFails() throws Exception {
    editService("gate", s -> s.put("user", "0:0"));
    assertEquals(1, doctor());
    assertEquals("fail", status("container.user"));
    assertTrue(message("container.user").contains("gate"), message("container.user"));
  }

  @Test
  void suiteContainerWithoutUserFails() throws Exception {
    editService("gate", s -> s.remove("user"));
    assertEquals(1, doctor());
    assertEquals("fail", status("container.user"));
  }

  @Test
  void writableRootFilesystemFails() throws Exception {
    editService("gate", s -> s.remove("read_only"));
    assertEquals(1, doctor());
    assertEquals("fail", status("container.read-only"));
  }

  @Test
  void capabilitiesNotDroppedFail() throws Exception {
    editService("gate", s -> s.remove("cap_drop"));
    assertEquals(1, doctor());
    assertEquals("fail", status("container.capabilities"));
  }

  @Test
  void addedCapabilityFails() throws Exception {
    editService("gate", s -> s.put("cap_add", List.of("SYS_ADMIN")));
    assertEquals(1, doctor());
    assertEquals("fail", status("container.capabilities"));
    assertTrue(message("container.capabilities").contains("SYS_ADMIN"));
  }

  @Test
  void netBindServiceIsTheOnlyAllowedCapability() throws Exception {
    editService("gate", s -> s.put("cap_add", List.of("NET_BIND_SERVICE")));
    assertEquals(0, doctor(), io.out());
    assertEquals("pass", status("container.capabilities"));
  }

  @Test
  void missingNoNewPrivilegesAndUnconfinedSeccompFail() throws Exception {
    editService("gate", s -> s.put("security_opt", List.of("seccomp=unconfined")));
    assertEquals(1, doctor());
    assertEquals("fail", status("container.no-new-privileges"));
    assertEquals("fail", status("container.seccomp"));
  }

  @Test
  void privilegedSuiteContainerFails() throws Exception {
    editService("gate", s -> s.put("privileged", true));
    assertEquals(1, doctor());
    assertEquals("fail", status("container.capabilities"));
  }

  @Test
  void runningSuiteContainerAsRootWithWritableRootFails() throws Exception {
    Path p = inspect("[" + container("possessio-gate-1", "registry.example.com/possessio/gate@" + DIGEST, "", false,
        "null", "null", "null", false, "gate") + "]");
    assertEquals(1, doctor("--inspect", p.toString()));
    assertEquals("fail", status("running.user"));
    assertEquals("fail", status("running.read-only"));
    assertEquals("fail", status("running.capabilities"));
    assertEquals("fail", status("running.no-new-privileges"));
    assertTrue(message("running.user").contains("possessio-gate-1"));
  }

  @Test
  void runningHardenedSuiteContainerPasses() throws Exception {
    Path p = inspect("[" + hardened("possessio-gate-1", "registry.example.com/possessio/gate@" + DIGEST, "gate") + "]");
    assertEquals(0, doctor("--inspect", p.toString()), io.out());
    assertEquals("pass", status("running.user"));
    assertEquals("pass", status("running.read-only"));
    assertEquals("pass", status("running.image-digest"));
  }

  @Test
  void runningSuiteImageByTagFailsInProductionAndWarnsInLab() throws Exception {
    Path p = inspect("[" + hardened("possessio-gate-1", "registry.example.com/possessio/gate:1.0", "gate") + "]");
    doctor("--inspect", p.toString());
    assertEquals("warn", status("running.image-digest"));
    Path y = dir.resolve("possessio.yaml");
    Files.writeString(y, Files.readString(y).replace("profile: lab", "profile: production"));
    assertEquals(1, doctor("--inspect", p.toString()));
    assertEquals("fail", status("running.image-digest"));
  }

  @Test
  void suiteIsRecognizedByImageNameWithoutLabel() throws Exception {
    Path p = inspect("[" + container("x", "registry.example.com/possessio/enroll@" + DIGEST, "root", true,
        "[\"ALL\"]", "null", "[\"no-new-privileges:true\"]", false, null) + "]");
    assertEquals(1, doctor("--inspect", p.toString()));
    assertEquals("fail", status("running.user"));
  }

  @Test
  void runningThirdPartyAsRootIsAWarning() throws Exception {
    Path p = inspect("[" + container("redis-1", "cgr.dev/chainguard/redis@" + DIGEST, "0", false,
        "null", "null", "null", false, null) + "]");
    assertEquals(0, doctor("--inspect", p.toString()), io.out());
    assertEquals("warn", status("running.third-party"));
  }

  @Test
  void unreadableInspectFails() throws Exception {
    Path p = inspect("{not json");
    assertEquals(1, doctor("--inspect", p.toString()));
    assertEquals("fail", status("running.inspect"));
  }

  @Test
  void runtimeAgentsAbsentAreReported() throws Exception {
    assertEquals(0, doctor());
    assertEquals("info", status("runtime.tetragon"));
    assertTrue(message("runtime.tetragon").contains("absent"));
    assertEquals("info", status("runtime.falco"));
    assertEquals("info", status("runtime.shirudo"));
    assertTrue(message("runtime.shirudo").contains("absent"));
    assertEquals("BK-H33", check("runtime.shirudo").get("rule"));
  }

  @Test
  void productionWithoutTetragonWarns() throws Exception {
    Path y = dir.resolve("possessio.yaml");
    Files.writeString(y, Files.readString(y).replace("profile: lab", "profile: production"));
    doctor();
    assertEquals("warn", status("runtime.tetragon"));
  }

  @Test
  void runtimeAgentsDetectedOnTheHost() throws Exception {
    Files.createDirectories(host.resolve("var/run/cilium/tetragon"));
    Files.writeString(host.resolve("var/run/cilium/tetragon/tetragon.sock"), "");
    Files.createDirectories(host.resolve("etc/falco"));
    Files.writeString(host.resolve("etc/falco/falco.yaml"), "");
    Files.createDirectories(host.resolve("etc/shirudo"));
    assertEquals(0, doctor(), io.out());
    assertEquals("pass", status("runtime.tetragon"));
    assertTrue(message("runtime.tetragon").contains("detected"));
    assertEquals("info", status("runtime.falco"));
    assertTrue(message("runtime.falco").contains("detected"));
    // Shirudo é integração futura: só "detected"/"absent", nunca falha nem passa (BK-H33).
    assertEquals("info", status("runtime.shirudo"));
    assertTrue(message("runtime.shirudo").contains("detected"));
  }

  @Test
  void runtimeAgentsDetectedAsContainers() throws Exception {
    Path p = inspect("[" + hardened("tetragon-abc", "quay.io/cilium/tetragon@" + DIGEST, null) + "]");
    doctor("--inspect", p.toString());
    assertTrue(message("runtime.tetragon").contains("detected"), message("runtime.tetragon"));
  }
}

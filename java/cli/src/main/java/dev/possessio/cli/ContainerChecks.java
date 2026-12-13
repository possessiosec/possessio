// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only
package dev.possessio.cli;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.TimeUnit;

/**
 * Verificações de runtime do {@code doctor} (BK-H11, BK-H12, BK-H21, BK-H31, BK-H33; critério 1 do hardening §4):
 * o compose declarado e, com {@code --inspect} ou {@code --probe}, os contêineres em execução. Contêiner da suíte
 * fora do endurecimento é falha; terceiro é aviso. Tetragon, Falco e Shirudo são só relatados.
 */
final class ContainerChecks {
  private ContainerChecks() {}

  /** Serviços que a suíte constrói (o resto do compose são terceiros: Redis, PostgreSQL, Keycloak, step-ca, Envoy). */
  static final Set<String> SUITE = Set.of("gate", "enroll", "pki", "guard", "deceive", "updater", "cli");

  static final List<String> TETRAGON = List.of("var/run/cilium/tetragon/tetragon.sock", "var/run/tetragon/tetragon.sock",
      "sys/fs/bpf/tetragon", "etc/tetragon");
  static final List<String> FALCO = List.of("etc/falco/falco.yaml", "run/falco/falco.sock", "var/run/falco");
  // Shirudo (BK-H33): caminhos presumidos, o projeto ainda não foi lido; integração futura.
  static final List<String> SHIRUDO = List.of("etc/shirudo", "var/run/shirudo", "run/shirudo", "opt/shirudo");

  /** O que importa de um contêiner, declarado ou em execução. */
  record Unit(String name, String image, String component, Object user, boolean readOnly, boolean privileged,
              List<String> capDrop, List<String> capAdd, List<String> securityOpt) {
    boolean suite() {
      return component != null || SUITE.contains(name) || image.contains("/possessio/") || image.startsWith("possessio/");
    }

    Optional<String> rootIssue() {
      String u = user == null ? "" : user.toString().strip();
      String uid = u.contains(":") ? u.substring(0, u.indexOf(':')) : u;
      if (u.isEmpty()) return Optional.of("no user (image default, root unless the image says otherwise)");
      if (uid.equals("0") || uid.equals("root")) return Optional.of("runs as " + u);
      return Optional.empty();
    }

    Optional<String> capIssue() {
      if (privileged) return Optional.of("privileged");
      if (capDrop.stream().noneMatch(c -> c.equalsIgnoreCase("ALL"))) return Optional.of("cap_drop without ALL");
      List<String> extra = capAdd.stream().filter(c -> !c.equalsIgnoreCase("NET_BIND_SERVICE")).toList();
      return extra.isEmpty() ? Optional.empty() : Optional.of("cap_add " + extra);
    }

    boolean noNewPrivileges() {
      return securityOpt.stream().anyMatch(o -> o.matches("no-new-privileges(:true|=true)?"));
    }

    boolean seccompUnconfined() {
      return securityOpt.stream().anyMatch(o -> o.toLowerCase(Locale.ROOT).matches("seccomp[:=]unconfined"));
    }
  }

  static List<String> strings(Object o) {
    List<String> out = new ArrayList<>();
    if (o instanceof List<?> l) for (Object x : l) if (x != null) out.add(x.toString());
    return out;
  }

  static String label(Object labels) {
    if (labels instanceof Map<?, ?> m && m.get("possessio.component") != null) return m.get("possessio.component").toString();
    for (String s : strings(labels)) if (s.startsWith("possessio.component=")) return s.substring(20);
    return null;
  }

  // ---------------------------------------------------------------- compose declarado

  static List<Unit> fromCompose(Map<String, Object> compose) {
    List<Unit> out = new ArrayList<>();
    if (!(compose.get("services") instanceof Map<?, ?> services)) return out;
    for (Map.Entry<?, ?> e : services.entrySet()) {
      if (!(e.getValue() instanceof Map<?, ?> s)) continue;
      out.add(new Unit(e.getKey().toString(), String.valueOf(s.get("image")), label(s.get("labels")), s.get("user"),
          Boolean.TRUE.equals(s.get("read_only")), Boolean.TRUE.equals(s.get("privileged")),
          strings(s.get("cap_drop")), strings(s.get("cap_add")), strings(s.get("security_opt"))));
    }
    return out;
  }

  static List<DoctorChecks.Result> compose(DoctorChecks.Ctx c) {
    String composeFile = Config.str(c.config().raw(), "compose").orElse("compose.yaml");
    Path p = c.file(composeFile);
    if (!Files.exists(p)) return List.of(DoctorChecks.skip("container.user", "BK-H12", "no " + composeFile));
    Map<String, Object> compose;
    try {
      compose = Yaml.parseMap(Files.readString(p, StandardCharsets.UTF_8));
    } catch (IOException | RuntimeException e) {
      return List.of(DoctorChecks.fail("container.user", "BK-H12", composeFile + " unreadable: " + e.getMessage()));
    }
    return judge("container", fromCompose(compose), c.lab(), false);
  }

  // ---------------------------------------------------------------- contêineres em execução

  @SuppressWarnings("unchecked")
  static List<Unit> fromInspect(String json) {
    Object root = new JsonIn(json).parse();
    if (!(root instanceof List<?> list)) throw new JsonIn.JsonException("docker inspect output is not an array");
    List<Unit> out = new ArrayList<>();
    for (Object o : list) {
      if (!(o instanceof Map<?, ?> raw)) continue;
      Map<String, Object> m = (Map<String, Object>) raw;
      Map<String, Object> cfg = m.get("Config") instanceof Map<?, ?> x ? (Map<String, Object>) x : Map.of();
      Map<String, Object> host = m.get("HostConfig") instanceof Map<?, ?> x ? (Map<String, Object>) x : Map.of();
      String name = String.valueOf(m.getOrDefault("Name", "?")).replaceFirst("^/", "");
      out.add(new Unit(name, String.valueOf(cfg.getOrDefault("Image", "")), label(cfg.get("Labels")), cfg.get("User"),
          Boolean.TRUE.equals(host.get("ReadonlyRootfs")), Boolean.TRUE.equals(host.get("Privileged")),
          strings(host.get("CapDrop")), strings(host.get("CapAdd")), strings(host.get("SecurityOpt"))));
    }
    return out;
  }

  /** {@code docker inspect} de todos os contêineres em execução, só com {@code --probe}; vazio sem docker. */
  static Optional<String> dockerInspect() {
    Optional<Path> docker = Executables.resolve("docker");
    if (docker.isEmpty()) return Optional.empty();
    String bin = docker.get().toString();
    try {
      Process ps = new ProcessBuilder(bin, "ps", "-q").redirectErrorStream(true).start();
      String ids = new String(ps.getInputStream().readAllBytes(), StandardCharsets.UTF_8).strip();
      if (!ps.waitFor(10, TimeUnit.SECONDS) || ps.exitValue() != 0) return Optional.empty();
      if (ids.isEmpty()) return Optional.of("[]");
      List<String> cmd = new ArrayList<>(List.of(bin, "inspect"));
      cmd.addAll(List.of(ids.split("\\s+")));
      Process in = new ProcessBuilder(cmd).start();
      String out = new String(in.getInputStream().readAllBytes(), StandardCharsets.UTF_8);
      if (!in.waitFor(10, TimeUnit.SECONDS) || in.exitValue() != 0) return Optional.empty();
      return Optional.of(out);
    } catch (IOException e) {
      return Optional.empty();
    } catch (InterruptedException e) {
      Thread.currentThread().interrupt();
      return Optional.empty();
    }
  }

  static List<DoctorChecks.Result> running(DoctorChecks.Ctx c, Optional<String> inspectJson) {
    if (inspectJson.isEmpty()) return List.of();
    try {
      return judge("running", fromInspect(inspectJson.get()), c.lab(), true);
    } catch (RuntimeException e) {
      return List.of(DoctorChecks.fail("running.inspect", "BK-H12", "docker inspect output unreadable: " + e.getMessage()));
    }
  }

  // ---------------------------------------------------------------- julgamento comum

  static List<DoctorChecks.Result> judge(String prefix, List<Unit> units, boolean lab, boolean images) {
    List<String> root = new ArrayList<>();
    List<String> writable = new ArrayList<>();
    List<String> caps = new ArrayList<>();
    List<String> nnp = new ArrayList<>();
    List<String> seccomp = new ArrayList<>();
    List<String> tag = new ArrayList<>();
    List<String> third = new ArrayList<>();
    int suite = 0;
    for (Unit u : units) {
      List<String> issues = new ArrayList<>();
      u.rootIssue().ifPresent(i -> issues.add("root: " + i));
      if (!u.readOnly()) issues.add("writable root filesystem");
      u.capIssue().ifPresent(i -> issues.add("capabilities: " + i));
      if (!u.noNewPrivileges()) issues.add("no no-new-privileges");
      if (u.seccompUnconfined()) issues.add("seccomp unconfined");
      boolean byTag = images && !u.image().matches(".*@sha256:[0-9a-f]{64}");
      if (!u.suite()) {
        if (!issues.isEmpty()) third.add(u.name() + " (" + String.join(", ", issues) + ")");
        continue;
      }
      suite++;
      u.rootIssue().ifPresent(i -> root.add(u.name() + ": " + i));
      if (!u.readOnly()) writable.add(u.name());
      u.capIssue().ifPresent(i -> caps.add(u.name() + ": " + i));
      if (!u.noNewPrivileges()) nnp.add(u.name());
      if (u.seccompUnconfined()) seccomp.add(u.name());
      if (byTag) tag.add(u.name() + "=" + u.image());
    }
    String what = prefix.equals("running") ? "running suite container(s)" : "suite service(s) in compose";
    List<DoctorChecks.Result> out = new ArrayList<>();
    out.add(verdict(prefix + ".user", "BK-H11", root, suite + " " + what + " run as non-root", "suite container as root: "));
    out.add(verdict(prefix + ".read-only", "BK-H11", writable, "read-only root filesystem", "writable root filesystem: "));
    out.add(verdict(prefix + ".capabilities", "BK-H11", caps, "all capabilities dropped", "capabilities not dropped: "));
    out.add(verdict(prefix + ".no-new-privileges", "BK-H11", nnp, "no-new-privileges set", "without no-new-privileges: "));
    out.add(verdict(prefix + ".seccomp", "BK-H11", seccomp, "seccomp not disabled", "seccomp unconfined: "));
    if (images) {
      if (tag.isEmpty()) out.add(DoctorChecks.pass(prefix + ".image-digest", "BK-H21", "running suite images by digest"));
      else if (lab) out.add(DoctorChecks.warn(prefix + ".image-digest", "BK-H21", "lab suite images by tag: " + tag));
      else out.add(DoctorChecks.fail(prefix + ".image-digest", "BK-H21", "suite images by tag: " + tag));
    }
    out.add(third.isEmpty() ? DoctorChecks.pass(prefix + ".third-party", "BK-H11", "third-party containers hardened")
        : DoctorChecks.warn(prefix + ".third-party", "BK-H11", "third-party containers without the suite hardening: " + third));
    return out;
  }

  static DoctorChecks.Result verdict(String id, String rule, List<String> bad, String ok, String failPrefix) {
    return bad.isEmpty() ? DoctorChecks.pass(id, rule, ok) : DoctorChecks.fail(id, rule, failPrefix + bad);
  }

  // ---------------------------------------------------------------- agentes de runtime

  static Optional<String> detected(Path hostRoot, List<String> paths, List<Unit> containers, String name) {
    for (String p : paths) if (Files.exists(hostRoot.resolve(p))) return Optional.of("/" + p);
    for (Unit u : containers) {
      if (u.name().toLowerCase(Locale.ROOT).contains(name) || u.image().toLowerCase(Locale.ROOT).contains("/" + name)) {
        return Optional.of("container " + u.name());
      }
    }
    return Optional.empty();
  }

  static List<DoctorChecks.Result> agents(DoctorChecks.Ctx c, Path hostRoot, Optional<String> inspectJson) {
    List<Unit> containers = List.of();
    if (inspectJson.isPresent()) {
      try {
        containers = fromInspect(inspectJson.get());
      } catch (RuntimeException e) {
        // running.inspect já relata a falha
      }
    }
    List<DoctorChecks.Result> out = new ArrayList<>();
    Optional<String> t = detected(hostRoot, TETRAGON, containers, "tetragon");
    if (t.isPresent()) out.add(DoctorChecks.pass("runtime.tetragon", "BK-H31", "Tetragon detected (" + t.get() + "); load deploy/hardening/tetragon policies"));
    else if (c.lab()) out.add(DoctorChecks.info("runtime.tetragon", "BK-H31", "Tetragon absent (recommended for production)"));
    else out.add(DoctorChecks.warn("runtime.tetragon", "BK-H31", "Tetragon absent: no runtime detection for the suite (Falco accepted where already in use)"));
    Optional<String> f = detected(hostRoot, FALCO, containers, "falco");
    out.add(DoctorChecks.info("runtime.falco", "BK-H31", f.map(x -> "Falco detected (" + x + ")").orElse("Falco absent")));
    Optional<String> s = detected(hostRoot, SHIRUDO, containers, "shirudo");
    out.add(DoctorChecks.info("runtime.shirudo", "BK-H33", s.map(x -> "Shirudo detected (" + x + "); optional future integration, not used")
        .orElse("Shirudo absent (optional future integration)")));
    return out;
  }
}

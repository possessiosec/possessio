// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only
package dev.possessio.cli;

import java.io.IOException;
import java.net.http.HttpClient;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.function.Function;

/**
 * {@code possessio doctor} (BK-L20..L25): lê a configuração e verifica sem mudar nada. Sondas ativas
 * só com {@code --probe} (BK-L22). Saída humana ou {@code --json}, sem segredos, com código de saída
 * diferente de zero em qualquer falha.
 */
final class Doctor {
  static final Set<String> WITH_VALUE = Set.of("config", "dir", "inspect", "host-root");
  static final Set<String> SWITCHES = Set.of("json", "probe");

  private final Cli.Io io;

  Doctor(Cli.Io io) { this.io = io; }

  int run(List<String> argv) throws IOException {
    Args a = new Args(argv, WITH_VALUE, SWITCHES);
    Path dir = a.get("dir").map(io.cwd()::resolve).orElse(io.cwd());
    Path file = dir.resolve(a.get("config").orElse("possessio.yaml"));
    if (!Files.exists(file)) throw new Args.UsageException(file + " not found; run possessio init first");
    Instant now = io.clock().instant();
    Config config = Config.load(file, Stack.today(now));
    HttpClient http = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(3)).followRedirects(HttpClient.Redirect.NEVER).build();
    DoctorChecks.Ctx ctx = new DoctorChecks.Ctx(file.getParent(), config, now, http);

    List<DoctorChecks.Result> results = new ArrayList<>();
    List<Function<DoctorChecks.Ctx, List<DoctorChecks.Result>>> checks = List.of(
        DoctorChecks::crl, DoctorChecks::chain, DoctorChecks::inventory, DoctorChecks::adapters,
        DoctorChecks::images, DoctorChecks::modes, DoctorChecks::gateSync, SyncChecks::run, DoctorChecks::clock);
    for (var check : checks) {
      try {
        results.addAll(check.apply(ctx));
      } catch (RuntimeException e) {
        // Falha fechada: uma verificação que quebra é uma verificação que falhou.
        results.add(DoctorChecks.fail("doctor.internal", "BK-L25", e.getClass().getSimpleName() + ": " + e.getMessage()));
      }
    }
    // BK-H11, BK-H12, BK-H31, BK-H33: endurecimento declarado e, com --inspect ou --probe, o que está rodando.
    Optional<String> inspect = Optional.empty();
    if (a.get("inspect").isPresent()) {
      Path ip = io.cwd().resolve(a.get("inspect").get());
      if (!Files.exists(ip)) throw new Args.UsageException(ip + " not found");
      inspect = Optional.of(Files.readString(ip, java.nio.charset.StandardCharsets.UTF_8));
    } else if (a.has("probe")) {
      inspect = ContainerChecks.dockerInspect();
    }
    Path hostRoot = a.get("host-root").map(io.cwd()::resolve).orElse(Path.of("/"));
    results.addAll(ContainerChecks.compose(ctx));
    results.addAll(ContainerChecks.running(ctx, inspect));
    if (inspect.isEmpty()) {
      results.add(DoctorChecks.skip("running.containers", "BK-H12", "running containers are checked with --inspect <docker inspect json> or --probe"));
    }
    results.addAll(ContainerChecks.agents(ctx, hostRoot, inspect));
    if (a.has("probe")) {
      results.addAll(new Probes(io, ctx).run());
    } else {
      results.add(DoctorChecks.skip("probe", "BK-L22", "active probes run only with --probe"));
    }
    List<Map<String, Object>> routes = DoctorChecks.modeReport(ctx, Map.of());
    boolean ok = results.stream().allMatch(DoctorChecks.Result::ok);

    if (a.has("json")) {
      Map<String, Object> m = new LinkedHashMap<>();
      m.put("version", Cli.VERSION);
      m.put("profile", config.profile());
      m.put("checked_at", now.toString());
      m.put("ok", ok);
      List<Object> list = new ArrayList<>();
      for (DoctorChecks.Result r : results) list.add(r.toMap());
      m.put("checks", list);
      m.put("routes", routes);
      io.out().println(Redactor.redact(JsonOut.write(m)));
    } else {
      StringBuilder sb = new StringBuilder();
      sb.append("possessio doctor - profile ").append(config.profile()).append(" - ").append(file.getFileName()).append('\n');
      for (DoctorChecks.Result r : results) {
        sb.append(String.format("  %-4s  %-26s %-7s %s%n", r.status().id().toUpperCase(java.util.Locale.ROOT), r.id(), r.rule(), r.message()));
      }
      sb.append("\nroutes (BK-L24)\n");
      for (Map<String, Object> r : routes) {
        sb.append(String.format("  %-40s %-8s owner %-16s %s%n", r.get("host") + "" + r.get("path"), r.get("mode"),
            r.get("owner") == null ? "-" : r.get("owner"),
            r.get("days_to_expiry") == null ? "" : r.get("days_to_expiry") + " d to expiry"
                + (r.get("declared_mode").equals("monitor") ? ", would-deny " + (r.get("would_deny_rate") == null ? "unknown" : r.get("would_deny_rate")) : "")));
      }
      long fails = results.stream().filter(r -> !r.ok()).count();
      sb.append('\n').append(ok ? "ok" : fails + " check(s) failed").append('\n');
      io.out().print(Redactor.redact(sb.toString()));
    }
    return ok ? 0 : 1;
  }
}

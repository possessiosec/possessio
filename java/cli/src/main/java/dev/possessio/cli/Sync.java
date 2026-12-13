// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only
package dev.possessio.cli;

import dev.possessio.cli.sync.BundleSigner;
import dev.possessio.cli.sync.Decision;
import dev.possessio.cli.sync.Floor;
import dev.possessio.cli.sync.State;
import dev.possessio.cli.sync.Verifier;
import dev.possessio.server.Json;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * {@code possessio sync} (control-plane-sync §4 a §6): {@code sign} gera e assina um bundle a partir
 * da configuração local (ou acrescenta a segunda assinatura com {@code --bundle} e {@code
 * --second-signer}), {@code delegate} delega da raiz para a chave do control plane e {@code verify}
 * confere como o gate conferiria. Nada aqui publica: o bundle sai num arquivo.
 */
final class Sync {
  static final String USAGE = String.join("\n",
      "usage: possessio sync <sign|delegate|verify> [options]",
      "  sign      --key k.jwk [--delegation dlg] --org ORG --version N [--policy p.json | --gate-config possessio-gate.json]",
      "            [--jwks j.json] [--crl c.json] [--device-ca ca.pem ...] [--registry-delta d.json] [--issued EPOCH]",
      "            [--valid-for 24h] [--second-signer local.jwk] [--posture normal|paranoia --posture-owner ID --posture-review DAYS]",
      "            --out bundle.json   (entering paranoia: one signature; leaving it: add --second-signer, BK-O11)",
      "  sign      --bundle in.json --second-signer local.jwk --out out.json   (second signature for a loosening)",
      "  delegate  --root root.jwk --key cp.jwk --org ORG [--valid-for 30d] --out cp.dlg",
      "  verify    --bundle b.json --floor floor.json --org ORG [--state s.json | --gate-config possessio-gate.json] [--now EPOCH] [--json]",
      "");

  private final Cli.Io io;

  Sync(Cli.Io io) { this.io = io; }

  int run(List<String> argv) throws IOException {
    if (argv.isEmpty()) {
      io.err().print(USAGE);
      return 2;
    }
    List<String> rest = argv.subList(1, argv.size());
    try {
      return switch (argv.get(0)) {
        case "sign" -> sign(rest);
        case "delegate" -> delegate(rest);
        case "verify" -> verify(rest);
        default -> {
          io.err().print(USAGE);
          yield 2;
        }
      };
    } catch (IllegalArgumentException e) {
      throw new Args.UsageException(e.getMessage());
    }
  }

  private Path path(String p) { return io.cwd().resolve(p); }

  private Map<String, Object> json(String file) throws IOException {
    Path p = path(file);
    if (!Files.exists(p)) throw new Args.UsageException(file + " not found");
    return Json.parseObject(Files.readString(p, StandardCharsets.UTF_8));
  }

  private String required(Args a, String name) {
    return a.get(name).orElseThrow(() -> new Args.UsageException("--" + name + " is required"));
  }

  static Duration duration(String s) {
    try {
      if (s.endsWith("d")) return Duration.ofDays(Long.parseLong(s.substring(0, s.length() - 1)));
      if (s.endsWith("h")) return Duration.ofHours(Long.parseLong(s.substring(0, s.length() - 1)));
      if (s.endsWith("m")) return Duration.ofMinutes(Long.parseLong(s.substring(0, s.length() - 1)));
      return Duration.ofSeconds(Long.parseLong(s));
    } catch (NumberFormatException e) {
      throw new Args.UsageException("invalid duration " + s + " (use 90m, 24h, 30d or seconds)");
    }
  }

  private long epoch(Args a, String name) {
    return a.get(name).map(v -> {
      try {
        return Long.parseLong(v);
      } catch (NumberFormatException e) {
        throw new Args.UsageException("--" + name + " must be Unix seconds");
      }
    }).orElse(io.clock().instant().getEpochSecond());
  }

  /** Escrita atômica do arquivo de saída: o bundle anterior nunca fica pela metade. */
  private void write(String file, String content) throws IOException {
    Path out = path(file);
    Path dir = out.toAbsolutePath().getParent();
    Files.createDirectories(dir);
    Path tmp = Files.createTempFile(dir, ".possessio-sync-", ".tmp");
    try {
      Files.writeString(tmp, content + "\n", StandardCharsets.UTF_8);
      Files.move(tmp, out, StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.ATOMIC_MOVE);
    } finally {
      Files.deleteIfExists(tmp);
    }
  }

  private BundleSigner.Key key(String file) throws IOException { return BundleSigner.Key.fromJwk(json(file)); }

  int sign(List<String> argv) throws IOException {
    Args a = new Args(argv, Set.of("key", "delegation", "org", "version", "policy", "gate-config", "jwks", "crl", "device-ca",
        "registry-delta", "issued", "valid-for", "second-signer", "bundle", "out", "posture", "posture-owner", "posture-review"), Set.of());
    String out = required(a, "out");
    if (a.has("bundle")) {
      Path in = path(a.get("bundle").get());
      if (!Files.exists(in)) throw new Args.UsageException(a.get("bundle").get() + " not found");
      String env = Files.readString(in, StandardCharsets.UTF_8).strip();
      String signed = BundleSigner.cosign(env, key(required(a, "second-signer")));
      write(out, signed);
      io.err().println("second signature added: " + out);
      return 0;
    }
    BundleSigner.Key control = key(required(a, "key"));
    String dlg = a.get("delegation").map(f -> {
      try {
        return Files.readString(path(f), StandardCharsets.UTF_8).strip();
      } catch (IOException e) {
        throw new Args.UsageException(f + " unreadable");
      }
    }).orElse(null);
    long issued = epoch(a, "issued");
    long next = issued + duration(a.get("valid-for").orElse("24h")).getSeconds();
    Map<String, Object> payload = new LinkedHashMap<>();
    payload.put("v", 1L);
    payload.put("org", required(a, "org"));
    String version = required(a, "version");
    try {
      payload.put("version", Long.parseLong(version));
    } catch (NumberFormatException e) {
      throw new Args.UsageException("--version must be a number");
    }
    payload.put("issued", issued);
    payload.put("nextUpdate", next);
    Map<String, Object> gate = null;
    if (a.has("policy")) {
      payload.put("policy", json(a.get("policy").get()));
    } else {
      gate = json(a.get("gate-config").orElse("possessio-gate.json"));
      payload.put("policy", Map.of("antiDowngrade", true, "routes", gate.get("routes") == null ? List.of() : gate.get("routes")));
    }
    if (a.has("posture")) payload.put("policy", withPosture(payload.get("policy"), a, issued));
    if (a.has("jwks")) {
      payload.put("jwks", json(a.get("jwks").get()));
    } else {
      if (gate == null && Files.exists(path(a.get("gate-config").orElse("possessio-gate.json"))))
        gate = json(a.get("gate-config").orElse("possessio-gate.json"));
      Object tok = gate == null ? null : gate.get("token");
      if (tok instanceof Map<?, ?> t && t.get("jwks") instanceof Map<?, ?> j && j.get("keys") instanceof List<?> ks && !ks.isEmpty())
        payload.put("jwks", Map.of("keys", ks));
    }
    if (a.has("crl")) payload.put("crl", json(a.get("crl").get()));
    if (!a.all("device-ca").isEmpty()) {
      List<Object> cas = new ArrayList<>();
      for (String f : a.all("device-ca")) {
        String pem = Files.readString(path(f), StandardCharsets.UTF_8);
        List<String> labels = Pem.labels(pem);
        List<byte[]> ders = Pem.decode(pem);
        for (int i = 0; i < ders.size(); i++) {
          if (!labels.get(i).equals("CERTIFICATE")) throw new Args.UsageException(f + ": only CERTIFICATE blocks go in deviceCa");
          cas.add(Base64.getEncoder().encodeToString(ders.get(i)));
        }
      }
      payload.put("deviceCa", cas);
    }
    if (a.has("registry-delta")) payload.put("registryDelta", json(a.get("registry-delta").get()));
    BundleSigner.check(payload);
    BundleSigner.Key local = a.has("second-signer") ? key(a.get("second-signer").get()) : null;
    write(out, BundleSigner.sign(payload, control, dlg, local));
    io.err().println("bundle v" + payload.get("version") + " signed: " + out);
    return 0;
  }

  int delegate(List<String> argv) throws IOException {
    Args a = new Args(argv, Set.of("root", "key", "org", "valid-for", "not-before", "out"), Set.of());
    BundleSigner.Key root = key(required(a, "root"));
    Map<String, Object> pub = json(required(a, "key"));
    long nbf = epoch(a, "not-before");
    long exp = nbf + duration(a.get("valid-for").orElse("30d")).getSeconds();
    write(required(a, "out"), BundleSigner.delegation(root, pub, required(a, "org"), nbf, exp));
    return 0;
  }

  int verify(List<String> argv) throws IOException {
    Args a = new Args(argv, Set.of("bundle", "floor", "org", "state", "gate-config", "now"), Set.of("json"));
    Path bundle = path(required(a, "bundle"));
    if (!Files.exists(bundle)) throw new Args.UsageException(a.get("bundle").get() + " not found");
    Floor floor = Floor.fromJson(json(required(a, "floor")), required(a, "org"));
    State st;
    if (a.has("state")) st = State.fromJson(json(a.get("state").get()));
    else if (a.has("gate-config")) st = State.baseline(Files.readString(path(a.get("gate-config").get()), StandardCharsets.UTF_8));
    else if (Files.exists(path("possessio-gate.json"))) st = State.baseline(Files.readString(path("possessio-gate.json"), StandardCharsets.UTF_8));
    else st = State.baseline("{\"routes\":[]}");
    Instant now = Instant.ofEpochSecond(epoch(a, "now"));
    Decision d = Verifier.verify(Files.readString(bundle, StandardCharsets.UTF_8).strip(), st, floor, now);
    if (a.has("json")) {
      io.out().println(JsonOut.write(d.toMap()));
    } else {
      io.out().println(d.kind() + (d.reason().isEmpty() ? "" : " " + d.reason()) + (d.loosening() ? " (loosening: " + d.loosened() + ")" : ""));
    }
    return d.accepted() ? 0 : 1;
  }

  /** --posture: "Estou sob ataque" (BK-O12) assina paranoia com dono e revisão em até 30 dias; normal sai dela. */
  static Map<String, Object> withPosture(Object policy, Args a, long issued) {
    if (!(policy instanceof Map<?, ?> p)) throw new Args.UsageException("--posture needs a policy object");
    Map<String, Object> out = new LinkedHashMap<>();
    p.forEach((k, v) -> out.put(String.valueOf(k), v));
    String v = a.get("posture").get();
    switch (v) {
      case "normal" -> out.put("posture", Map.of("value", "normal"));
      case "paranoia" -> {
        String owner = a.get("posture-owner").orElseThrow(() -> new Args.UsageException("--posture paranoia needs --posture-owner"));
        long days;
        try {
          days = Long.parseLong(a.get("posture-review").orElse("14"));
        } catch (NumberFormatException e) {
          throw new Args.UsageException("--posture-review must be a number of days");
        }
        if (days < 1 || days > 30) throw new Args.UsageException("--posture-review must be 1 to 30 days (BK-O15)");
        String review = java.time.Instant.ofEpochSecond(issued + days * 86_400L).toString();
        out.put("posture", Map.of("value", "paranoia", "owner", owner, "reviewBy", review));
      }
      default -> throw new Args.UsageException("--posture must be normal or paranoia");
    }
    return out;
  }
}

// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only
package dev.possessio.cli;

import java.io.IOException;
import java.net.URI;
import java.net.URISyntaxException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.time.Instant;
import java.time.LocalDate;
import java.util.ArrayList;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.regex.Pattern;

/** {@code possessio init} (BK-L10..L19, BK-L26, BK-L33, BK-L40, BK-L42). */
final class Init {
  static final Set<String> WITH_VALUE = Set.of("profile", "layout", "host", "upstream", "adopt", "owner", "expires-days",
      "kms-ca", "kms-assertion", "lock", "channel", "from", "dir");
  static final Set<String> SWITCHES = Set.of("force", "yes");
  static final Set<String> LAYOUTS = Set.of("l1", "l2", "l3");
  static final Set<String> KMS_SCHEMES = Set.of("awskms", "cloudkms", "gcpkms", "azurekms", "pkcs11", "yubikey", "vault");
  private static final Pattern KMS = Pattern.compile("([a-z0-9]+):(.+)");

  private final Cli.Io io;

  Init(Cli.Io io) { this.io = io; }

  /** Arquivo a gravar; {@code secret} vai com permissão 600. */
  record Out(String path, byte[] content, boolean secret) {
    static Out text(String path, String content) { return new Out(path, content.getBytes(StandardCharsets.UTF_8), false); }

    static Out secret(String path, String content) { return new Out(path, content.getBytes(StandardCharsets.UTF_8), true); }
  }

  int run(List<String> argv) throws IOException {
    Args a = new Args(argv, WITH_VALUE, SWITCHES);
    Path dir = a.get("dir").map(io.cwd()::resolve).orElse(io.cwd());
    Instant now = io.clock().instant();
    LocalDate today = Stack.today(now);

    Map<String, Object> answers = new LinkedHashMap<>();
    Map<String, Object> replay = Map.of();
    if (a.get("from").isPresent()) {
      // BK-L26: repete as respostas gravadas, sem perguntas (CI).
      replay = Yaml.parseMap(Files.readString(dir.resolve(a.get("from").get()), StandardCharsets.UTF_8));
      Object ans = replay.get("answers");
      if (ans instanceof Map<?, ?> m) for (Map.Entry<?, ?> e : m.entrySet()) answers.put(String.valueOf(e.getKey()), e.getValue());
    } else if (a.get("profile").isEmpty() && a.get("adopt").isEmpty()) {
      // BK-L16: sem opções, o wizard pergunta; sem confirmação, nada é gravado (BK-L17).
      Optional<Map<String, Object>> w = new Wizard(io).interview(now);
      if (w.isEmpty()) return 1;
      replay = w.get();
      for (Map.Entry<String, Object> e : Config.section(replay, "answers").entrySet()) answers.put(e.getKey(), e.getValue());
    }

    String profile = a.get("profile").orElse(Config.str(replay, "profile").orElse("lab"));
    if (!profile.equals("lab") && !profile.equals("production")) throw new Args.UsageException("--profile must be lab or production");
    String layout = a.get("layout").orElse(Config.str(replay, "layout").orElse("l1")).toLowerCase(Locale.ROOT);
    if (!LAYOUTS.contains(layout)) throw new Args.UsageException("--layout must be l1, l2 or l3 (l4 arrives with the CDN wizard)");
    String channel = a.get("channel").orElse("stable");
    if (!channel.equals("stable") && !channel.equals("preview")) throw new Args.UsageException("--channel must be stable or preview");
    if (channel.equals("preview") && profile.equals("production")) {
      throw new Args.UsageException("the production profile never uses the preview channel (BK-L40)");
    }

    // Rotas: as gravadas (replay) ou uma rota padrão; --adopt acrescenta uma rota em monitor.
    List<Config.Route> routes = new ArrayList<>();
    if (!replay.isEmpty()) {
      routes.addAll(Config.fromMap(replay, today).routes());
    } else {
      String host = a.get("host").orElse("api.example.com");
      routes.add(Config.Route.fromMap(Stack.map("host", host, "path", "/", "upstream",
          a.get("upstream").orElse(profile.equals("lab") ? "http://sample-api:8080" : "http://legacy-api:8080")), today));
    }
    if (a.get("adopt").isPresent()) routes.add(adoptRoute(a, today));

    Optional<String> kmsCa = a.get("kms-ca");
    Optional<String> kmsAssertion = a.get("kms-assertion");
    Optional<Lock> lock = Optional.empty();
    Path lockFile = dir.resolve(a.get("lock").orElse("possessio.lock"));
    if (Files.exists(lockFile)) lock = Optional.of(Lock.parse(Files.readString(lockFile, StandardCharsets.UTF_8)));

    if (profile.equals("production")) {
      if (kmsCa.isEmpty() || kmsAssertion.isEmpty()) {
        throw new Args.UsageException("the production profile needs a KMS reference for the CA (--kms-ca) and for the "
            + "assertion key (--kms-assertion); keys are never generated for production (BK-L11)");
      }
      checkKms("--kms-ca", kmsCa.get());
      checkKms("--kms-assertion", kmsAssertion.get());
      if (lock.isEmpty()) {
        throw new Args.UsageException("the production profile references images only by digest from possessio.lock, "
            + "and none was found at " + dir.relativize(lockFile) + " (BK-L42)");
      }
      for (String c : Stack.PRODUCTION_COMPONENTS) lock.get().require(c);
    }

    if (Files.exists(dir.resolve("possessio.yaml")) && !a.has("force")) {
      io.err().println("error: possessio.yaml already exists in " + dir + "; use --force to overwrite the generated files");
      return 2;
    }

    Stack.Plan plan = new Stack.Plan(profile, layout, routes, lock, kmsCa, kmsAssertion, now, channel, answers);
    List<Out> files = profile.equals("lab") ? lab(plan) : production(plan);
    if (!answers.isEmpty()) {
      files.add(Out.text("ARCHITECTURE.md", "# Possessio integration\n\nGenerated by possessio init from the wizard answers in possessio.yaml.\n\n"
          + Wizard.render(Wizard.recommend(answers), answers)));
    }
    write(dir, files);
    io.out().println("possessio init: " + profile + " profile, layout " + layout + ", " + files.size() + " files in " + dir);
    for (Config.Route r : routes) {
      io.out().println("  route " + r.host() + r.path() + " -> " + r.declaredMode().id()
          + r.owner().map(o -> " (owner " + o + ", expires " + r.expires().orElseThrow() + ")").orElse(""));
    }
    if (profile.equals("lab")) {
      io.out().println("next: docker compose up, then possessio doctor");
    } else {
      io.out().println("next: create the external secrets listed in compose.yaml, then possessio doctor");
    }
    return 0;
  }

  private Config.Route adoptRoute(Args a, LocalDate today) {
    URI u;
    try {
      u = new URI(a.get("adopt").get());
    } catch (URISyntaxException e) {
      throw new Args.UsageException("--adopt needs an absolute URL");
    }
    if (u.getHost() == null || u.getScheme() == null || !u.getScheme().startsWith("http")) {
      throw new Args.UsageException("--adopt needs an absolute http(s) URL");
    }
    String owner = a.get("owner").orElseGet(() -> io.ask("Owner of the adoption route " + u.getHost() + " (team or person):"));
    if (owner.isBlank()) throw new Args.UsageException("an adoption route in monitor needs an owner (BK-L13, BK-X4)");
    int days = a.intValue("expires-days", Config.DEFAULT_EXCEPTION_DAYS);
    if (days < 1 || days > Config.MAX_EXCEPTION_DAYS) {
      throw new Args.UsageException("--expires-days must be between 1 and " + Config.MAX_EXCEPTION_DAYS + " (BK-X4)");
    }
    String path = u.getRawPath() == null || u.getRawPath().isEmpty() ? "/" : u.getRawPath();
    String upstream = u.getScheme() + "://" + u.getHost() + (u.getPort() > 0 ? ":" + u.getPort() : "");
    return Config.Route.fromMap(Stack.map("host", u.getHost().toLowerCase(Locale.ROOT), "path", path, "upstream", upstream,
        "mode", "monitor", "owner", owner, "expires", today.plusDays(days).toString()), today);
  }

  static void checkKms(String flag, String ref) {
    var m = KMS.matcher(ref);
    if (!m.matches() || !KMS_SCHEMES.contains(m.group(1))) {
      throw new Args.UsageException(flag + " must be a KMS or HSM URI (" + String.join(", ", new java.util.TreeSet<>(KMS_SCHEMES))
          + "), not a key file");
    }
  }

  // ---------------------------------------------------------------- perfis

  private List<Out> common(Stack.Plan p) {
    List<Out> out = new ArrayList<>();
    out.add(Out.text("compose.yaml", header() + Yaml.emit(Stack.compose(p))));
    out.add(Out.text("envoy/envoy.yaml", header() + Yaml.emit(Stack.envoy(p))));
    out.add(Out.text("possessio-gate.json", JsonOut.write(Stack.gateConfig(p)) + "\n"));
    out.add(Out.text("step-ca/config/ca.json", JsonOut.write(Stack.stepCa(p)) + "\n"));
    out.add(Out.text("keycloak/providers/README.md", "Place the possessio-keycloak provider JAR here (milestone M3).\n"));
    return out;
  }

  private static String header() {
    return "# Generated by possessio init " + Cli.VERSION + ". Regenerate instead of editing by hand.\n";
  }

  private List<Out> lab(Stack.Plan p) {
    List<Out> out = common(p);
    LabPki pki = LabPki.generate(p.now(), io.random(), p.hosts());
    for (LabPki.Issued c : pki.all()) {
      out.add(Out.text("pki/" + c.name() + ".crt", Pem.certificate(c.der())));
      out.add(Out.secret("secrets/" + c.name() + ".key", Pem.privateKey(c.key().getPrivate())));
    }
    out.add(Out.secret("secrets/gate-assertion.key", Pem.privateKey(pki.assertionKey().getPrivate())));
    out.add(Out.text("pki/device.crl", Pem.crl(pki.deviceCrl()) + Pem.crl(pki.deviceCrl2())));
    // Cadeia de cliente com a intermediária (BK-L20).
    out.add(Out.text("pki/sample-device-chain.crt", Pem.certificate(pki.sampleDevice().der()) + Pem.certificate(pki.deviceIntermediate1().der())));
    out.add(Out.text("mobile/possessio-app.json", JsonOut.write(Stack.mobile(p, pki)) + "\n"));
    out.add(Out.text("sample-web/index.html", "<!doctype html><title>Possessio LAB</title><p>Sample web app behind the Possessio gate (LAB).</p>\n"));
    out.add(Out.secret(".env", "# Lab secrets. Never commit this file (BK-L14).\n"
        + "POSTGRES_PASSWORD=" + secret() + "\n"
        + "REDIS_PASSWORD=" + secret() + "\n"
        + "KEYCLOAK_ADMIN_PASSWORD=" + secret() + "\n"));
    out.add(Out.text("possessio.yaml", header() + Yaml.emit(config(p, pki))));
    return out;
  }

  private List<Out> production(Stack.Plan p) {
    List<Out> out = common(p);
    out.add(Out.text("possessio.yaml", header() + Yaml.emit(config(p, null))));
    return out;
  }

  private String secret() {
    byte[] b = new byte[32];
    io.random().nextBytes(b);
    return Base64.getUrlEncoder().withoutPadding().encodeToString(b);
  }

  private Map<String, Object> config(Stack.Plan p, LabPki pki) {
    Map<String, Object> m = new LinkedHashMap<>();
    m.put("version", 1L);
    m.put("profile", p.profile());
    m.put("layout", p.layout());
    m.put("channel", p.channel());
    m.put("generated_at", p.now().truncatedTo(java.time.temporal.ChronoUnit.SECONDS).toString());
    if (!p.answers().isEmpty()) m.put("answers", p.answers());
    if (!p.lab()) m.put("kms", Stack.map("ca", p.kmsCa().orElseThrow(), "assertion", p.kmsAssertion().orElseThrow()));
    List<Object> routes = new ArrayList<>();
    for (Config.Route r : p.routes()) routes.add(r.toMap());
    m.put("routes", routes);
    m.put("compose", "compose.yaml");
    m.put("adapters", List.of(Stack.map("type", "envoy", "config", "envoy/envoy.yaml")));
    m.put("gate", Stack.map("config", "possessio-gate.json"));
    if (pki != null) {
      m.put("pki", Stack.map(
          "device_root", "pki/device-root.crt",
          "intermediates", List.of("pki/device-intermediate-1.crt", "pki/device-intermediate-2.crt"),
          "client_chain", "pki/sample-device-chain.crt",
          "crl", "pki/device.crl"));
      // BK-A41: inventário com responsável e data de cada item que expira.
      List<Object> inv = new ArrayList<>();
      for (LabPki.Issued c : pki.all()) inv.add(Stack.map("item", c.name(), "file", "pki/" + c.name() + ".crt", "owner", "lab"));
      inv.add(Stack.map("item", "gate-assertion-key", "owner", "lab",
          "expires", Stack.today(p.now()).plusDays(LabPki.MAX_VALIDITY.toDays()).toString()));
      m.put("inventory", inv);
    } else {
      m.put("pki", Stack.map("device_root", "pki/device-root.crt", "intermediates", List.of(), "crl", "pki/device.crl"));
      m.put("inventory", List.of());
    }
    if (p.lab()) {
      // Lab local: as sondas conectam no Envoy publicado em 127.0.0.1 com Host e SNI do host público.
      List<Object> hosts = new ArrayList<>(p.hosts());
      hosts.add("127.0.0.1");
      List<Object> targets = new ArrayList<>();
      for (String h : p.hosts()) targets.add(Stack.map("host", h, "url", "https://127.0.0.1:8443/"));
      m.put("probe", Stack.map("hosts", hosts, "targets", targets, "backends", List.of("http://127.0.0.1:8080"), "ca", "pki/infra-root.crt"));
    } else {
      m.put("probe", Stack.map("hosts", new ArrayList<Object>(p.hosts())));
    }
    return m;
  }

  // ---------------------------------------------------------------- escrita

  private void write(Path dir, List<Out> files) throws IOException {
    for (Out f : files) {
      Path target = dir.resolve(f.path());
      Files.createDirectories(target.getParent());
      if (f.secret()) {
        Files.deleteIfExists(target);
        try {
          Files.createFile(target, PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rw-------")));
        } catch (UnsupportedOperationException e) {
          Files.createFile(target);
        }
      }
      Files.write(target, f.content());
    }
    // BK-L14: o .env e as chaves de laboratório ficam fora do Git.
    Path gi = dir.resolve(".gitignore");
    List<String> lines = Files.exists(gi) ? new ArrayList<>(Files.readAllLines(gi, StandardCharsets.UTF_8)) : new ArrayList<>();
    boolean changed = false;
    for (String entry : List.of(".env", "secrets/")) {
      if (!lines.contains(entry)) {
        lines.add(entry);
        changed = true;
      }
    }
    if (changed) Files.writeString(gi, String.join("\n", lines) + "\n", StandardCharsets.UTF_8);
  }
}

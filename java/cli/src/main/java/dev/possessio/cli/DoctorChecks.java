// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only
package dev.possessio.cli;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.math.BigInteger;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.PublicKey;
import java.security.cert.CRLException;
import java.security.cert.CertificateFactory;
import java.security.cert.X509CRL;
import java.security.cert.X509Certificate;
import java.time.Duration;
import java.time.Instant;
import java.time.LocalDate;
import java.time.ZonedDateTime;
import java.time.format.DateTimeFormatter;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.Set;

/** Verificações passivas do {@code doctor}: leem arquivos e, no relógio, só os componentes declarados. */
final class DoctorChecks {
  private DoctorChecks() {}

  enum Status {
    PASS, INFO, SKIP, WARN, FAIL;

    String id() { return name().toLowerCase(Locale.ROOT); }
  }

  /** Resultado de uma verificação. */
  record Result(String id, String rule, Status status, String message) {
    boolean ok() { return status != Status.FAIL; }

    Map<String, Object> toMap() {
      Map<String, Object> m = new LinkedHashMap<>();
      m.put("id", id);
      m.put("rule", rule);
      m.put("status", status.id());
      m.put("message", Redactor.redact(message));
      return m;
    }
  }

  static Result pass(String id, String rule, String msg) { return new Result(id, rule, Status.PASS, msg); }

  static Result warn(String id, String rule, String msg) { return new Result(id, rule, Status.WARN, msg); }

  static Result fail(String id, String rule, String msg) { return new Result(id, rule, Status.FAIL, msg); }

  static Result skip(String id, String rule, String msg) { return new Result(id, rule, Status.SKIP, msg); }

  static Result info(String id, String rule, String msg) { return new Result(id, rule, Status.INFO, msg); }

  /** Contexto de uma execução. */
  record Ctx(Path base, Config config, Instant now, HttpClient http) {
    LocalDate today() { return Stack.today(now); }

    boolean lab() { return config.profile().equals("lab"); }

    Path file(String rel) { return base.resolve(rel); }
  }

  // ---------------------------------------------------------------- PKI

  static List<X509Certificate> certs(Path p) throws IOException, GeneralSecurityException {
    CertificateFactory cf = CertificateFactory.getInstance("X.509");
    List<X509Certificate> out = new ArrayList<>();
    String text = Files.readString(p, StandardCharsets.ISO_8859_1);
    List<byte[]> ders = Pem.decode(text);
    if (ders.isEmpty()) ders = List.of(Files.readAllBytes(p));
    for (byte[] d : ders) out.add((X509Certificate) cf.generateCertificate(new ByteArrayInputStream(d)));
    return out;
  }

  static List<X509CRL> crls(Path p) throws IOException, GeneralSecurityException {
    CertificateFactory cf = CertificateFactory.getInstance("X.509");
    List<X509CRL> out = new ArrayList<>();
    String text = Files.readString(p, StandardCharsets.ISO_8859_1);
    List<byte[]> ders = Pem.decode(text);
    if (ders.isEmpty()) ders = List.of(Files.readAllBytes(p));
    for (byte[] d : ders) out.add((X509CRL) cf.generateCRL(new ByteArrayInputStream(d)));
    return out;
  }

  static List<X509Certificate> issuers(Ctx c) throws IOException, GeneralSecurityException {
    Map<String, Object> pki = c.config().section("pki");
    List<X509Certificate> out = new ArrayList<>();
    Optional<String> root = Config.str(pki, "device_root");
    if (root.isPresent() && Files.exists(c.file(root.get()))) out.addAll(certs(c.file(root.get())));
    for (String i : strings(pki.get("intermediates"))) out.addAll(certs(c.file(i)));
    return out;
  }

  /** BK-L20: CRL presente, assinada, sem IDP e com {@code nextUpdate} no futuro. */
  static List<Result> crl(Ctx c) {
    String rule = "BK-L20";
    Optional<String> path = Config.str(c.config().section("pki"), "crl");
    if (path.isEmpty()) return List.of(fail("crl.present", rule, "no pki.crl declared in possessio.yaml"));
    Path p = c.file(path.get());
    if (!Files.exists(p)) return List.of(fail("crl.present", rule, "CRL file " + path.get() + " not found"));
    List<Result> out = new ArrayList<>();
    try {
      List<X509CRL> list = crls(p);
      List<X509Certificate> issuers = issuers(c);
      out.add(pass("crl.present", rule, list.size() + " CRL(s) in " + path.get()));
      List<String> withIdp = new ArrayList<>();
      List<String> unsigned = new ArrayList<>();
      List<String> stale = new ArrayList<>();
      Duration refresh = Duration.ZERO;
      for (X509CRL crl : list) {
        String who = crl.getIssuerX500Principal().getName();
        if (crl.getExtensionValue("2.5.29.28") != null) withIdp.add(who);
        if (!signedByOneOf(crl, issuers)) unsigned.add(who);
        if (crl.getNextUpdate() == null || !crl.getNextUpdate().toInstant().isAfter(c.now())) stale.add(who);
        if (crl.getNextUpdate() != null) {
          Duration d = Duration.between(crl.getThisUpdate().toInstant(), crl.getNextUpdate().toInstant());
          if (d.compareTo(refresh) > 0) refresh = d;
        }
      }
      out.add(withIdp.isEmpty() ? pass("crl.idp", rule, "no Issuing Distribution Point")
          : fail("crl.idp", rule, "CRL with Issuing Distribution Point (BoringSSL-based edges reject every certificate): " + withIdp));
      out.add(unsigned.isEmpty() ? pass("crl.signature", rule, "every CRL is signed by a declared device CA")
          : fail("crl.signature", rule, "CRL not signed by any declared device CA: " + unsigned));
      out.add(stale.isEmpty() ? pass("crl.next-update", rule, "nextUpdate in the future")
          : fail("crl.next-update", rule, "CRL past its nextUpdate (or without one): " + stale));
      out.add(crlNumbers(list, path.get()));
      // BK-A40: o tempo real de revogação no handshake depende do intervalo da CRL.
      out.add(info("revocation.time", "BK-A40", "registry cache <= 60 s for DPoP and binding; CRL refresh up to "
          + refresh.toHours() + " h for the TLS handshake"));
    } catch (IOException | GeneralSecurityException | RuntimeException e) {
      out.add(fail("crl.present", rule, "CRL unreadable: " + e.getMessage()));
    }
    return out;
  }

  /**
   * BK-A27/BK-A28 (ST-193): cada CRL tem {@code cRLNumber} positivo e o arquivo publicado tem uma só CRL por
   * intermediária (nome do emissor e AKI); com duas, a borda pode carregar a mais velha. O {@code doctor} não
   * guarda estado entre execuções, então a regressão em relação à publicação anterior fica com o contador do
   * publicador ({@code pki.CRLPublisher}) e o monitor da borda ({@code pki.CRLMonitor}); aqui não é conferida.
   */
  static Result crlNumbers(List<X509CRL> list, String file) {
    String rule = "BK-A27";
    Map<String, X509CRL> byIssuer = new LinkedHashMap<>();
    List<String> missing = new ArrayList<>();
    List<String> twice = new ArrayList<>();
    List<String> numbers = new ArrayList<>();
    for (X509CRL crl : list) {
      String who = crl.getIssuerX500Principal().getName();
      BigInteger n = crlNumber(crl);
      if (n == null || n.signum() <= 0) {
        missing.add(who);
        continue;
      }
      numbers.add(who + " #" + n);
      String key = who + "|" + HexFormat.of().formatHex(authorityKeyId(crl));
      X509CRL seen = byIssuer.putIfAbsent(key, crl);
      if (seen != null) {
        try {
          if (Arrays.equals(seen.getEncoded(), crl.getEncoded())) continue; // a mesma CRL duas vezes
        } catch (CRLException e) {
          // compara pelo número abaixo
        }
        twice.add(who + " #" + crlNumber(seen) + " and #" + n);
      }
    }
    if (!missing.isEmpty()) return fail("crl.number", rule, "CRL without a positive cRLNumber: " + missing);
    if (!twice.isEmpty()) {
      return fail("crl.number", rule, "more than one CRL for the same intermediate in " + file
          + " (the edge may load the older one, ST-193): " + twice);
    }
    return pass("crl.number", rule, "one CRL per intermediate (" + String.join(", ", numbers)
        + "); regression against the previous publication is checked by the publisher counter and the edge monitor, not here");
  }

  /** O INTEGER do cRLNumber (2.5.29.20), ou null se ausente ou ilegível. */
  static BigInteger crlNumber(X509CRL crl) {
    byte[] v = derContent(crl.getExtensionValue("2.5.29.20"), 0x04);
    byte[] i = v == null ? null : derContent(v, 0x02);
    return i == null || i.length == 0 ? null : new BigInteger(i);
  }

  /** O keyIdentifier do AKI (2.5.29.35), ou vazio. */
  static byte[] authorityKeyId(X509CRL crl) {
    byte[] v = derContent(crl.getExtensionValue("2.5.29.35"), 0x04);
    byte[] seq = v == null ? null : derContent(v, 0x30);
    byte[] kid = seq == null || seq.length == 0 ? null : derContent(seq, 0x80);
    return kid == null ? new byte[0] : kid;
  }

  /** Conteúdo do primeiro TLV de {@code b} se a tag for {@code tag} (comprimento definido, DER); senão null. */
  static byte[] derContent(byte[] b, int tag) {
    if (b == null || b.length < 2 || (b[0] & 0xff) != tag) return null;
    int len = b[1] & 0xff;
    int at = 2;
    if (len >= 0x80) {
      int k = len & 0x7f;
      if (k == 0 || k > 3 || b.length < 2 + k) return null;
      len = 0;
      for (int j = 0; j < k; j++) len = (len << 8) | (b[2 + j] & 0xff);
      at = 2 + k;
    }
    if (at + len > b.length) return null;
    return Arrays.copyOfRange(b, at, at + len);
  }

  private static boolean signedByOneOf(X509CRL crl, List<X509Certificate> issuers) {
    for (X509Certificate i : issuers) {
      if (!i.getSubjectX500Principal().equals(crl.getIssuerX500Principal())) continue;
      try {
        PublicKey k = i.getPublicKey();
        crl.verify(k);
        return true;
      } catch (GeneralSecurityException e) {
        // tenta a próxima
      }
    }
    return false;
  }

  /** BK-L20: intermediárias em sobreposição e cadeia do cliente com a intermediária. */
  static List<Result> chain(Ctx c) {
    String rule = "BK-L20";
    List<Result> out = new ArrayList<>();
    Map<String, Object> pki = c.config().section("pki");
    try {
      List<X509Certificate> inters = new ArrayList<>();
      for (String i : strings(pki.get("intermediates"))) inters.addAll(certs(c.file(i)));
      if (inters.size() < 2) {
        out.add(warn("pki.intermediate-overlap", rule, inters.size() + " device intermediate(s) declared; rotation needs two in overlap"));
      } else {
        boolean overlap = false;
        for (int a = 0; a < inters.size(); a++) {
          for (int b = a + 1; b < inters.size(); b++) {
            Instant from = max(inters.get(a).getNotBefore().toInstant(), inters.get(b).getNotBefore().toInstant());
            Instant to = min(inters.get(a).getNotAfter().toInstant(), inters.get(b).getNotAfter().toInstant());
            if (from.isBefore(to) && to.isAfter(c.now())) overlap = true;
          }
        }
        out.add(overlap ? pass("pki.intermediate-overlap", rule, inters.size() + " intermediates with overlapping validity")
            : fail("pki.intermediate-overlap", rule, "no two device intermediates are valid at the same time from now on"));
      }
      Optional<String> chain = Config.str(pki, "client_chain");
      if (chain.isEmpty()) {
        out.add(skip("pki.client-chain", rule, "no pki.client_chain declared"));
      } else {
        List<X509Certificate> cc = certs(c.file(chain.get()));
        boolean ok = cc.size() >= 2 && cc.get(0).getIssuerX500Principal().equals(cc.get(1).getSubjectX500Principal())
            && inters.stream().anyMatch(i -> i.equals(cc.get(1)));
        out.add(ok ? pass("pki.client-chain", rule, "client chain carries its intermediate")
            : fail("pki.client-chain", rule, "client chain " + chain.get() + " does not carry a declared intermediate after the leaf"));
      }
    } catch (IOException | GeneralSecurityException | RuntimeException e) {
      out.add(fail("pki.chain", rule, "certificates unreadable: " + e.getMessage()));
    }
    return out;
  }

  static Instant max(Instant a, Instant b) { return a.isAfter(b) ? a : b; }

  static Instant min(Instant a, Instant b) { return a.isBefore(b) ? a : b; }

  /** BK-A41 e BK-A42: alarmes a 60, 30 e 7 dias e item sem responsável. */
  static List<Result> inventory(Ctx c) {
    List<Result> out = new ArrayList<>();
    List<Map<String, Object>> items = Config.maps(c.config().raw().get("inventory"), "inventory");
    if (items.isEmpty()) return List.of(warn("inventory.expiry", "BK-A41", "inventory is empty"));
    List<String> noOwner = new ArrayList<>();
    List<String> due7 = new ArrayList<>();
    List<String> due30 = new ArrayList<>();
    List<String> due60 = new ArrayList<>();
    for (Map<String, Object> it : items) {
      String name = Config.str(it, "item").orElse("?");
      if (Config.str(it, "owner").filter(s -> !s.isBlank()).isEmpty()) noOwner.add(name);
      Optional<Instant> exp = Optional.empty();
      try {
        if (Config.str(it, "file").isPresent()) {
          exp = Optional.of(certs(c.file(Config.str(it, "file").get())).get(0).getNotAfter().toInstant());
        } else if (Config.str(it, "expires").isPresent()) {
          exp = Optional.of(LocalDate.parse(Config.str(it, "expires").get()).atStartOfDay(java.time.ZoneOffset.UTC).toInstant());
        }
      } catch (IOException | GeneralSecurityException | RuntimeException e) {
        out.add(fail("inventory.read", "BK-A41", name + ": " + e.getMessage()));
        continue;
      }
      if (exp.isEmpty()) {
        noOwner.add(name + " (no date)");
        continue;
      }
      long days = Duration.between(c.now(), exp.get()).toDays();
      String label = name + " (" + days + " d)";
      if (days < 7 || exp.get().isBefore(c.now())) due7.add(label);
      else if (days < 30) due30.add(label);
      else if (days < 60) due60.add(label);
    }
    out.add(noOwner.isEmpty() ? pass("inventory.owner", "BK-A42", "every item has an owner and a date")
        : fail("inventory.owner", "BK-A42", "items without owner or date: " + noOwner));
    if (!due7.isEmpty()) out.add(fail("inventory.expiry", "BK-A42", "expiring within 7 days: " + due7));
    else if (!due30.isEmpty()) {
      // Lab vive 30 dias por desenho (BK-L12): o alarme de 30 dias é informativo ali.
      out.add(c.lab() ? info("inventory.expiry", "BK-A42", "lab items expire within 30 days: " + due30)
          : warn("inventory.expiry", "BK-A42", "expiring within 30 days: " + due30));
    } else if (!due60.isEmpty()) out.add(warn("inventory.expiry", "BK-A42", "expiring within 60 days: " + due60));
    else out.add(pass("inventory.expiry", "BK-A42", "nothing expires within 60 days"));
    return out;
  }

  // ---------------------------------------------------------------- adaptadores

  /** BK-L21 e BK-X13 sobre a configuração do Envoy. */
  static List<Result> adapters(Ctx c) {
    List<Result> out = new ArrayList<>();
    List<Map<String, Object>> adapters = Config.maps(c.config().raw().get("adapters"), "adapters");
    if (adapters.isEmpty()) return List.of(fail("adapter.fail-mode", "BK-L21", "no adapter declared in possessio.yaml"));
    for (Map<String, Object> a : adapters) {
      String type = Config.str(a, "type").orElse("?");
      if (!type.equals("envoy")) {
        out.add(skip("adapter.fail-mode", "BK-L21", "adapter type " + type + " is not checked by this version of doctor"));
        continue;
      }
      String file = Config.str(a, "config").orElse("envoy/envoy.yaml");
      try {
        out.addAll(envoy(Yaml.parseMap(Files.readString(c.file(file), StandardCharsets.UTF_8)), file));
      } catch (IOException | RuntimeException e) {
        out.add(fail("adapter.fail-mode", "BK-L21", file + " unreadable: " + e.getMessage()));
      }
    }
    return out;
  }

  static List<Result> envoy(Map<String, Object> cfg, String file) {
    List<Result> out = new ArrayList<>();
    List<Map<String, Object>> authz = new ArrayList<>();
    List<Map<String, Object>> hcms = new ArrayList<>();
    walk(cfg, m -> {
      Object t = m.get("@type");
      if (t != null && t.toString().endsWith("ext_authz.v3.ExtAuthz")) authz.add(m);
      if (t != null && t.toString().endsWith("http_connection_manager.v3.HttpConnectionManager")) hcms.add(m);
    });
    // Listener com o ext_authz (o de health não tem, por desenho, BK-E46).
    List<Map<String, Object>> protectedHcms = new ArrayList<>();
    for (Map<String, Object> h : hcms) {
      List<Map<String, Object>> inner = new ArrayList<>();
      walk(h, m -> {
        Object t = m.get("@type");
        if (t != null && t.toString().endsWith("ext_authz.v3.ExtAuthz")) inner.add(m);
      });
      if (!inner.isEmpty() || !"health".equals(h.get("stat_prefix"))) protectedHcms.add(h);
    }
    if (authz.isEmpty()) {
      out.add(fail("adapter.fail-mode", "BK-L21", file + ": no ext_authz filter, requests are not checked by the gate"));
    } else {
      List<String> problems = new ArrayList<>();
      for (Map<String, Object> a : authz) {
        if (Boolean.TRUE.equals(a.get("failure_mode_allow"))) problems.add("failure_mode_allow: true lets requests through when the gate fails");
        Object soe = a.get("status_on_error");
        if (soe instanceof Map<?, ?> s && s.get("code") != null) {
          String code = s.get("code").toString();
          if (code.equals("OK") || code.equals("200") || code.startsWith("2")) problems.add("status_on_error " + code + " answers success on gate errors");
        }
      }
      for (Map<String, Object> h : protectedHcms) {
        if (!hasAuthz(h)) problems.add("listener " + h.getOrDefault("stat_prefix", "?") + " has no ext_authz");
      }
      out.add(problems.isEmpty() ? pass("adapter.fail-mode", "BK-L21", file + ": ext_authz fails closed")
          : fail("adapter.fail-mode", "BK-L21", file + ": " + String.join("; ", problems)));
    }
    // BK-X13: cabeçalhos de identidade de fora são removidos antes do gate.
    List<String> missing = new ArrayList<>();
    for (Map<String, Object> h : protectedHcms) {
      if (!hasAuthz(h)) continue;
      Set<String> removed = new java.util.HashSet<>();
      walk(h, m -> {
        Object r = m.get("remove");
        if (r != null) removed.add(r.toString().toLowerCase(Locale.ROOT));
        Object l = m.get("request_headers_to_remove");
        if (l instanceof List<?> list) for (Object o : list) removed.add(String.valueOf(o).toLowerCase(Locale.ROOT));
      });
      for (String id : Stack.IDENTITY_HEADERS) if (!removed.contains(id)) missing.add(id);
    }
    out.add(missing.isEmpty() ? pass("adapter.identity-headers", "BK-X13", file + ": identity headers from outside are removed")
        : fail("adapter.identity-headers", "BK-X13", file + ": headers not removed before the gate: " + missing));
    // BK-E11: XFCC só do edge; sem mTLS de salto, o Envoy precisa sanitizar.
    List<String> xfcc = new ArrayList<>();
    for (Map<String, Object> h : protectedHcms) {
      if (!hasAuthz(h)) continue;
      String mode = String.valueOf(h.getOrDefault("forward_client_cert_details", "SANITIZE"));
      if (mode.equals("SANITIZE") || mode.equals("SANITIZE_SET")) continue;
      if (mode.equals("FORWARD_ONLY") && requiresClientCert(cfg, h)) continue;
      xfcc.add("forward_client_cert_details " + mode + " on a listener that does not authenticate the hop");
    }
    out.add(xfcc.isEmpty() ? pass("adapter.xfcc", "BK-E11", file + ": x-forwarded-client-cert cannot be forged from outside")
        : fail("adapter.xfcc", "BK-E11", file + ": " + String.join("; ", xfcc)));
    return out;
  }

  private static boolean hasAuthz(Map<String, Object> hcm) {
    boolean[] found = {false};
    walk(hcm, m -> {
      Object t = m.get("@type");
      if (t != null && t.toString().endsWith("ext_authz.v3.ExtAuthz")) found[0] = true;
    });
    return found[0];
  }

  /** A cadeia de filtros que contém este HCM exige certificado de cliente? */
  private static boolean requiresClientCert(Map<String, Object> cfg, Map<String, Object> hcm) {
    boolean[] result = {false};
    walk(cfg, m -> {
      if (!(m.get("filters") instanceof List<?> filters)) return;
      boolean contains = false;
      for (Object f : filters) {
        if (f instanceof Map<?, ?> fm && fm.get("typed_config") == hcm) contains = true;
      }
      if (!contains) return;
      if (m.get("transport_socket") instanceof Map<?, ?> ts && ts.get("typed_config") instanceof Map<?, ?> tc
          && Boolean.TRUE.equals(tc.get("require_client_certificate"))) {
        result[0] = true;
      }
    });
    return result[0];
  }

  @SuppressWarnings("unchecked")
  static void walk(Object o, java.util.function.Consumer<Map<String, Object>> f) {
    if (o instanceof Map<?, ?> m) {
      f.accept((Map<String, Object>) m);
      for (Object v : m.values()) walk(v, f);
    } else if (o instanceof List<?> l) {
      for (Object v : l) walk(v, f);
    }
  }

  // ---------------------------------------------------------------- imagens

  /** BK-H21 e BK-L42. */
  static List<Result> images(Ctx c) {
    List<Result> out = new ArrayList<>();
    String composeFile = Config.str(c.config().raw(), "compose").orElse("compose.yaml");
    Path p = c.file(composeFile);
    if (!Files.exists(p)) return List.of(skip("images.digest", "BK-H21", "no " + composeFile));
    Map<String, Object> compose;
    try {
      compose = Yaml.parseMap(Files.readString(p, StandardCharsets.UTF_8));
    } catch (IOException | RuntimeException e) {
      return List.of(fail("images.digest", "BK-H21", composeFile + " unreadable: " + e.getMessage()));
    }
    List<String> tagOnly = new ArrayList<>();
    List<String> refs = new ArrayList<>();
    Object services = compose.get("services");
    if (services instanceof Map<?, ?> s) {
      for (Map.Entry<?, ?> e : s.entrySet()) {
        if (!(e.getValue() instanceof Map<?, ?> svc)) continue;
        String image = String.valueOf(svc.get("image"));
        refs.add(image);
        if (!image.matches(".*@sha256:[0-9a-f]{64}")) tagOnly.add(e.getKey() + "=" + image);
      }
    }
    if (tagOnly.isEmpty()) out.add(pass("images.digest", "BK-H21", "every image is referenced by digest"));
    else if (c.lab()) out.add(warn("images.digest", "BK-H21", "lab images by tag (resolve a possessio.lock before production): " + tagOnly));
    else out.add(fail("images.digest", "BK-H21", "images referenced only by tag: " + tagOnly));
    Path lockFile = c.file("possessio.lock");
    if (Files.exists(lockFile)) {
      try {
        Lock lock = Lock.parse(Files.readString(lockFile, StandardCharsets.UTF_8));
        List<String> outside = new ArrayList<>();
        for (String r : refs) {
          if (r.contains("@sha256:") && lock.components().stream().noneMatch(x -> x.reference().equals(r))) outside.add(r);
        }
        out.add(outside.isEmpty() ? pass("images.lock", "BK-L42", "every digest comes from possessio.lock")
            : fail("images.lock", "BK-L42", "digests not in possessio.lock: " + outside));
      } catch (IOException | RuntimeException e) {
        out.add(fail("images.lock", "BK-L42", "possessio.lock unreadable: " + e.getMessage()));
      }
    } else if (!c.lab()) {
      out.add(fail("images.lock", "BK-L42", "production without possessio.lock"));
    }
    return out;
  }

  // ---------------------------------------------------------------- modos

  /** BK-L24 e BK-X4: rotas com modo, responsável e dias até expirar. */
  static List<Map<String, Object>> modeReport(Ctx c, Map<String, Double> wouldDeny) {
    List<Map<String, Object>> out = new ArrayList<>();
    for (Config.Route r : c.config().routes()) {
      Map<String, Object> m = new LinkedHashMap<>();
      m.put("host", r.host());
      m.put("path", r.path());
      m.put("declared_mode", r.declaredMode().id());
      m.put("mode", r.mode(c.today()).id());
      m.put("owner", r.owner().orElse(null));
      m.put("days_to_expiry", r.declaredMode() == Config.Mode.ENFORCE ? null : r.daysToExpiry(c.today()));
      m.put("would_deny_rate", r.declaredMode() == Config.Mode.MONITOR ? wouldDeny.get(Stack.routeId(r)) : null);
      out.add(m);
    }
    return out;
  }

  static List<Result> modes(Ctx c) {
    List<String> soon = new ArrayList<>();
    List<String> expired = new ArrayList<>();
    for (Config.Route r : c.config().routes()) {
      if (r.declaredMode() == Config.Mode.ENFORCE) continue;
      long d = r.daysToExpiry(c.today());
      if (r.expired(c.today())) expired.add(r.host() + r.path());
      else if (d <= 7) soon.add(r.host() + r.path() + " (" + d + " d)");
    }
    List<Result> out = new ArrayList<>();
    if (!expired.isEmpty()) out.add(warn("modes.expiry", "BK-X4", "exceptions expired, now enforce: " + expired));
    else if (!soon.isEmpty()) out.add(warn("modes.expiry", "BK-X4", "exceptions expiring within 7 days: " + soon));
    else out.add(pass("modes.expiry", "BK-X4", "no exception close to expiry"));
    return out;
  }

  /** O {@code possessio-gate.json} declara os mesmos modos que o {@code possessio.yaml}. */
  @SuppressWarnings("unchecked")
  static List<Result> gateSync(Ctx c) {
    String file = Config.str(c.config().section("gate"), "config").orElse("possessio-gate.json");
    Path p = c.file(file);
    if (!Files.exists(p)) return List.of(skip("gate.config-sync", "BK-X6", "no " + file));
    try {
      Map<String, Object> g = (Map<String, Object>) new JsonIn(Files.readString(p, StandardCharsets.UTF_8)).parse();
      Map<String, String> declared = new LinkedHashMap<>();
      for (Config.Route r : c.config().routes()) declared.put(Stack.routeId(r), r.declaredMode().id() + "|" + r.policy());
      Map<String, String> actual = new LinkedHashMap<>();
      for (Map<String, Object> r : Config.maps(g.get("routes"), "routes")) {
        actual.put(String.valueOf(r.get("id")), r.getOrDefault("mode", "enforce") + "|" + r.get("require"));
      }
      if (declared.equals(actual)) return List.of(pass("gate.config-sync", "BK-X6", file + " matches possessio.yaml"));
      List<String> diff = new ArrayList<>();
      for (String id : declared.keySet()) if (!declared.get(id).equals(actual.get(id))) diff.add(id + ": declared " + declared.get(id) + ", gate " + actual.get(id));
      for (String id : actual.keySet()) if (!declared.containsKey(id)) diff.add(id + ": only in the gate");
      return List.of(fail("gate.config-sync", "BK-X6", file + " differs from possessio.yaml: " + diff));
    } catch (IOException | RuntimeException e) {
      return List.of(fail("gate.config-sync", "BK-X6", file + " unreadable: " + e.getMessage()));
    }
  }

  // ---------------------------------------------------------------- relógio

  /** BK-L20 e BK-E47: desvio de relógio pelo cabeçalho {@code Date} dos componentes declarados. */
  static List<Result> clock(Ctx c) {
    List<Map<String, Object>> comps = Config.maps(c.config().raw().get("components"), "components");
    List<Map<String, Object>> withClock = comps.stream().filter(m -> m.get("clock_url") != null).toList();
    if (withClock.isEmpty()) return List.of(skip("clock.drift", "BK-E47", "no component declares clock_url"));
    List<String> drift = new ArrayList<>();
    List<String> unreachable = new ArrayList<>();
    long worst = 0;
    for (Map<String, Object> comp : withClock) {
      String name = Config.str(comp, "name").orElse("?");
      try {
        HttpResponse<Void> r = c.http().send(HttpRequest.newBuilder(URI.create(comp.get("clock_url").toString()))
            .method("HEAD", HttpRequest.BodyPublishers.noBody()).timeout(Duration.ofSeconds(3)).build(), HttpResponse.BodyHandlers.discarding());
        Optional<String> date = r.headers().firstValue("date");
        if (date.isEmpty()) {
          unreachable.add(name + " (no Date header)");
          continue;
        }
        Instant theirs = ZonedDateTime.parse(date.get(), DateTimeFormatter.RFC_1123_DATE_TIME).toInstant();
        long s = Math.abs(ChronoUnit.SECONDS.between(c.now(), theirs));
        worst = Math.max(worst, s);
        if (s > 2) drift.add(name + " (" + s + " s)");
      } catch (IOException | RuntimeException e) {
        unreachable.add(name);
      } catch (InterruptedException e) {
        Thread.currentThread().interrupt();
        unreachable.add(name);
      }
    }
    List<Result> out = new ArrayList<>();
    if (!drift.isEmpty()) out.add(fail("clock.drift", "BK-E47", "clock drift above 2 s: " + drift));
    else out.add(pass("clock.drift", "BK-E47", "worst drift " + worst + " s"));
    if (!unreachable.isEmpty()) out.add(warn("clock.reachable", "BK-L20", "clock not measured: " + unreachable));
    return out;
  }

  static List<String> strings(Object o) {
    List<String> out = new ArrayList<>();
    if (o instanceof List<?> l) for (Object e : l) out.add(String.valueOf(e));
    return out;
  }
}

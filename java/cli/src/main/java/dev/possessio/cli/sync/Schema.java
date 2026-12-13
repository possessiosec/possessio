// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only
package dev.possessio.cli.sync;

import dev.possessio.server.Jwk;
import java.io.ByteArrayInputStream;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.cert.CertificateException;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.time.Duration;
import java.time.Instant;
import java.time.format.DateTimeParseException;
import java.util.ArrayList;
import java.util.Base64;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.regex.Pattern;

/** Esquema do payload (control-plane-sync §4.2), o mesmo do {@code cpsync} Go. */
final class Schema {
  private Schema() {}

  static final Duration MAX_RELAX = Duration.ofDays(30);
  static final Pattern ORG = Pattern.compile("^[a-z0-9][a-z0-9-]{0,62}$");
  static final Pattern ID = Pattern.compile("^[a-z0-9][a-z0-9._-]{0,63}$");
  static final Pattern METHOD = Pattern.compile("^[A-Z]{1,16}$");
  static final Pattern STEP = Pattern.compile("^[a-z0-9][a-z0-9-]{0,31}$");
  static final Pattern PRINT = Pattern.compile("^[!-~]{1,128}$");
  static final Pattern DEVICE = Pattern.compile("^[A-Za-z0-9._:-]{1,128}$");
  static final Pattern ORIGIN = Pattern.compile("^https://[a-z0-9]([a-z0-9.-]{0,251}[a-z0-9])?(:[0-9]{1,5})?$");
  static final Pattern SEGMENTS = Pattern.compile("^(/[A-Za-z0-9._~-]+)+$");
  static final Pattern INSTANT = Pattern.compile("^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\\.[0-9]{1,9})?Z$");
  static final Pattern X5T = Pattern.compile("^[A-Za-z0-9_-]{43}$");
  static final Set<String> REQUIRES = Set.of("dpop", "dpop+device", "dpop+device+mtls", "dbsc", "dbsc-or-dpop");

  static final Set<String> TOP = Set.of("v", "org", "version", "issued", "nextUpdate", "policy", "crl", "deviceCa", "jwks", "registryDelta");
  static final Set<String> POLICY = Set.of("antiDowngrade", "routes", "posture");
  static final Set<String> POSTURE = Set.of("value", "owner", "reviewBy");
  static final Set<String> ROUTE = Set.of("id", "match", "methods", "origin", "backend", "require", "stepUp", "acr", "mode", "owner", "setAt", "expiresAt", "changedBy");
  static final Set<String> CRL = Set.of("revoked");
  static final Set<String> JWKS = Set.of("keys");
  static final Set<String> JWK = Set.of("kty", "crv", "x", "y", "kid", "alg", "use");
  static final Set<String> DELTA = Set.of("since", "revoked");

  /** Recusa de esquema: membro desconhecido (BK-R17) ou valor fora da regra. */
  static final class SchemaException extends RuntimeException {
    private static final long serialVersionUID = 1L;
    final boolean unknown;

    SchemaException(boolean unknown) {
      super(unknown ? "membro desconhecido" : "esquema");
      this.unknown = unknown;
    }
  }

  static SchemaException malformed() { return new SchemaException(false); }

  static boolean only(Map<?, ?> m, Set<String> allowed) {
    for (Object k : m.keySet()) if (!allowed.contains(k)) return false;
    return true;
  }

  @SuppressWarnings("unchecked")
  static Map<String, Object> obj(Object o) { return o instanceof Map<?, ?> ? (Map<String, Object>) o : null; }

  /** Primeira passada: membro fora da lista em qualquer nível, antes de olhar valores. */
  static boolean unknownMembers(Map<String, Object> top) {
    if (!only(top, TOP)) return true;
    Map<String, Object> p = obj(top.get("policy"));
    if (p != null) {
      if (!only(p, POLICY)) return true;
      if (obj(p.get("posture")) != null && !only(obj(p.get("posture")), POSTURE)) return true;
      if (p.get("routes") instanceof List<?> rs) for (Object r : rs) if (obj(r) != null && !only(obj(r), ROUTE)) return true;
    }
    Map<String, Object> c = obj(top.get("crl"));
    if (c != null && !only(c, CRL)) return true;
    Map<String, Object> j = obj(top.get("jwks"));
    if (j != null) {
      if (!only(j, JWKS)) return true;
      if (j.get("keys") instanceof List<?> ks) for (Object k : ks) if (obj(k) != null && !only(obj(k), JWK)) return true;
    }
    Map<String, Object> d = obj(top.get("registryDelta"));
    return d != null && !only(d, DELTA);
  }

  /** String opcional ou obrigatória que casa com re; null quando ausente e opcional. */
  static String str(Map<String, Object> m, String k, Pattern re, boolean required) {
    if (!m.containsKey(k)) {
      if (required) throw malformed();
      return null;
    }
    if (!(m.get(k) instanceof String s) || (re != null && !re.matcher(s).matches())) throw malformed();
    return s;
  }

  static long integer(Map<String, Object> m, String k, long min) {
    if (!(m.get(k) instanceof Long n) || n < min) throw malformed();
    return n;
  }

  static List<String> strList(Map<String, Object> m, String k, Pattern re, int max) {
    if (!m.containsKey(k)) return List.of();
    if (!(m.get(k) instanceof List<?> l) || l.size() > max) throw malformed();
    Set<String> seen = new LinkedHashSet<>();
    for (Object e : l) {
      if (!(e instanceof String s) || !re.matcher(s).matches() || !seen.add(s)) throw malformed();
    }
    return List.copyOf(seen);
  }

  static Instant instant(Map<String, Object> m, String k) {
    if (!m.containsKey(k)) return null;
    if (!(m.get(k) instanceof String s) || !INSTANT.matcher(s).matches()) throw malformed();
    try {
      return Instant.parse(s);
    } catch (DateTimeParseException e) {
      throw malformed();
    }
  }

  static boolean matchOk(String match) {
    if (match.equals("/") || match.equals("/**")) return true;
    String base = match.endsWith("/**") ? match.substring(0, match.length() - 3) : match;
    if (base.contains("*") || !SEGMENTS.matcher(base).matches()) return false;
    for (String seg : base.split("/", -1)) if (seg.equals(".") || seg.equals("..")) return false;
    return true;
  }

  /** Uma rota do bundle, com os membros de uma rota de possessio-gate.json. */
  record RouteSpec(String id, String match, List<String> methods, String origin, String backend, String require, List<String> stepUp,
      String acr, String mode, String owner, String changedBy, Instant setAt, Instant expiresAt, Map<String, Object> raw) {}

  static RouteSpec route(Map<String, Object> m) {
    String id = str(m, "id", ID, true);
    if (id.equals("default")) throw malformed();
    String match = str(m, "match", null, true);
    if (!matchOk(match)) throw malformed();
    List<String> methods = strList(m, "methods", METHOD, 16);
    String origin = nz(str(m, "origin", ORIGIN, false));
    String backend = nz(str(m, "backend", ID, false));
    String require = str(m, "require", null, false);
    if (require == null) require = "dpop";
    if (!REQUIRES.contains(require)) throw malformed();
    List<String> stepUp = strList(m, "stepUp", STEP, 8);
    String acr = nz(str(m, "acr", PRINT, false));
    String owner = nz(str(m, "owner", null, false));
    String changedBy = nz(str(m, "changedBy", null, false));
    if (owner.length() > 128 || changedBy.length() > 128) throw malformed();
    Instant setAt = instant(m, "setAt");
    Instant expiresAt = instant(m, "expiresAt");
    String mode = str(m, "mode", null, false);
    if (mode == null) mode = "enforce";
    switch (mode) {
      case "enforce" -> {}
      case "monitor", "off" -> {
        if (owner.isBlank() || setAt == null || expiresAt == null || expiresAt.isAfter(setAt.plus(MAX_RELAX))) throw malformed();
      }
      default -> throw malformed();
    }
    return new RouteSpec(id, match, methods, origin, backend, require, stepUp, acr, mode, owner, changedBy, setAt, expiresAt, m);
  }

  private static String nz(String s) { return s == null ? "" : s; }

  record Policy(boolean antiDowngrade, List<RouteSpec> routes, List<Object> raw, Posture posture) {
    Policy(boolean antiDowngrade, List<RouteSpec> routes, List<Object> raw) { this(antiDowngrade, routes, raw, Posture.NORMAL); }
  }

  /** Postura da implantação (reonboard.md BK-O10..O15): normal, ou paranoia com dono e revisão. */
  record Posture(String value, String owner, Instant reviewBy) {
    static final Posture NORMAL = new Posture("normal", "", null);
    boolean paranoia() { return value.equals("paranoia"); }
  }

  static Posture posture(Object v) {
    Map<String, Object> m = obj(v);
    if (m == null || !(m.get("value") instanceof String val)) throw malformed();
    switch (val) {
      case "normal" -> {
        if (m.size() != 1) throw malformed();
        return Posture.NORMAL;
      }
      case "paranoia" -> {
        String owner = str(m, "owner", ID, true);
        Instant review = instant(m, "reviewBy");
        if (review == null) throw malformed();
        return new Posture(val, owner, review);
      }
      default -> throw malformed();
    }
  }

  static Policy policy(Object v) {
    Map<String, Object> m = obj(v);
    if (m == null || !(m.get("antiDowngrade") instanceof Boolean ad) || !(m.get("routes") instanceof List<?> rs) || rs.size() > 512)
      throw malformed();
    List<RouteSpec> routes = new ArrayList<>();
    Set<String> ids = new HashSet<>();
    for (Object x : rs) {
      Map<String, Object> rm = obj(x);
      if (rm == null) throw malformed();
      RouteSpec r = route(rm);
      if (!ids.add(r.id())) throw malformed();
      routes.add(r);
    }
    Posture posture = m.containsKey("posture") ? posture(m.get("posture")) : Posture.NORMAL;
    return new Policy(ad, List.copyOf(routes), List.copyOf(rs), posture);
  }

  /** Listas de confiança e revogação. */
  record Trust(boolean hasCrl, boolean hasDeviceCa, boolean hasJwks, List<String> revoked, List<byte[]> deviceCa, Set<String> deviceCaSet,
      List<Map<String, Object>> jwks, Set<String> jwksSet) {}

  record Delta(long since, List<String> revoked) {}

  static byte[] b64Strict(String s) {
    try {
      byte[] b = Base64.getUrlDecoder().decode(s);
      if (!Base64.getUrlEncoder().withoutPadding().encodeToString(b).equals(s)) throw malformed();
      return b;
    } catch (IllegalArgumentException e) {
      throw malformed();
    }
  }

  static String b64(byte[] b) { return Base64.getUrlEncoder().withoutPadding().encodeToString(b); }

  static byte[] sha256(byte[] b) {
    try {
      return MessageDigest.getInstance("SHA-256").digest(b);
    } catch (NoSuchAlgorithmException e) {
      throw new IllegalStateException(e);
    }
  }

  static Trust trust(Map<String, Object> top) {
    boolean hasCrl = false, hasCa = false, hasJwks = false;
    List<String> revoked = List.of();
    List<byte[]> cas = new ArrayList<>();
    Set<String> caSet = new LinkedHashSet<>();
    List<Map<String, Object>> jwks = new ArrayList<>();
    Set<String> jwksSet = new LinkedHashSet<>();
    if (top.containsKey("crl")) {
      Map<String, Object> c = obj(top.get("crl"));
      if (c == null || !c.containsKey("revoked")) throw malformed();
      revoked = strList(c, "revoked", X5T, 65536);
      for (String x : revoked) if (b64Strict(x).length != 32) throw malformed();
      hasCrl = true;
    }
    if (top.containsKey("deviceCa")) {
      if (!(top.get("deviceCa") instanceof List<?> l) || l.size() > 16) throw malformed();
      hasCa = true;
      for (Object e : l) {
        if (!(e instanceof String s) || s.length() > 16384) throw malformed();
        byte[] der;
        try {
          der = Base64.getDecoder().decode(s);
        } catch (IllegalArgumentException ex) {
          throw malformed();
        }
        if (!Base64.getEncoder().encodeToString(der).equals(s)) throw malformed();
        try {
          X509Certificate cert = (X509Certificate) CertificateFactory.getInstance("X.509").generateCertificate(new ByteArrayInputStream(der));
          if (cert.getBasicConstraints() < 0) throw malformed();
          if (!java.util.Arrays.equals(cert.getEncoded(), der)) throw malformed();
        } catch (CertificateException | RuntimeException ex) {
          if (ex instanceof SchemaException se) throw se;
          throw malformed();
        }
        if (!caSet.add(b64(sha256(der)))) throw malformed();
        cas.add(der);
      }
    }
    if (top.containsKey("jwks")) {
      Map<String, Object> j = obj(top.get("jwks"));
      if (j == null || !(j.get("keys") instanceof List<?> ks) || ks.isEmpty() || ks.size() > 32) throw malformed();
      hasJwks = true;
      Set<String> kids = new HashSet<>();
      for (Object e : ks) {
        Map<String, Object> k = obj(e);
        if (k == null) throw malformed();
        String kid = str(k, "kid", PRINT, true);
        String alg = str(k, "alg", null, false);
        String use = str(k, "use", null, false);
        if (!kids.add(kid) || (alg != null && !alg.equals("ES256")) || (use != null && !use.equals("sig"))) throw malformed();
        Map<String, Object> pub = new LinkedHashMap<>();
        pub.put("kty", k.get("kty"));
        pub.put("crv", k.get("crv"));
        pub.put("x", k.get("x"));
        pub.put("y", k.get("y"));
        try {
          Jwk.p256PublicKey(pub);
          jwksSet.add(Jwk.thumbprint(pub));
        } catch (IllegalArgumentException ex) {
          throw malformed();
        }
        jwks.add(k);
      }
    }
    return new Trust(hasCrl, hasCa, hasJwks, revoked, List.copyOf(cas), Set.copyOf(caSet), List.copyOf(jwks), Set.copyOf(jwksSet));
  }

  static Delta delta(Map<String, Object> top) {
    if (!top.containsKey("registryDelta")) return null;
    Map<String, Object> d = obj(top.get("registryDelta"));
    if (d == null) throw malformed();
    long since = integer(d, "since", 0);
    if (!d.containsKey("revoked")) throw malformed();
    return new Delta(since, strList(d, "revoked", DEVICE, 65536));
  }
}

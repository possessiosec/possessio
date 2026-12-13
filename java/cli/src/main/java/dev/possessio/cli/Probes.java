// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only
package dev.possessio.cli;

import dev.possessio.server.Jwk;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.math.BigInteger;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.security.KeyStore;
import java.security.MessageDigest;
import java.security.Signature;
import java.security.cert.X509Certificate;
import java.security.interfaces.ECPublicKey;
import java.util.ArrayList;
import java.util.Base64;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import javax.net.ssl.SNIHostName;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.TrustManagerFactory;

/**
 * Sondas ativas do {@code doctor --probe} (BK-L22, BK-L23). Só tocam hosts listados na
 * configuração, só usam uma chave de laboratório gerada na hora e marcam cada requisição com
 * {@code Possessio-Doctor} e um id de requisição. Nada do que é enviado aparece na saída.
 */
final class Probes {
  static final String MARKER = "Possessio-Doctor";
  static final Set<Integer> REFUSALS = Set.of(400, 401, 403, 404, 421, 503);

  private final Cli.Io io;
  private final DoctorChecks.Ctx ctx;

  Probes(Cli.Io io, DoctorChecks.Ctx ctx) {
    this.io = io;
    this.ctx = ctx;
  }

  record Target(String host, URI connect) {}

  record Response(int status, String body) {}

  List<DoctorChecks.Result> run() {
    Map<String, Object> probe = ctx.config().section("probe");
    Set<String> allowed = ctx.config().declaredHosts();
    List<Target> targets = new ArrayList<>();
    List<URI> backends = new ArrayList<>();
    List<String> outOfScope = new ArrayList<>();
    for (Map<String, Object> t : Config.maps(probe.get("targets"), "probe.targets")) {
      String host = Config.str(t, "host").orElse("").toLowerCase(Locale.ROOT);
      URI url = URI.create(Config.str(t, "url").orElse("https://" + host + "/"));
      targets.add(new Target(host, url));
      if (!allowed.contains(host)) outOfScope.add(host);
      if (url.getHost() == null || !allowed.contains(url.getHost().toLowerCase(Locale.ROOT))) outOfScope.add(String.valueOf(url.getHost()));
    }
    if (targets.isEmpty()) {
      // Sem endereço explícito, sonda cada host público declarado nas rotas, na porta 443.
      for (Config.Route r : ctx.config().routes()) {
        Target t = new Target(r.host(), URI.create("https://" + r.host() + "/"));
        if (targets.stream().noneMatch(x -> x.host().equals(t.host()))) targets.add(t);
      }
    }
    for (String b : DoctorChecks.strings(probe.get("backends"))) {
      URI u = URI.create(b);
      backends.add(u);
      if (u.getHost() == null || !allowed.contains(u.getHost().toLowerCase(Locale.ROOT))) outOfScope.add(String.valueOf(u.getHost()));
    }
    if (!outOfScope.isEmpty()) {
      // Falha fechada: nenhuma sonda sai se qualquer alvo estiver fora da lista.
      return List.of(DoctorChecks.fail("probe.scope", "BK-L22",
          "probe targets outside the configured hosts, nothing was sent: " + new LinkedHashSet<>(outOfScope)));
    }
    List<DoctorChecks.Result> out = new ArrayList<>();
    out.add(DoctorChecks.pass("probe.scope", "BK-L22", "probing only " + allowed));
    KeyPair lab;
    try {
      lab = LabPki.ecKey(io.random());
    } catch (GeneralSecurityException e) {
      return List.of(DoctorChecks.fail("probe", "BK-L23", "cannot create the lab probe key"));
    }
    SSLContext tls = tls(probe);
    out.add(forgedHeaders(targets, tls));
    out.add(labToken(targets, tls, lab));
    out.add(bypass(backends));
    out.add(nonPublicHost(targets, tls));
    return out;
  }

  private String requestId() {
    byte[] b = new byte[8];
    io.random().nextBytes(b);
    return "doctor-" + HexFormat.of().formatHex(b);
  }

  private DoctorChecks.Result forgedHeaders(List<Target> targets, SSLContext tls) {
    List<String> problems = new ArrayList<>();
    List<String> inconclusive = new ArrayList<>();
    for (Target t : targets) {
      String marker = requestId().replace("doctor-", "forged");
      Map<String, String> h = new LinkedHashMap<>();
      h.put("x-forwarded-client-cert", "By=spiffe://" + marker + ".invalid;Hash=" + "0".repeat(64) + ";Subject=\"CN=" + marker + "\"");
      h.put("possessio-context", marker + ".e30." + marker);
      h.put("x-possessio-user", marker);
      h.put("x-possessio-device", marker);
      h.put("x-possessio-mode", "off");
      Optional<Response> r = send(t, t.host(), "GET", t.connect().getRawPath(), h, tls);
      if (r.isEmpty()) {
        inconclusive.add(t.host() + " unreachable");
      } else if (REFUSALS.contains(r.get().status())) {
        continue;
      } else if (r.get().body().contains(marker)) {
        problems.add(t.host() + " forwarded the forged headers (" + r.get().status() + ")");
      } else if (r.get().status() < 400) {
        inconclusive.add(t.host() + " accepted the request (" + r.get().status() + "), stripping not observable");
      }
    }
    if (!problems.isEmpty()) return DoctorChecks.fail("probe.forged-headers", "BK-L22", String.join("; ", problems));
    if (!inconclusive.isEmpty()) return DoctorChecks.warn("probe.forged-headers", "BK-L22", String.join("; ", inconclusive));
    return DoctorChecks.pass("probe.forged-headers", "BK-L22", "forged XFCC, Possessio-Context and X-Possessio-* refused or stripped");
  }

  private DoctorChecks.Result labToken(List<Target> targets, SSLContext tls, KeyPair lab) {
    List<String> problems = new ArrayList<>();
    List<String> unreachable = new ArrayList<>();
    for (Target t : targets) {
      String path = t.connect().getRawPath() == null || t.connect().getRawPath().isEmpty() ? "/" : t.connect().getRawPath();
      String htu = "https://" + t.host() + path.replaceAll("\\?.*$", "");
      String token = jwt(lab, Map.of("typ", "at+jwt"), claims(Map.of(
          "iss", "https://possessio-doctor.invalid", "sub", "possessio-doctor", "aud", "api",
          "cnf", Map.of("jkt", Jwk.thumbprint(jwk(lab))))));
      String proof = jwt(lab, Map.of("typ", "dpop+jwt", "jwk", jwk(lab)), claims(Map.of("htm", "GET", "htu", htu, "ath", ath(token))));
      for (String scheme : List.of("DPoP", "Bearer")) {
        Map<String, String> h = new LinkedHashMap<>();
        h.put("authorization", scheme + " " + token);
        if (scheme.equals("DPoP")) h.put("dpop", proof);
        Optional<Response> r = send(t, t.host(), "GET", path, h, tls);
        if (r.isEmpty()) unreachable.add(t.host());
        else if (r.get().status() != 401 && r.get().status() != 403) {
          problems.add(t.host() + " answered " + r.get().status() + " to a " + scheme + " token from an untrusted lab key");
        }
      }
    }
    if (!problems.isEmpty()) return DoctorChecks.fail("probe.lab-token", "BK-L22", String.join("; ", problems));
    if (!unreachable.isEmpty()) return DoctorChecks.warn("probe.lab-token", "BK-L22", "unreachable: " + new LinkedHashSet<>(unreachable));
    return DoctorChecks.pass("probe.lab-token", "BK-L22", "token bound to a lab key refused with DPoP and as Bearer");
  }

  private DoctorChecks.Result bypass(List<URI> backends) {
    if (backends.isEmpty()) return DoctorChecks.skip("probe.backend-bypass", "BK-L22", "no probe.backends declared");
    List<String> reachable = new ArrayList<>();
    for (URI b : backends) {
      int port = b.getPort() > 0 ? b.getPort() : (b.getScheme().equals("https") ? 443 : 80);
      try (Socket s = new Socket()) {
        s.connect(new InetSocketAddress(b.getHost(), port), 2000);
        reachable.add(b.getHost() + ":" + port);
      } catch (IOException e) {
        // não conectou: é o esperado
      }
    }
    return reachable.isEmpty() ? DoctorChecks.pass("probe.backend-bypass", "BK-L22", "backends not reachable around the proxy")
        : DoctorChecks.fail("probe.backend-bypass", "BK-L22", "backend reachable without the proxy: " + reachable);
  }

  private DoctorChecks.Result nonPublicHost(List<Target> targets, SSLContext tls) {
    List<String> problems = new ArrayList<>();
    List<String> unreachable = new ArrayList<>();
    for (Target t : targets) {
      Optional<Response> r = send(t, "possessio-doctor.internal", "GET", "/", Map.of(), tls);
      if (r.isEmpty()) unreachable.add(t.host());
      else if (r.get().status() < 400) problems.add(t.host() + " served Host possessio-doctor.internal (" + r.get().status() + ")");
    }
    if (problems.isEmpty() && !unreachable.isEmpty()) {
      return DoctorChecks.warn("probe.host", "BK-L22", "unreachable: " + unreachable);
    }
    return problems.isEmpty() ? DoctorChecks.pass("probe.host", "BK-L22", "non-public Host refused")
        : DoctorChecks.fail("probe.host", "BK-L22", String.join("; ", problems));
  }

  // ---------------------------------------------------------------- HTTP/1.1 mínimo

  /** HTTP/1.1 com Host e SNI escolhidos; cabeçalhos de marcação em toda requisição (BK-L23). */
  Optional<Response> send(Target t, String hostHeader, String method, String path, Map<String, String> headers, SSLContext tls) {
    URI u = t.connect();
    boolean https = "https".equals(u.getScheme());
    int port = u.getPort() > 0 ? u.getPort() : (https ? 443 : 80);
    String id = requestId();
    try (Socket raw = new Socket()) {
      raw.connect(new InetSocketAddress(u.getHost(), port), 3000);
      raw.setSoTimeout(5000);
      Socket s = raw;
      if (https) {
        SSLSocket ssl = (SSLSocket) tls.getSocketFactory().createSocket(raw, t.host(), port, true);
        SSLParameters p = ssl.getSSLParameters();
        p.setServerNames(List.of(new SNIHostName(t.host())));
        p.setEndpointIdentificationAlgorithm("HTTPS");
        ssl.setSSLParameters(p);
        ssl.startHandshake();
        s = ssl;
      }
      StringBuilder req = new StringBuilder();
      req.append(method).append(' ').append(path == null || path.isEmpty() ? "/" : path).append(" HTTP/1.1\r\n");
      req.append("Host: ").append(hostHeader).append("\r\n");
      req.append(MARKER).append(": ").append(id).append("\r\n");
      req.append("X-Request-Id: ").append(id).append("\r\n");
      req.append("User-Agent: possessio-doctor/").append(Cli.VERSION).append("\r\n");
      for (Map.Entry<String, String> e : headers.entrySet()) req.append(e.getKey()).append(": ").append(e.getValue()).append("\r\n");
      req.append("Connection: close\r\n\r\n");
      OutputStream os = s.getOutputStream();
      os.write(req.toString().getBytes(StandardCharsets.ISO_8859_1));
      os.flush();
      return Optional.of(read(s.getInputStream()));
    } catch (IOException | RuntimeException e) {
      return Optional.empty();
    }
  }

  private static Response read(InputStream in) throws IOException {
    ByteArrayOutputStream buf = new ByteArrayOutputStream();
    byte[] b = new byte[8192];
    int n;
    while (buf.size() < 65536 && (n = in.read(b)) > 0) buf.write(b, 0, n);
    String text = buf.toString(StandardCharsets.ISO_8859_1);
    int sp = text.indexOf(' ');
    if (!text.startsWith("HTTP/1.") || sp < 0 || text.length() < sp + 4) throw new IOException("not an HTTP response");
    int status = Integer.parseInt(text.substring(sp + 1, sp + 4));
    int bodyAt = text.indexOf("\r\n\r\n");
    return new Response(status, bodyAt < 0 ? "" : text.substring(bodyAt + 4));
  }

  private SSLContext tls(Map<String, Object> probe) {
    try {
      SSLContext c = SSLContext.getInstance("TLS");
      Optional<String> ca = Config.str(probe, "ca");
      if (ca.isEmpty()) {
        c.init(null, null, io.random());
        return c;
      }
      KeyStore ks = KeyStore.getInstance("PKCS12");
      ks.load(null, null);
      int i = 0;
      for (X509Certificate x : DoctorChecks.certs(ctx.file(ca.get()))) ks.setCertificateEntry("ca" + i++, x);
      TrustManagerFactory tmf = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
      tmf.init(ks);
      c.init(null, tmf.getTrustManagers(), io.random());
      return c;
    } catch (IOException | GeneralSecurityException e) {
      throw new IllegalStateException("probe trust store: " + e.getMessage(), e);
    }
  }

  // ---------------------------------------------------------------- JOSE de laboratório

  private Map<String, Object> claims(Map<String, Object> extra) {
    long now = ctx.now().getEpochSecond();
    Map<String, Object> m = new LinkedHashMap<>(extra);
    m.put("iat", now);
    m.put("exp", now + 60);
    m.put("jti", requestId());
    return m;
  }

  static Map<String, Object> jwk(KeyPair k) {
    ECPublicKey pub = (ECPublicKey) k.getPublic();
    Map<String, Object> m = new LinkedHashMap<>();
    m.put("kty", "EC");
    m.put("crv", "P-256");
    m.put("x", b64(fixed(pub.getW().getAffineX())));
    m.put("y", b64(fixed(pub.getW().getAffineY())));
    return m;
  }

  private static byte[] fixed(BigInteger v) {
    byte[] b = v.toByteArray();
    if (b.length == 32) return b;
    byte[] out = new byte[32];
    if (b.length > 32) System.arraycopy(b, b.length - 32, out, 0, 32);
    else System.arraycopy(b, 0, out, 32 - b.length, b.length);
    return out;
  }

  static String b64(byte[] b) { return Base64.getUrlEncoder().withoutPadding().encodeToString(b); }

  static String ath(String token) {
    try {
      return b64(MessageDigest.getInstance("SHA-256").digest(token.getBytes(StandardCharsets.US_ASCII)));
    } catch (GeneralSecurityException e) {
      throw new IllegalStateException(e);
    }
  }

  static String jwt(KeyPair k, Map<String, Object> extraHeader, Map<String, Object> claims) {
    Map<String, Object> h = new LinkedHashMap<>();
    h.put("alg", "ES256");
    h.putAll(extraHeader);
    String input = b64(JsonOut.write(h).getBytes(StandardCharsets.UTF_8)) + "." + b64(JsonOut.write(claims).getBytes(StandardCharsets.UTF_8));
    try {
      Signature s = Signature.getInstance("SHA256withECDSAinP1363Format");
      s.initSign(k.getPrivate());
      s.update(input.getBytes(StandardCharsets.US_ASCII));
      return input + "." + b64(s.sign());
    } catch (GeneralSecurityException e) {
      throw new IllegalStateException(e);
    }
  }
}

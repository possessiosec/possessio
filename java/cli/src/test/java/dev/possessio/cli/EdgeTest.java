// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only
package dev.possessio.cli;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.LocalDate;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * {@code possessio edge render}: arquivos de referência (golden) por alvo, e as propriedades de segurança que
 * cada alvo precisa ter. Para regenerar os golden: {@code ./gradlew :possessio-cli:test -Dpossessio.golden.update=true}.
 */
class EdgeTest {
  static final Path FIXTURE = Path.of("src/test/resources/edge/possessio.yaml");
  static final Path GOLDEN = Path.of("src/test/resources/edge/golden");
  static final String LICENSE = "# SPDX-License-Identifier: AGPL-3.0-only\n";
  static final LocalDate TODAY = LocalDate.of(2026, 11, 28);

  static Edge.Plan plan(String extAuthz, String layout) throws IOException {
    return Edge.plan(Config.load(FIXTURE, TODAY), extAuthz, layout);
  }

  static Map<String, String> render(String target, String extAuthz) throws IOException {
    return Edge.render(target, plan(extAuthz, "l1"));
  }

  static void golden(String dir, Map<String, String> files) throws IOException {
    boolean update = Boolean.getBoolean("possessio.golden.update");
    for (Map.Entry<String, String> e : files.entrySet()) {
      Path g = GOLDEN.resolve(dir).resolve(e.getKey());
      // golden com comentário a política exige a licença na primeira linha; a saída do render não a leva
      String license = e.getKey().matches(".*\\.(ya?ml|conf)$") ? LICENSE : "";
      if (update) {
        Files.createDirectories(g.getParent());
        Files.writeString(g, license + e.getValue(), StandardCharsets.UTF_8);
      }
      assertTrue(Files.exists(g), "golden ausente: " + g + " (rode com -Dpossessio.golden.update=true)");
      String want = Files.readString(g, StandardCharsets.UTF_8);
      assertTrue(want.startsWith(license), "golden sem licença: " + g);
      assertEquals(want.substring(license.length()), e.getValue(), "difere do golden " + g);
    }
  }

  @Test
  void goldenFiles() throws IOException {
    golden("envoy", render("envoy", "grpc"));
    golden("envoy-http", render("envoy", "http"));
    golden("envoy-l2", Edge.render("envoy", plan("grpc", "l2")));
    golden("nginx", render("nginx", "grpc"));
    golden("kong", render("kong", "grpc"));
    golden("f5xc", render("f5xc", "grpc"));
  }

  /** A config de Envoy gerada passa nas verificações do doctor: falha fechada, identidade removida, XFCC sanitizado. */
  @Test
  void envoyPassesDoctorChecks() throws IOException {
    for (String ext : List.of("grpc", "http")) {
      for (String layout : List.of("l1", "l2")) {
        String yaml = Edge.render("envoy", plan(ext, layout)).get("envoy.yaml");
        for (DoctorChecks.Result r : DoctorChecks.envoy(Yaml.parseMap(yaml), "envoy.yaml")) {
          assertTrue(r.ok(), ext + "/" + layout + ": " + r);
        }
      }
    }
    String f5 = render("f5xc", "grpc").get("envoy-behind-xc.yaml");
    for (DoctorChecks.Result r : DoctorChecks.envoy(Yaml.parseMap(f5), "envoy-behind-xc.yaml")) assertTrue(r.ok(), r.toString());
  }

  @Test
  void envoyCertificatePerRoute() throws IOException {
    String y = render("envoy", "grpc").get("envoy.yaml");
    // host só com rotas mTLS exige no handshake; host misto não exige, e a rota mTLS tem RBAC "authenticated"
    int mtlsChain = y.indexOf("- mtls.example.com");
    int apiChain = y.indexOf("- api.example.com");
    assertTrue(mtlsChain > 0 && apiChain > 0);
    String api = y.substring(apiChain, mtlsChain);
    String mtls = y.substring(mtlsChain);
    assertTrue(api.contains("require_client_certificate: false"));
    assertTrue(mtls.contains("require_client_certificate: true"));
    assertTrue(api.contains("path_separated_prefix: /v1/payments") && api.contains("authenticated: {}"));
    assertFalse(mtls.contains("authenticated: {}"));
    assertTrue(y.contains("crl:") && y.contains("device.crl") && y.contains("forward_client_cert_details: SANITIZE_SET"));
  }

  @Test
  void nginxStripsForgedIdentityAndFailsClosed() throws IOException {
    String n = render("nginx", "grpc").get("possessio.conf");
    assertTrue(n.contains("proxy_set_header X-Forwarded-Client-Cert \"\";"));
    assertTrue(n.contains("proxy_set_header Possessio-Context $possessio_context;"));
    for (String h : List.of("X-Possessio-User", "X-Possessio-Device", "X-Possessio-Mode")) {
      assertTrue(n.contains("proxy_set_header " + h + " \"\";"), h);
    }
    assertTrue(n.contains("error_page 500 = @possessio_unavailable;"));
    assertTrue(n.contains("return 503 '{\"error\":\"temporarily_unavailable\",\"reason\":\"unavailable.GATE\"}'"));
    assertTrue(n.contains("SUCCESS $ssl_client_escaped_cert;"));
    assertTrue(n.contains("ssl_crl /etc/possessio/pki/device.crl;"));
    assertTrue(n.contains("ssl_verify_client on;") && n.contains("ssl_verify_client optional;"));
    assertTrue(n.contains("if ($ssl_client_verify != SUCCESS) { return 403"));
    assertFalse(n.contains("proxy_intercept_errors on"), "erros do backend não podem cair no @possessio_denied");
  }

  @Test
  void reservedCertificateHeaderIsRefused() {
    for (String h : List.of("possessio-cert", "x-possessio-cert", "x-forwarded-client-cert", "bad header")) {
      Config c = Config.fromMap(Yaml.parseMap("routes:\n  - host: a.example.com\n    upstream: http://b:80\nedge:\n  certificateHeader: \"" + h + "\"\n"), TODAY);
      try {
        Edge.plan(c, "grpc", "l1");
        throw new AssertionError("aceitou " + h);
      } catch (Config.ConfigException expected) {
        // ok
      }
    }
  }

  @Test
  void crlWithIdpIsRefused(@TempDir Path dir) throws Exception {
    LabPki pki = LabPki.generate(TestIo.NOW, new java.security.SecureRandom(), List.of("api.example.com"));
    Files.writeString(dir.resolve("good.crl"), Pem.crl(pki.deviceCrl()));
    Files.writeString(dir.resolve("idp.crl"), Pem.crl(pki.crlWithIdpForTest()));
    Files.copy(FIXTURE, dir.resolve("possessio.yaml"));
    Files.writeString(dir.resolve("possessio.yaml"), Files.readString(dir.resolve("possessio.yaml")) + "pki:\n  crl: idp.crl\n");
    TestIo io = new TestIo(dir);
    assertEquals(2, io.run("edge", "render", "--target", "envoy", "--stdout"));
    assertTrue(io.err().contains("Issuing Distribution Point"), io.err());
    Files.writeString(dir.resolve("possessio.yaml"), Files.readString(dir.resolve("possessio.yaml")).replace("crl: idp.crl", "crl: good.crl"));
    assertEquals(0, io.run("edge", "render", "--target", "envoy", "--stdout"), io.err());
    assertTrue(io.out().contains("ext_authz"));
  }

  @Test
  void writesFilesAndValidatesUsage(@TempDir Path dir) throws IOException {
    Files.copy(FIXTURE, dir.resolve("possessio.yaml"));
    TestIo io = new TestIo(dir);
    assertEquals(0, io.run("edge", "render", "--target", "kong"), io.err());
    assertTrue(Files.exists(dir.resolve("edge/kong/kong.conf")) && Files.exists(dir.resolve("edge/kong/kong.yml")));
    assertEquals(2, io.run("edge", "render", "--target", "haproxy"));
    assertEquals(2, io.run("edge", "render"));
    assertEquals(2, io.run("edge"));
    assertEquals(2, io.run("edge", "render", "--target", "nginx", "--layout", "l2"));
    assertEquals(2, io.run("edge", "render", "--target", "envoy", "--ext-authz", "soap"));
  }
}

// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only
package dev.possessio.cli;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.TimeUnit;
import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

/**
 * BK-EX20..EX22: o envoy.yaml do {@code init} (também o ConfigMap possessio-envoy-config do Kubernetes) leva o mesmo
 * endurecimento de TLS de borda de deploy/envoy/envoy.yaml. Valores copiados da referência, não derivados do código.
 */
class EdgeTlsTest {
  @TempDir Path dir;

  static final List<String> CIPHERS = List.of("ECDHE-ECDSA-AES128-GCM-SHA256", "ECDHE-RSA-AES128-GCM-SHA256",
      "ECDHE-ECDSA-AES256-GCM-SHA384", "ECDHE-RSA-AES256-GCM-SHA384", "ECDHE-ECDSA-CHACHA20-POLY1305",
      "ECDHE-RSA-CHACHA20-POLY1305");
  static final List<String> CURVES = List.of("X25519", "P-256");
  static final List<String> SIGALGS = List.of("ecdsa_secp256r1_sha256", "ecdsa_secp384r1_sha384", "rsa_pss_rsae_sha256",
      "rsa_pss_rsae_sha384", "rsa_pkcs1_sha256", "rsa_pkcs1_sha384");

  @SuppressWarnings("unchecked")
  static Map<String, Object> m(Object o) { return (Map<String, Object>) o; }

  @SuppressWarnings("unchecked")
  static List<Object> l(Object o) { return (List<Object>) o; }

  /** Gera o envoy.yaml do perfil lab no layout pedido. */
  String labEnvoy(String layout) throws Exception {
    TestIo io = new TestIo(dir);
    assertEquals(0, io.run("init", "--profile", "lab", "--layout", layout), io.err());
    return Files.readString(dir.resolve("envoy/envoy.yaml"));
  }

  String productionEnvoy() throws Exception {
    Files.writeString(dir.resolve("possessio.lock"), LockTest.sampleLock());
    TestIo io = new TestIo(dir);
    assertEquals(0, io.run("init", "--profile", "production", "--kms-ca", "awskms:key-id=ca",
        "--kms-assertion", "pkcs11:token=gate;object=assertion"), io.err());
    return Files.readString(dir.resolve("envoy/envoy.yaml"));
  }

  /** Filter chain com DownstreamTlsContext: o contexto TLS e o typed_config do HCM da mesma chain. */
  record Chain(Map<String, Object> tls, Map<String, Object> hcm) {}

  static List<Chain> tlsChains(String yaml) {
    List<Chain> out = new ArrayList<>();
    for (Object ln : l(m(Yaml.parseMap(yaml).get("static_resources")).get("listeners"))) {
      for (Object fc : l(m(ln).get("filter_chains"))) {
        Object ts = m(fc).get("transport_socket");
        if (ts == null) continue;
        Map<String, Object> tls = m(m(ts).get("typed_config"));
        if (!String.valueOf(tls.get("@type")).endsWith("DownstreamTlsContext")) continue;
        Map<String, Object> hcm = null;
        for (Object f : l(m(fc).get("filters"))) {
          Map<String, Object> tc = m(m(f).get("typed_config"));
          if (String.valueOf(tc.get("@type")).endsWith("HttpConnectionManager")) hcm = tc;
        }
        assertTrue(hcm != null, "filter chain TLS sem HCM");
        out.add(new Chain(tls, hcm));
      }
    }
    return out;
  }

  static void assertHardened(String yaml, boolean device) {
    List<Chain> chains = tlsChains(yaml);
    assertFalse(chains.isEmpty(), "nenhum DownstreamTlsContext");
    for (Chain c : chains) {
      Map<String, Object> ctl = m(c.tls().get("common_tls_context"));
      // BK-EX21.
      Map<String, Object> tp = m(ctl.get("tls_params"));
      assertEquals("TLSv1_2", tp.get("tls_minimum_protocol_version"));
      assertEquals("TLSv1_3", tp.get("tls_maximum_protocol_version"));
      assertEquals(CIPHERS, tp.get("cipher_suites"));
      assertEquals(CURVES, tp.get("ecdh_curves"));
      assertEquals(SIGALGS, tp.get("signature_algorithms"));
      // BK-EX20: arquivo, não SDS: validation_context com profundidade 2, nunca ACCEPT_UNTRUSTED.
      assertFalse(ctl.containsKey("validation_context_sds_secret_config"));
      Map<String, Object> vc = m(ctl.get("validation_context"));
      assertEquals(2L, vc.get("max_verify_depth"));
      assertFalse("ACCEPT_UNTRUSTED".equals(vc.get("trust_chain_verification")));
      String ca = String.valueOf(m(vc.get("trusted_ca")).get("filename"));
      if (device) assertEquals("/etc/possessio/pki/device-root.crt", ca);
      // BK-EX22.
      Map<String, Object> hcm = c.hcm();
      assertEquals(32L, hcm.get("max_request_headers_kb"));
      assertEquals(100L, m(hcm.get("common_http_protocol_options")).get("max_headers_count"));
      Map<String, Object> h2 = m(hcm.get("http2_protocol_options"));
      assertEquals(100L, h2.get("max_concurrent_streams"));
      assertEquals(65536L, h2.get("initial_stream_window_size"));
      assertEquals(1048576L, h2.get("initial_connection_window_size"));
      Object xfcc = hcm.get("set_current_client_cert_details");
      if (xfcc != null) assertEquals(Map.of("cert", true, "uri", true), m(xfcc));
    }
  }

  @Test
  void labL1EdgeIsHardenedLikeTheReference() throws Exception {
    String y = labEnvoy("l1");
    assertHardened(y, true);
    assertEquals(Map.of("cert", true, "uri", true), m(tlsChains(y).get(0).hcm().get("set_current_client_cert_details")));
  }

  @ParameterizedTest
  @ValueSource(strings = {"l2", "l3"})
  void hopLayoutsKeepTheHopCaButGetTheSameLimits(String layout) throws Exception {
    // L2/L3: o cliente do listener é o balanceador (BK-L15); a CA continua a de salto, o resto é igual.
    String y = labEnvoy(layout);
    assertHardened(y, false);
    assertEquals("/etc/possessio/pki/hop-ca.crt",
        m(m(m(tlsChains(y).get(0).tls().get("common_tls_context")).get("validation_context")).get("trusted_ca")).get("filename"));
  }

  @Test
  void productionEdgeIsHardenedLikeTheReference() throws Exception {
    assertHardened(productionEnvoy(), true);
  }

  @Test
  void edgeTlsCheckerAcceptsTheLabOutput() throws Exception {
    assertCheckerAccepts(labEnvoy("l1"));
  }

  @Test
  void edgeTlsCheckerAcceptsTheProductionOutput() throws Exception {
    assertCheckerAccepts(productionEnvoy());
  }

  /** Passa a saída por deploy/hardening/check-edge-tls.sh, como a CI faz com {@code -}. */
  static void assertCheckerAccepts(String yaml) throws Exception {
    Path root = Path.of("").toAbsolutePath();
    while (root != null && !Files.exists(root.resolve("deploy/hardening/check-edge-tls.sh"))) root = root.getParent();
    Assumptions.assumeTrue(root != null, "check-edge-tls.sh fora do repositório");
    java.util.Optional<Path> bash = Executables.resolve("bash");
    Assumptions.assumeTrue(bash.isPresent(), "sem bash no PATH");
    Process p;
    try {
      p = new ProcessBuilder(bash.get().toString(), root.resolve("deploy/hardening/check-edge-tls.sh").toString(), "-")
          .redirectErrorStream(true).start();
    } catch (java.io.IOException e) {
      Assumptions.abort("sem bash: " + e.getMessage());
      return;
    }
    try (OutputStream in = p.getOutputStream()) {
      in.write(yaml.getBytes(StandardCharsets.UTF_8));
    }
    String out = new String(p.getInputStream().readAllBytes(), StandardCharsets.UTF_8);
    assertTrue(p.waitFor(60, TimeUnit.SECONDS), "check-edge-tls.sh não terminou");
    assertEquals(0, p.exitValue(), out);
    assertTrue(out.contains("ok, 1 contexto"), out);
  }
}

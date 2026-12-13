// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only
package dev.possessio.cli;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import java.io.IOException;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.function.Function;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class ProbesTest {
  @TempDir Path dir;
  TestIo io;
  HttpServer server;
  final List<Map<String, List<String>>> seen = new CopyOnWriteArrayList<>();

  /** Servidor que responde com a função dada e guarda os cabeçalhos recebidos. */
  void serve(Function<HttpExchange, Integer> status, boolean echo) throws IOException {
    server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
    server.createContext("/", ex -> {
      seen.add(Map.copyOf(ex.getRequestHeaders()));
      int code = status.apply(ex);
      byte[] body = (echo ? ex.getRequestHeaders().entrySet().toString() : "{}").getBytes(StandardCharsets.UTF_8);
      ex.sendResponseHeaders(code, body.length);
      ex.getResponseBody().write(body);
      ex.close();
    });
    server.start();
  }

  @BeforeEach
  void lab() {
    io = new TestIo(dir);
    assertEquals(0, io.run("init", "--profile", "lab"), io.err());
  }

  @AfterEach
  void stop() {
    if (server != null) server.stop(0);
  }

  int port() { return server.getAddress().getPort(); }

  void probeConfig(String targetUrl, String backends) throws IOException {
    String yaml = Files.readString(dir.resolve("possessio.yaml"));
    int i = yaml.indexOf("probe:\n");
    yaml = yaml.substring(0, i) + "probe:\n  hosts:\n    - api.example.com\n    - 127.0.0.1\n  targets:\n    - host: api.example.com\n      url: "
        + targetUrl + "\n  backends:\n" + backends;
    Files.writeString(dir.resolve("possessio.yaml"), yaml);
  }

  @SuppressWarnings("unchecked")
  String status(String id) {
    Map<String, Object> m = (Map<String, Object>) new JsonIn(io.out()).parse();
    for (Object o : (List<Object>) m.get("checks")) {
      Map<String, Object> c = (Map<String, Object>) o;
      if (c.get("id").equals(id)) return (String) c.get("status");
    }
    return "absent";
  }

  static boolean publicHost(HttpExchange ex) {
    String h = ex.getRequestHeaders().getFirst("Host");
    return h != null && h.startsWith("api.example.com");
  }

  int closedPort() throws IOException {
    try (ServerSocket s = new ServerSocket(0)) {
      return s.getLocalPort();
    }
  }

  @Test
  void aStackThatRefusesEverythingPasses() throws Exception {
    // BK-L22: cabeçalhos forjados, token de chave de lab e Host não público, todos recusados.
    serve(ex -> publicHost(ex) ? 401 : 421, false);
    probeConfig("http://127.0.0.1:" + port() + "/", "    - http://127.0.0.1:" + closedPort() + "\n");
    assertEquals(0, io.run("doctor", "--probe", "--json"), io.out());
    assertEquals("pass", status("probe.forged-headers"));
    assertEquals("pass", status("probe.lab-token"));
    assertEquals("pass", status("probe.backend-bypass"));
    assertEquals("pass", status("probe.host"));
  }

  @Test
  void aStackThatEchoesForgedHeadersFails() throws Exception {
    serve(ex -> 200, true);
    probeConfig("http://127.0.0.1:" + port() + "/", "    - http://127.0.0.1:" + closedPort() + "\n");
    assertEquals(1, io.run("doctor", "--probe", "--json"));
    assertEquals("fail", status("probe.forged-headers"));
    assertEquals("fail", status("probe.lab-token"));
    assertEquals("fail", status("probe.host"));
  }

  @Test
  void reachableBackendFails() throws Exception {
    serve(ex -> 401, false);
    probeConfig("http://127.0.0.1:" + port() + "/", "    - http://127.0.0.1:" + port() + "\n");
    io.run("doctor", "--probe", "--json");
    assertEquals("fail", status("probe.backend-bypass"));
  }

  @Test
  void everyProbeIsMarkedAndUsesNoRealCredential() throws Exception {
    // BK-L23.
    serve(ex -> 401, false);
    probeConfig("http://127.0.0.1:" + port() + "/", "    - http://127.0.0.1:" + closedPort() + "\n");
    io.run("doctor", "--probe", "--json");
    assertFalse(seen.isEmpty());
    for (Map<String, List<String>> h : seen) {
      String id = h.get("Possessio-doctor") != null ? h.get("Possessio-doctor").get(0) : null;
      assertTrue(id != null && id.startsWith("doctor-"), h.toString());
      assertEquals(id, h.get("X-request-id").get(0));
    }
    // A saída nunca traz o token nem a proof enviados.
    assertFalse(io.out().contains("eyJ"), io.out());
  }

  @Test
  void undeclaredTargetIsNeverContacted() throws Exception {
    // Critério de aceite 5: --probe não toca host fora da configuração.
    serve(ex -> 200, true);
    String yaml = Files.readString(dir.resolve("possessio.yaml"));
    int i = yaml.indexOf("probe:\n");
    Files.writeString(dir.resolve("possessio.yaml"), yaml.substring(0, i)
        + "probe:\n  hosts:\n    - api.example.com\n  targets:\n    - host: api.example.com\n      url: http://127.0.0.1:" + port()
        + "/\n  backends:\n    - http://127.0.0.1:" + port() + "\n");
    assertEquals(1, io.run("doctor", "--probe", "--json"));
    assertEquals("fail", status("probe.scope"));
    assertTrue(seen.isEmpty(), "no request reached an undeclared host");
  }

  @Test
  void probesNeedTheFlag() throws Exception {
    serve(ex -> 200, true);
    probeConfig("http://127.0.0.1:" + port() + "/", "    - http://127.0.0.1:" + port() + "\n");
    io.run("doctor", "--json");
    assertEquals("skip", status("probe"));
    assertTrue(seen.isEmpty());
  }
}

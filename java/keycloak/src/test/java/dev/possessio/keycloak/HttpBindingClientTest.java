// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only
package dev.possessio.keycloak;

import static dev.possessio.keycloak.Fixtures.*;
import static org.junit.jupiter.api.Assertions.*;

import com.sun.net.httpserver.HttpServer;
import dev.possessio.keycloak.BindingClient.Status;
import dev.possessio.server.Json;
import java.io.IOException;
import java.net.InetSocketAddress;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.HexFormat;
import java.util.Map;
import java.util.concurrent.atomic.AtomicReference;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;

/** BK-I24, BK-I50: chamada de vínculo ao gate; tudo que não for uma resposta válida é indisponível (falha fechada). */
class HttpBindingClientTest {
  // chave HMAC de teste: os 16 dígitos hexadecimais em sequência, duas vezes (32 bytes ASCII)
  static final byte[] KEY = HexFormat.of().formatHex(new byte[] {0x01, 0x23, 0x45, 0x67, (byte) 0x89, (byte) 0xab, (byte) 0xcd, (byte) 0xef})
      .repeat(2).getBytes(StandardCharsets.US_ASCII);
  HttpServer server;
  final AtomicReference<String> body = new AtomicReference<>();
  final AtomicReference<String> signature = new AtomicReference<>();
  final AtomicReference<String> path = new AtomicReference<>();

  HttpBindingClient start(int status, String response, long delayMs) throws IOException {
    server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
    server.createContext("/", ex -> {
      path.set(ex.getRequestMethod() + " " + ex.getRequestURI().getPath());
      body.set(new String(ex.getRequestBody().readAllBytes(), StandardCharsets.UTF_8));
      signature.set(ex.getRequestHeaders().getFirst("Possessio-Signature"));
      try { Thread.sleep(delayMs); } catch (InterruptedException e) { Thread.currentThread().interrupt(); }
      byte[] b = response.getBytes(StandardCharsets.UTF_8);
      ex.getResponseHeaders().add("Content-Type", "application/json");
      ex.sendResponseHeaders(status, b.length == 0 ? -1 : b.length);
      if (b.length > 0) ex.getResponseBody().write(b);
      ex.close();
    });
    server.start();
    URI base = URI.create("http://127.0.0.1:" + server.getAddress().getPort());
    return HttpBindingClient.builder().baseUri(base).timeout(Duration.ofMillis(500))
        .signature(new WebhookSignature("k1", Map.of("k1", KEY), java.time.Clock.systemUTC())).allowPlainHttpForTests().build();
  }

  @AfterEach
  void stop() { if (server != null) server.stop(0); }

  @Test
  void sendsSignedRequestAndParsesRegistered() throws Exception {
    HttpBindingClient c = start(200, "{\"status\":\"registered\",\"device_id\":\"d-1\"}", 0);
    BindingClient.Result r = c.check("user-1", "jkt-1", "app", "x5t-1");
    assertEquals(Status.REGISTERED, r.status());
    assertEquals("d-1", r.deviceId());
    assertEquals("POST /v1/device-binding", path.get());
    Map<String, Object> sent = Json.parseObject(body.get());
    assertEquals(Map.of("sub", "user-1", "jkt", "jkt-1", "client_id", "app", "x5t#S256", "x5t-1"), sent);
    WebhookSignature verifier = new WebhookSignature("k1", Map.of("k1", KEY), java.time.Clock.systemUTC());
    assertEquals(WebhookSignature.Check.VALID, verifier.verify(signature.get(), body.get().getBytes(StandardCharsets.UTF_8)));
  }

  @Test
  void omitsCertificateHashWhenAbsent() throws Exception {
    HttpBindingClient c = start(200, "{\"status\":\"unregistered\"}", 0);
    assertEquals(Status.UNREGISTERED, c.check("u", "j", "app", null).status());
    assertFalse(Json.parseObject(body.get()).containsKey("x5t#S256"));
  }

  @Test
  void parsesRevokedAndMismatch() throws Exception {
    assertEquals(Status.REVOKED, start(200, "{\"status\":\"revoked\"}", 0).check("u", "j", "a", null).status());
    stop();
    assertEquals(Status.MISMATCH, start(200, "{\"status\":\"mismatch\"}", 0).check("u", "j", "a", null).status());
  }

  @Test
  void escapesJsonInIdentifiers() throws Exception {
    HttpBindingClient c = start(200, "{\"status\":\"unregistered\"}", 0);
    c.check("u\"\\\n\u0001ç", "j", "a", null);
    assertEquals("u\"\\\n\u0001ç", Json.parseObject(body.get()).get("sub"));
  }

  @Test
  void anythingElseIsUnavailable() throws Exception {
    String[][] cases = {
      {"503", "{\"status\":\"registered\"}"},
      {"400", ""},
      {"401", "{}"},
      {"200", "{\"status\":\"maybe\"}"},
      {"200", "{\"status\":1}"},
      {"200", "not json"},
      {"200", ""},
      {"302", ""},
    };
    for (String[] c : cases) {
      HttpBindingClient client = start(Integer.parseInt(c[0]), c[1], 0);
      assertThrows(BindingClient.UnavailableException.class, () -> client.check("u", "j", "a", null), c[0] + " " + c[1]);
      stop();
    }
  }

  @Test
  void slowGateTimesOutClosed() throws Exception {
    HttpBindingClient c = start(200, "{\"status\":\"registered\"}", 1500);
    long t0 = System.nanoTime();
    assertThrows(BindingClient.UnavailableException.class, () -> c.check("u", "j", "a", null));
    assertTrue(Duration.ofNanos(System.nanoTime() - t0).toMillis() < 1400, "deve desistir perto de 500 ms");
  }

  @Test
  void unreachableGateIsUnavailable() throws Exception {
    HttpBindingClient c = start(200, "{}", 0);
    stop();
    assertThrows(BindingClient.UnavailableException.class, () -> c.check("u", "j", "a", null));
  }

  @Test
  void refusesPlainHttpAndUnauthenticatedConfiguration() {
    assertThrows(IllegalArgumentException.class,
        () -> HttpBindingClient.builder().baseUri(URI.create("http://gate.example.com")).signature(
            new WebhookSignature("k1", Map.of("k1", KEY), clock())).build());
    assertThrows(IllegalArgumentException.class,
        () -> HttpBindingClient.builder().baseUri(URI.create("https://gate.example.com")).build());
    assertThrows(IllegalArgumentException.class,
        () -> HttpBindingClient.builder().baseUri(URI.create("https://gate.example.com")).timeout(Duration.ofSeconds(5))
            .signature(new WebhookSignature("k1", Map.of("k1", KEY), clock())).build());
  }
}

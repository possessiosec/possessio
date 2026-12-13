// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only
package dev.possessio.keycloak;

import dev.possessio.server.Json;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.LinkedHashMap;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import javax.net.ssl.SSLContext;

/**
 * {@code POST /v1/device-binding} no listener interno do gate (BK-I24), com prazo total de no máximo 500 ms
 * (BK-I50). Autenticação por mTLS ({@link Builder#sslContext}) e/ou corpo assinado ({@link Builder#signature});
 * sem nenhuma das duas o cliente não é criado (BK-I42).
 */
public final class HttpBindingClient implements BindingClient {
  public static final Duration MAX_TIMEOUT = Duration.ofMillis(500);
  static final int MAX_RESPONSE = 4096;

  private final HttpClient http;
  private final URI endpoint;
  private final Duration timeout;
  private final WebhookSignature signature;

  private HttpBindingClient(Builder b) {
    HttpClient.Builder hb = HttpClient.newBuilder().connectTimeout(b.timeout).followRedirects(HttpClient.Redirect.NEVER)
        .proxy(HttpClient.Builder.NO_PROXY);
    if (b.sslContext != null) hb.sslContext(b.sslContext);
    this.http = hb.build();
    String base = b.baseUri.toString();
    this.endpoint = URI.create((base.endsWith("/") ? base.substring(0, base.length() - 1) : base) + "/v1/device-binding");
    this.timeout = b.timeout;
    this.signature = b.signature;
  }

  public static Builder builder() { return new Builder(); }

  @Override
  public Result check(String subject, String jkt, String clientId, String x5tS256) throws UnavailableException {
    Map<String, Object> fields = new LinkedHashMap<>();
    fields.put("sub", Objects.requireNonNull(subject));
    fields.put("jkt", Objects.requireNonNull(jkt));
    fields.put("client_id", Objects.requireNonNull(clientId));
    fields.put("x5t#S256", x5tS256);
    byte[] body = JsonWriter.object(fields).getBytes(StandardCharsets.UTF_8);
    HttpRequest.Builder rb = HttpRequest.newBuilder(endpoint).timeout(timeout)
        .header("Content-Type", "application/json").POST(HttpRequest.BodyPublishers.ofByteArray(body));
    if (signature != null) rb.header(WebhookSignature.HEADER, signature.sign(body));
    HttpResponse<byte[]> res;
    CompletableFuture<HttpResponse<byte[]>> f = http.sendAsync(rb.build(), HttpResponse.BodyHandlers.ofByteArray());
    try {
      res = f.get(timeout.toMillis(), TimeUnit.MILLISECONDS);
    } catch (TimeoutException e) {
      f.cancel(true);
      throw new UnavailableException("timeout");
    } catch (ExecutionException e) {
      throw new UnavailableException("connection");
    } catch (InterruptedException e) {
      Thread.currentThread().interrupt();
      throw new UnavailableException("interrupted");
    }
    if (res.statusCode() != 200) throw new UnavailableException("status " + res.statusCode());
    if (res.body().length > MAX_RESPONSE) throw new UnavailableException("body");
    Map<String, Object> json;
    try {
      json = Json.parseObject(new String(res.body(), StandardCharsets.UTF_8));
    } catch (IllegalArgumentException e) {
      throw new UnavailableException("body");
    }
    if (!(json.get("status") instanceof String s)) throw new UnavailableException("body");
    Status status = switch (s) {
      case "registered" -> Status.REGISTERED;
      case "unregistered" -> Status.UNREGISTERED;
      case "revoked" -> Status.REVOKED;
      case "mismatch" -> Status.MISMATCH;
      default -> throw new UnavailableException("status value");
    };
    return new Result(status, json.get("device_id") instanceof String d ? d : null);
  }

  /** Configuração. */
  public static final class Builder {
    private URI baseUri;
    private Duration timeout = MAX_TIMEOUT;
    private WebhookSignature signature;
    private SSLContext sslContext;
    private boolean plainHttp;

    private Builder() {}

    public Builder baseUri(URI u) { this.baseUri = Objects.requireNonNull(u); return this; }

    public Builder timeout(Duration d) { this.timeout = Objects.requireNonNull(d); return this; }

    public Builder signature(WebhookSignature s) { this.signature = s; return this; }

    /** Contexto TLS com o certificado de cliente do Keycloak e a CA do gate. */
    public Builder sslContext(SSLContext c) { this.sslContext = c; return this; }

    Builder allowPlainHttpForTests() { this.plainHttp = true; return this; }

    public HttpBindingClient build() {
      Objects.requireNonNull(baseUri, "baseUri");
      String scheme = String.valueOf(baseUri.getScheme()).toLowerCase(Locale.ROOT);
      if (!"https".equals(scheme) && !(plainHttp && "http".equals(scheme))) throw new IllegalArgumentException("o gate precisa de https");
      if (signature == null && sslContext == null) throw new IllegalArgumentException("sem mTLS nem assinatura (BK-I42)");
      if (timeout.isNegative() || timeout.isZero() || timeout.compareTo(MAX_TIMEOUT) > 0) {
        throw new IllegalArgumentException("timeout entre 1 e 500 ms (BK-I50)");
      }
      return new HttpBindingClient(this);
    }
  }
}

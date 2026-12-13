// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only
package dev.possessio.context;

import dev.possessio.server.InMemoryReplayCache;
import dev.possessio.server.Json;
import dev.possessio.server.JwksKeyResolver;
import dev.possessio.server.PublicHtu;
import dev.possessio.server.ReplayCache;
import dev.possessio.server.UnknownKeyException;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.PublicKey;
import java.security.Signature;
import java.time.Clock;
import java.time.Duration;
import java.util.Base64;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;

/**
 * Verificador do {@code Possessio-Context} no backend (BK-X11, S-0002 variante B). Confere assinatura
 * ES256 contra o JWKS do gate, {@code typ}, {@code iss}, {@code aud}, vida de no máximo 30 s, janela de
 * tempo com tolerância, {@code htm} e {@code htu} da requisição que o backend recebeu, e recusa um
 * {@code jti} repetido dentro da vida da asserção. Modelo: {@code formal/PossessioFormal/Suite/Context.lean}.
 *
 * <pre>{@code
 * ContextVerifier v = ContextVerifier.builder()
 *     .keys(new JwksKeyResolver(gateJwks, Duration.ofSeconds(30), Clock.systemUTC()))
 *     .issuer("https://gate.internal.example.com").audience("accounts-api")
 *     .replayCache(sharedCache)           // compartilhado entre nós do backend
 *     .build();
 * VerifiedContext ctx = v.verify(request.getHeaders("Possessio-Context"), request.getMethod(), publicUrl);
 * }</pre>
 */
public final class ContextVerifier {
  /** Vida máxima aceita (BK-X10). */
  public static final long MAX_LIFETIME_SECONDS = 30;

  /** Tamanho máximo do cabeçalho. */
  public static final int MAX_LENGTH = 8192;

  private final JwksKeyResolver keys;
  private final String issuer;
  private final String audience;
  private final Clock clock;
  private final long skew;
  private final ReplayCache replay;

  private ContextVerifier(Builder b) {
    this.keys = b.keys;
    this.issuer = b.issuer;
    this.audience = b.audience;
    this.clock = b.clock;
    this.skew = b.skew.getSeconds();
    this.replay = b.replay != null ? b.replay : new InMemoryReplayCache(b.clock);
  }

  public static Builder builder() { return new Builder(); }

  /**
   * @param headerValues todos os valores de {@code Possessio-Context} recebidos
   * @param method método da requisição que chegou ao backend
   * @param publicHtu URL pública da requisição (a mesma regra de {@code htu} do DPoP, BK-S3)
   */
  public VerifiedContext verify(List<String> headerValues, String method, String publicHtu) throws ContextVerificationException {
    if (headerValues == null || headerValues.isEmpty()) throw fail(ContextVerificationException.Reason.MISSING);
    if (headerValues.size() > 1 || headerValues.get(0).indexOf(',') >= 0) throw fail(ContextVerificationException.Reason.MULTIPLE);
    String jws = headerValues.get(0).trim();
    if (jws.length() > MAX_LENGTH) throw fail(ContextVerificationException.Reason.MALFORMED);
    String[] p = jws.split("\\.", -1);
    if (p.length != 3 || p[0].isEmpty() || p[1].isEmpty() || p[2].isEmpty()) throw fail(ContextVerificationException.Reason.MALFORMED);
    Map<String, Object> header;
    Map<String, Object> claims;
    byte[] sig;
    try {
      header = Json.parseObject(new String(Base64.getUrlDecoder().decode(p[0]), StandardCharsets.UTF_8));
      claims = Json.parseObject(new String(Base64.getUrlDecoder().decode(p[1]), StandardCharsets.UTF_8));
      sig = Base64.getUrlDecoder().decode(p[2]);
    } catch (IllegalArgumentException e) {
      throw fail(ContextVerificationException.Reason.MALFORMED);
    }
    if (header.containsKey("crit") || !(claims.get("iat") instanceof Long iat) || !(claims.get("exp") instanceof Long exp)
        || !(claims.get("jti") instanceof String jti) || jti.isEmpty() || !(header.get("kid") instanceof String kid)) {
      throw fail(ContextVerificationException.Reason.MALFORMED);
    }
    if (!"possessio-context+jwt".equals(header.get("typ"))) throw fail(ContextVerificationException.Reason.TYP);
    if (!"ES256".equals(header.get("alg"))) throw fail(ContextVerificationException.Reason.ALG);
    PublicKey key;
    try {
      key = keys.resolve(kid, "ES256");
    } catch (UnknownKeyException e) {
      throw fail(ContextVerificationException.Reason.UNKNOWN_KEY);
    }
    if (sig.length != 64 || !verifySignature(key, p[0] + "." + p[1], sig)) throw fail(ContextVerificationException.Reason.SIGNATURE);
    if (!issuer.equals(claims.get("iss"))) throw fail(ContextVerificationException.Reason.ISSUER);
    if (!audience.equals(claims.get("aud"))) throw fail(ContextVerificationException.Reason.AUDIENCE);
    if (exp < iat || exp - iat > MAX_LIFETIME_SECONDS) throw fail(ContextVerificationException.Reason.LIFETIME);
    long now = clock.instant().getEpochSecond();
    if (now > exp + skew) throw fail(ContextVerificationException.Reason.EXPIRED);
    if (iat > now + skew) throw fail(ContextVerificationException.Reason.NOT_YET_VALID);
    if (method == null || !method.toUpperCase(Locale.ROOT).equals(claims.get("htm"))) throw fail(ContextVerificationException.Reason.HTM);
    try {
      if (!(claims.get("htu") instanceof String htu) || !PublicHtu.normalize(htu).equals(PublicHtu.normalize(publicHtu))) {
        throw fail(ContextVerificationException.Reason.HTU);
      }
    } catch (IllegalArgumentException e) {
      throw fail(ContextVerificationException.Reason.HTU);
    }
    // jti lembrado até exp + tolerância: depois disso o tempo já recusa (context_cache_ttl_suffices)
    long ttl = Math.max(1, exp + skew - now + 1);
    if (!replay.firstSeen("possessio-context", jti, Duration.ofSeconds(ttl))) throw fail(ContextVerificationException.Reason.JTI);
    return new VerifiedContext(claims);
  }

  private static boolean verifySignature(PublicKey key, String input, byte[] sig) {
    try {
      Signature s = Signature.getInstance("SHA256withECDSAinP1363Format");
      s.initVerify(key);
      s.update(input.getBytes(StandardCharsets.US_ASCII));
      return s.verify(sig);
    } catch (GeneralSecurityException e) {
      return false;
    }
  }

  private static ContextVerificationException fail(ContextVerificationException.Reason r) { return new ContextVerificationException(r); }

  /** Configuração. Tolerância padrão de 5 s. */
  public static final class Builder {
    private JwksKeyResolver keys;
    private String issuer;
    private String audience;
    private Clock clock = Clock.systemUTC();
    private Duration skew = Duration.ofSeconds(5);
    private ReplayCache replay;

    /** JWKS do gate (listener interno {@code /v1/jwks}). */
    public Builder keys(JwksKeyResolver r) { this.keys = Objects.requireNonNull(r); return this; }

    public Builder issuer(String iss) { this.issuer = Objects.requireNonNull(iss); return this; }

    /** Identificador deste backend, o {@code backend} da rota no gate. */
    public Builder audience(String aud) { this.audience = Objects.requireNonNull(aud); return this; }

    public Builder clock(Clock c) { this.clock = Objects.requireNonNull(c); return this; }

    public Builder clockSkew(Duration d) { this.skew = Objects.requireNonNull(d); return this; }

    /** Cache de jti compartilhado entre os nós do backend. */
    public Builder replayCache(ReplayCache c) { this.replay = Objects.requireNonNull(c); return this; }

    public ContextVerifier build() {
      if (keys == null || issuer == null || audience == null) throw new IllegalStateException("keys, issuer e audience são obrigatórios");
      return new ContextVerifier(this);
    }
  }
}

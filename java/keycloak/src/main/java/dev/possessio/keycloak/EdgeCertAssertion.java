// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only
package dev.possessio.keycloak;

import dev.possessio.server.Json;
import dev.possessio.server.JwksKeyResolver;
import dev.possessio.server.ReplayCache;
import dev.possessio.server.UnknownKeyException;
import java.io.ByteArrayInputStream;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.PublicKey;
import java.security.Signature;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.time.Clock;
import java.time.Duration;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import java.util.Objects;

/**
 * Verifica o header {@code Possessio-Edge-Cert}: um JWS ES256 da borda (ou do gate) com o certificado folha que
 * fez o handshake (BK-I10, BK-I11, BK-I14). Qualquer falha é "sem certificado"; nunca "certificado aceito".
 *
 * <p>Ordem: formato → header → chave → assinatura → tempo → emissor → certificado e hash → uso único do
 * {@code rid}. O {@code rid} só é gravado depois da assinatura, para que um forjador não queime o id de uma
 * asserção legítima.
 */
public final class EdgeCertAssertion {
  /** Nome do header lido pelo provider de consulta X.509. Nenhum outro header de certificado é lido (BK-I12). */
  public static final String HEADER = "Possessio-Edge-Cert";
  public static final String TYP = "possessio-edge-cert+jwt";
  static final int MAX_LENGTH = 16_384;

  /** Motivo da recusa, para log e métrica. Nunca carrega o certificado. */
  public enum Failure { MISSING, MALFORMED, HEADER, UNKNOWN_KEY, SIGNATURE, LIFETIME, EXPIRED, NOT_YET_VALID, ISSUER, CERTIFICATE, HASH, REPLAY }

  /** Certificado aceito. */
  public record Result(X509Certificate certificate, String x5tS256, String requestId) {}

  /** Asserção recusada. */
  public static final class RejectedException extends Exception {
    private static final long serialVersionUID = 1L;
    private final transient Failure failure;

    RejectedException(Failure failure) {
      super(failure.name(), null, false, false);
      this.failure = failure;
    }

    public Failure failure() { return failure; }
  }

  private final JwksKeyResolver keys;
  private final ReplayCache replay;
  private final Clock clock;
  private final String issuer;
  private final long maxLifetime;
  private final long skew;

  private EdgeCertAssertion(Builder b) {
    this.keys = Objects.requireNonNull(b.keys, "keys");
    this.replay = Objects.requireNonNull(b.replay, "replay");
    this.clock = b.clock;
    this.issuer = b.issuer;
    this.maxLifetime = b.maxLifetime.getSeconds();
    this.skew = b.skew.getSeconds();
  }

  public static Builder builder() { return new Builder(); }

  public Result verify(String value) throws RejectedException {
    if (value == null || value.isEmpty()) throw reject(Failure.MISSING);
    if (value.length() > MAX_LENGTH) throw reject(Failure.MALFORMED);
    String[] p = value.split("\\.", -1);
    if (p.length != 3) throw reject(Failure.MALFORMED);
    Map<String, Object> header;
    Map<String, Object> claims;
    byte[] sig;
    try {
      header = Json.parseObject(new String(Base64.getUrlDecoder().decode(p[0]), StandardCharsets.UTF_8));
      claims = Json.parseObject(new String(Base64.getUrlDecoder().decode(p[1]), StandardCharsets.UTF_8));
      sig = Base64.getUrlDecoder().decode(p[2]);
    } catch (IllegalArgumentException e) {
      throw reject(Failure.MALFORMED);
    }
    if (!"ES256".equals(header.get("alg")) || !TYP.equals(header.get("typ")) || header.containsKey("crit")
        || !(header.get("kid") instanceof String kid)) {
      throw reject(Failure.HEADER);
    }
    PublicKey key;
    try {
      key = keys.resolve(kid, "ES256");
    } catch (UnknownKeyException e) {
      throw reject(Failure.UNKNOWN_KEY);
    }
    if (!verifyEs256(key, p[0] + "." + p[1], sig)) throw reject(Failure.SIGNATURE);

    if (!(claims.get("iat") instanceof Long iat) || !(claims.get("exp") instanceof Long exp)
        || !(claims.get("rid") instanceof String rid) || rid.isEmpty() || rid.length() > 256
        || !(claims.get("x5t#S256") instanceof String x5t) || !(claims.get("x5c") instanceof List<?> x5c)) {
      throw reject(Failure.MALFORMED);
    }
    if (exp - iat > maxLifetime || exp < iat) throw reject(Failure.LIFETIME);
    long now = clock.instant().getEpochSecond();
    if (now > exp + skew) throw reject(Failure.EXPIRED);
    if (iat > now + skew) throw reject(Failure.NOT_YET_VALID);
    if (issuer != null && !issuer.equals(claims.get("iss"))) throw reject(Failure.ISSUER);

    if (x5c.size() != 1 || !(x5c.get(0) instanceof String der64)) throw reject(Failure.CERTIFICATE);
    X509Certificate cert;
    byte[] der;
    try {
      der = Base64.getDecoder().decode(der64);
      cert = (X509Certificate) CertificateFactory.getInstance("X.509").generateCertificate(new ByteArrayInputStream(der));
    } catch (IllegalArgumentException | GeneralSecurityException | ClassCastException e) {
      throw reject(Failure.CERTIFICATE);
    }
    String computed = Base64.getUrlEncoder().withoutPadding().encodeToString(sha256(der));
    if (!MessageDigest.isEqual(computed.getBytes(StandardCharsets.US_ASCII), x5t.getBytes(StandardCharsets.US_ASCII))) {
      throw reject(Failure.HASH);
    }
    // uso único no cluster durante a vida da asserção mais a tolerância
    if (!replay.firstSeen("possessio-edge-cert", rid, Duration.ofSeconds(maxLifetime + 2 * skew))) throw reject(Failure.REPLAY);
    return new Result(cert, computed, rid);
  }

  static boolean verifyEs256(PublicKey key, String input, byte[] sig) {
    try {
      if (sig.length != 64) return false;
      Signature v = Signature.getInstance("SHA256withECDSAinP1363Format");
      v.initVerify(key);
      v.update(input.getBytes(StandardCharsets.US_ASCII));
      return v.verify(sig);
    } catch (GeneralSecurityException e) {
      return false;
    }
  }

  static byte[] sha256(byte[] data) {
    try {
      return MessageDigest.getInstance("SHA-256").digest(data);
    } catch (GeneralSecurityException e) {
      throw new IllegalStateException(e);
    }
  }

  private static RejectedException reject(Failure f) { return new RejectedException(f); }

  /** Configuração. Vida máxima 30 s e tolerância de relógio 5 s por padrão; nenhum dos dois pode subir disso. */
  public static final class Builder {
    private JwksKeyResolver keys;
    private ReplayCache replay;
    private Clock clock = Clock.systemUTC();
    private String issuer;
    private Duration maxLifetime = Duration.ofSeconds(30);
    private Duration skew = Duration.ofSeconds(5);

    private Builder() {}

    public Builder keys(JwksKeyResolver k) { this.keys = Objects.requireNonNull(k); return this; }

    public Builder replay(ReplayCache r) { this.replay = Objects.requireNonNull(r); return this; }

    public Builder clock(Clock c) { this.clock = Objects.requireNonNull(c); return this; }

    public Builder issuer(String iss) { this.issuer = iss; return this; }

    public Builder maxLifetime(Duration d) {
      if (d.isNegative() || d.isZero() || d.compareTo(Duration.ofSeconds(30)) > 0) throw new IllegalArgumentException("vida máxima entre 1 e 30 s");
      this.maxLifetime = d;
      return this;
    }

    public Builder clockSkew(Duration d) {
      if (d.isNegative() || d.compareTo(Duration.ofSeconds(5)) > 0) throw new IllegalArgumentException("tolerância entre 0 e 5 s");
      this.skew = d;
      return this;
    }

    public EdgeCertAssertion build() { return new EdgeCertAssertion(this); }
  }
}

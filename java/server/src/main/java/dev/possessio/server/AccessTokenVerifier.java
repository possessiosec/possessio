// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only
package dev.possessio.server;

import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.PublicKey;
import java.security.Signature;
import java.time.Clock;
import java.time.Duration;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import java.util.Objects;

/**
 * Verificação de access token JWT pelo JWKS do IdP (RS256 ou ES256): assinatura, exp, nbf, iss e aud.
 * Depois, use {@link VerifiedToken#cnf()} com {@link TokenBinding#check}.
 */
public final class AccessTokenVerifier {
  /** Token verificado. */
  public record VerifiedToken(Map<String, Object> claims) {
    public String subject() { return claims.get("sub") instanceof String s ? s : null; }

    @SuppressWarnings("unchecked")
    public Map<String, Object> cnf() { return claims.get("cnf") instanceof Map<?, ?> m ? (Map<String, Object>) m : null; }
  }

  private final JwksKeyResolver keys;
  private final String issuer;
  private final String audience;
  private final Clock clock;
  private final Duration skew;

  private AccessTokenVerifier(Builder b) {
    this.keys = Objects.requireNonNull(b.keys, "keys");
    this.issuer = b.issuer;
    this.audience = b.audience;
    this.clock = b.clock;
    this.skew = b.skew;
  }

  public static Builder builder() { return new Builder(); }

  public VerifiedToken verify(String jwt) throws TokenVerificationException {
    String[] p = jwt == null ? new String[0] : jwt.split("\\.", -1);
    if (p.length != 3 || jwt.length() > 16_384) throw fail(TokenVerificationException.Reason.MALFORMED);
    Map<String, Object> header;
    Map<String, Object> claims;
    byte[] sig;
    try {
      header = Json.parseObject(new String(Base64.getUrlDecoder().decode(p[0]), StandardCharsets.UTF_8));
      claims = Json.parseObject(new String(Base64.getUrlDecoder().decode(p[1]), StandardCharsets.UTF_8));
      sig = Base64.getUrlDecoder().decode(p[2]);
    } catch (IllegalArgumentException e) {
      throw fail(TokenVerificationException.Reason.MALFORMED);
    }
    Object alg = header.get("alg");
    if (!"RS256".equals(alg) && !"ES256".equals(alg)) throw fail(TokenVerificationException.Reason.ALG);
    if (header.containsKey("crit") || !(header.get("kid") instanceof String kid)) throw fail(TokenVerificationException.Reason.MALFORMED);
    PublicKey key;
    try {
      key = keys.resolve(kid, (String) alg);
    } catch (UnknownKeyException e) {
      throw fail(TokenVerificationException.Reason.UNKNOWN_KEY);
    }
    if (!verifySignature((String) alg, key, p[0] + "." + p[1], sig)) throw fail(TokenVerificationException.Reason.SIGNATURE);
    long now = clock.instant().getEpochSecond();
    long s = skew.getSeconds();
    if (!(claims.get("exp") instanceof Long exp) || now > exp + s) throw fail(TokenVerificationException.Reason.EXPIRED);
    if (claims.containsKey("nbf") && (!(claims.get("nbf") instanceof Long nbf) || now + s < nbf)) {
      throw fail(TokenVerificationException.Reason.NOT_YET_VALID);
    }
    if (issuer != null && !issuer.equals(claims.get("iss"))) throw fail(TokenVerificationException.Reason.ISSUER);
    if (audience != null) {
      Object aud = claims.get("aud");
      boolean ok = audience.equals(aud) || (aud instanceof List<?> l && l.contains(audience));
      if (!ok) throw fail(TokenVerificationException.Reason.AUDIENCE);
    }
    return new VerifiedToken(claims);
  }

  private static boolean verifySignature(String alg, PublicKey key, String input, byte[] sig) {
    try {
      if ("ES256".equals(alg) && sig.length != 64) return false;
      Signature v = Signature.getInstance("RS256".equals(alg) ? "SHA256withRSA" : "SHA256withECDSAinP1363Format");
      v.initVerify(key);
      v.update(input.getBytes(StandardCharsets.US_ASCII));
      return v.verify(sig);
    } catch (GeneralSecurityException e) {
      return false;
    }
  }

  private static TokenVerificationException fail(TokenVerificationException.Reason r) { return new TokenVerificationException(r); }

  /** Configuração. Tolerância padrão de 60 s para exp e nbf. */
  public static final class Builder {
    private JwksKeyResolver keys;
    private String issuer;
    private String audience;
    private Clock clock = Clock.systemUTC();
    private Duration skew = Duration.ofSeconds(60);

    private Builder() {}

    public Builder keys(JwksKeyResolver r) { this.keys = Objects.requireNonNull(r); return this; }

    public Builder issuer(String iss) { this.issuer = iss; return this; }

    public Builder audience(String aud) { this.audience = aud; return this; }

    public Builder clock(Clock c) { this.clock = Objects.requireNonNull(c); return this; }

    public Builder clockSkew(Duration d) { this.skew = Objects.requireNonNull(d); return this; }

    public AccessTokenVerifier build() { return new AccessTokenVerifier(this); }
  }
}

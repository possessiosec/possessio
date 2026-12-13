// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only
package dev.possessio.server;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.Signature;
import java.security.interfaces.ECPublicKey;
import java.security.interfaces.RSAPublicKey;
import java.security.spec.ECGenParameterSpec;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneId;
import java.time.ZoneOffset;
import java.util.Base64;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;
import java.util.concurrent.atomic.AtomicReference;
import org.junit.jupiter.api.Test;

class JwksTest {
  static final KeyPair RSA1 = gen("RSA");
  static final KeyPair RSA2 = gen("RSA");
  static final KeyPair EC1 = gen("EC");

  static KeyPair gen(String alg) {
    try {
      KeyPairGenerator g = KeyPairGenerator.getInstance(alg);
      if (alg.equals("EC")) g.initialize(new ECGenParameterSpec("secp256r1")); else g.initialize(2048);
      return g.generateKeyPair();
    } catch (Exception e) {
      throw new IllegalStateException(e);
    }
  }

  static String b64(byte[] b) { return Base64.getUrlEncoder().withoutPadding().encodeToString(b); }

  static byte[] unsigned(BigInteger v, int len) {
    byte[] b = v.toByteArray();
    if (b.length == len) return b;
    byte[] out = new byte[len];
    if (b.length > len) System.arraycopy(b, b.length - len, out, 0, len);
    else System.arraycopy(b, 0, out, len - b.length, b.length);
    return out;
  }

  static String rsaJwk(String kid, KeyPair kp, String use) {
    RSAPublicKey k = (RSAPublicKey) kp.getPublic();
    byte[] n = k.getModulus().toByteArray();
    if (n[0] == 0) n = java.util.Arrays.copyOfRange(n, 1, n.length);
    return "{\"kty\":\"RSA\",\"kid\":\"" + kid + "\",\"use\":\"" + use + "\",\"alg\":\"RS256\",\"n\":\"" + b64(n)
        + "\",\"e\":\"" + b64(k.getPublicExponent().toByteArray()) + "\"}";
  }

  static String ecJwk(String kid, KeyPair kp) {
    ECPublicKey k = (ECPublicKey) kp.getPublic();
    return "{\"kty\":\"EC\",\"crv\":\"P-256\",\"kid\":\"" + kid + "\",\"x\":\"" + b64(unsigned(k.getW().getAffineX(), 32))
        + "\",\"y\":\"" + b64(unsigned(k.getW().getAffineY(), 32)) + "\"}";
  }

  static String jwks(String... keys) { return "{\"keys\":[" + String.join(",", keys) + "]}"; }

  static String jwt(String alg, String kid, KeyPair kp, String payload) throws Exception {
    String input = b64(("{\"alg\":\"" + alg + "\",\"kid\":\"" + kid + "\",\"typ\":\"at+jwt\"}").getBytes(StandardCharsets.UTF_8))
        + "." + b64(payload.getBytes(StandardCharsets.UTF_8));
    Signature s = Signature.getInstance(alg.equals("RS256") ? "SHA256withRSA" : "SHA256withECDSAinP1363Format");
    s.initSign(kp.getPrivate());
    s.update(input.getBytes(StandardCharsets.US_ASCII));
    return input + "." + b64(s.sign());
  }

  final AtomicLong now = new AtomicLong(1_800_000_000);
  final Clock clock = new Clock() {
    public ZoneOffset getZone() { return ZoneOffset.UTC; }
    public Clock withZone(ZoneId z) { return this; }
    public Instant instant() { return Instant.ofEpochSecond(now.get()); }
  };
  final AtomicReference<String> published = new AtomicReference<>(jwks(rsaJwk("r1", RSA1, "sig"), ecJwk("e1", EC1)));
  final AtomicInteger fetches = new AtomicInteger();
  final JwksSource source = () -> {
    fetches.incrementAndGet();
    String j = published.get();
    if (j == null) throw new IOException("IdP fora do ar");
    return j;
  };

  JwksKeyResolver resolver() { return new JwksKeyResolver(source, Duration.ofSeconds(30), clock); }

  String claims(long exp) {
    return "{\"iss\":\"https://idp.example.com\",\"aud\":\"api\",\"sub\":\"user-1\",\"exp\":" + exp + ",\"nbf\":" + (now.get() - 10)
        + ",\"cnf\":{\"jkt\":\"abc\"}}";
  }

  AccessTokenVerifier verifier(JwksKeyResolver r) {
    return AccessTokenVerifier.builder().keys(r).issuer("https://idp.example.com").audience("api").clock(clock).build();
  }

  @Test
  void severalKeysInTheSet() throws Exception {
    JwksKeyResolver r = resolver();
    assertNotNull(r.resolve("r1", "RS256"));
    assertNotNull(r.resolve("e1", "ES256"));
    assertEquals(1, fetches.get());
  }

  @Test
  void unknownKidTriggersOneRefetch() throws Exception {
    JwksKeyResolver r = resolver();
    r.resolve("r1", "RS256");
    published.set(jwks(rsaJwk("r1", RSA1, "sig"), rsaJwk("r2", RSA2, "sig")));
    assertNotNull(r.resolve("r2", "RS256"), "chave nova do IdP achada sem reiniciar");
    assertEquals(2, fetches.get());
  }

  @Test
  void refetchIsRateLimited() throws Exception {
    JwksKeyResolver r = resolver();
    r.resolve("r1", "RS256");
    assertThrows(UnknownKeyException.class, () -> r.resolve("x1", "RS256"));
    assertThrows(UnknownKeyException.class, () -> r.resolve("x2", "RS256"));
    assertEquals(2, fetches.get(), "uma busca nova, a segunda dentro do intervalo não busca");
    now.addAndGet(31);
    assertThrows(UnknownKeyException.class, () -> r.resolve("x3", "RS256"));
    assertEquals(3, fetches.get());
  }

  @Test
  void fetchFailureKeepsKnownKeysAndNeverAcceptsUnknown() throws Exception {
    JwksKeyResolver r = resolver();
    r.resolve("r1", "RS256");
    published.set(null);
    now.addAndGet(31);
    assertThrows(UnknownKeyException.class, () -> r.resolve("r2", "RS256"));
    assertNotNull(r.resolve("r1", "RS256"));
  }

  @Test
  void encryptionKeysAndAlgMismatchAreIgnored() throws Exception {
    published.set(jwks(rsaJwk("enc", RSA2, "enc"), rsaJwk("r1", RSA1, "sig")));
    JwksKeyResolver r = resolver();
    assertThrows(UnknownKeyException.class, () -> r.resolve("enc", "RS256"));
    assertThrows(UnknownKeyException.class, () -> r.resolve("r1", "ES256"));
  }

  @Test
  void verifiesRs256AndEs256Tokens() throws Exception {
    AccessTokenVerifier v = verifier(resolver());
    assertEquals("user-1", v.verify(jwt("RS256", "r1", RSA1, claims(now.get() + 300))).subject());
    AccessTokenVerifier.VerifiedToken t = v.verify(jwt("ES256", "e1", EC1, claims(now.get() + 300)));
    assertEquals("abc", t.cnf().get("jkt"));
  }

  @Test
  void rejectsWithTypedReasons() throws Exception {
    AccessTokenVerifier v = verifier(resolver());
    String good = jwt("RS256", "r1", RSA1, claims(now.get() + 300));
    String[] p = good.split("\\.");
    assertEquals(TokenVerificationException.Reason.SIGNATURE,
        assertThrows(TokenVerificationException.class, () -> v.verify(p[0] + "." + b64("{\"sub\":\"x\"}".getBytes()) + "." + p[2])).reason());
    assertEquals(TokenVerificationException.Reason.ALG,
        assertThrows(TokenVerificationException.class, () -> v.verify(b64("{\"alg\":\"none\",\"kid\":\"r1\"}".getBytes()) + "." + p[1] + ".")).reason());
    assertEquals(TokenVerificationException.Reason.UNKNOWN_KEY,
        assertThrows(TokenVerificationException.class, () -> v.verify(jwt("RS256", "zz", RSA2, claims(now.get() + 300)))).reason());
    assertEquals(TokenVerificationException.Reason.EXPIRED,
        assertThrows(TokenVerificationException.class, () -> v.verify(jwt("RS256", "r1", RSA1, claims(now.get() - 120)))).reason());
    assertEquals(TokenVerificationException.Reason.MALFORMED,
        assertThrows(TokenVerificationException.class, () -> v.verify("a.b")).reason());
    AccessTokenVerifier otherAud = AccessTokenVerifier.builder().keys(resolver()).issuer("https://idp.example.com").audience("outra").clock(clock).build();
    assertEquals(TokenVerificationException.Reason.AUDIENCE,
        assertThrows(TokenVerificationException.class, () -> otherAud.verify(good)).reason());
    AccessTokenVerifier otherIss = AccessTokenVerifier.builder().keys(resolver()).issuer("https://outro").audience("api").clock(clock).build();
    assertEquals(TokenVerificationException.Reason.ISSUER,
        assertThrows(TokenVerificationException.class, () -> otherIss.verify(good)).reason());
  }

  @Test
  void notYetValid() throws Exception {
    AccessTokenVerifier v = verifier(resolver());
    String early = jwt("RS256", "r1", RSA1, "{\"iss\":\"https://idp.example.com\",\"aud\":[\"x\",\"api\"],\"sub\":\"u\",\"exp\":"
        + (now.get() + 600) + ",\"nbf\":" + (now.get() + 120) + "}");
    assertEquals(TokenVerificationException.Reason.NOT_YET_VALID,
        assertThrows(TokenVerificationException.class, () -> v.verify(early)).reason());
  }

  @Test
  void keyRemovedFromJwksStopsBeingAcceptedAtTheNextFetch() throws Exception {
    JwksKeyResolver r = resolver();
    AccessTokenVerifier v = verifier(r);
    v.verify(jwt("RS256", "r1", RSA1, claims(now.get() + 300)));
    published.set(jwks(rsaJwk("r2", RSA2, "sig")));
    // a busca seguinte (aqui, disparada por um kid novo) já não traz r1
    v.verify(jwt("RS256", "r2", RSA2, claims(now.get() + 300)));
    assertEquals(TokenVerificationException.Reason.UNKNOWN_KEY,
        assertThrows(TokenVerificationException.class, () -> v.verify(jwt("RS256", "r1", RSA1, claims(now.get() + 300)))).reason());
  }

  @Test
  void removedKeyAlsoExpiresWithTheCacheAge() throws Exception {
    JwksKeyResolver r = new JwksKeyResolver(source, Duration.ofSeconds(30), Duration.ofMinutes(10), clock);
    assertNotNull(r.resolve("r1", "RS256"));
    published.set(jwks(rsaJwk("r2", RSA2, "sig")));
    now.addAndGet(599);
    assertNotNull(r.resolve("r1", "RS256"), "dentro da idade máxima do cache");
    now.addAndGet(1);
    assertThrows(UnknownKeyException.class, () -> r.resolve("r1", "RS256"), "depois da recarga, a chave removida sai");
  }

  @Test
  void removedKeyLeavesWithinTheRefreshIntervalWithoutUnknownKid() throws Exception {
    JwksKeyResolver r = resolver();
    assertNotNull(r.resolve("r1", "RS256"));
    published.set(jwks(rsaJwk("r2", RSA2, "sig")));
    now.addAndGet(JwksKeyResolver.DEFAULT_REFRESH_INTERVAL.getSeconds() - 1);
    assertNotNull(r.resolve("r1", "RS256"));
    now.addAndGet(1);
    assertThrows(UnknownKeyException.class, () -> r.resolve("r1", "RS256"), "refetch periódico tira a chave removida");
  }

  @Test
  void defaultRefreshIsMinutesNotAnHour() {
    assertTrue(JwksKeyResolver.DEFAULT_REFRESH_INTERVAL.compareTo(Duration.ofMinutes(5)) <= 0);
  }

  @Test
  void staleJwksFailsClosed() throws Exception {
    JwksKeyResolver r = resolver();
    assertNotNull(r.resolve("r1", "RS256"));
    published.set(null);
    now.addAndGet(JwksKeyResolver.DEFAULT_MAX_STALENESS.getSeconds() + 1);
    assertThrows(UnknownKeyException.class, () -> r.resolve("r1", "RS256"), "sem busca bem-sucedida há muito tempo, nada passa");
  }

  @Test
  void failingFetchIsRetriedAtMostOncePerInterval() throws Exception {
    JwksKeyResolver r = resolver();
    r.resolve("r1", "RS256");
    published.set(null);
    now.addAndGet(JwksKeyResolver.DEFAULT_REFRESH_INTERVAL.getSeconds());
    int before = fetches.get();
    for (int i = 0; i < 10; i++) r.resolve("r1", "RS256");
    assertEquals(before + 1, fetches.get());
  }

  @Test
  void invalidateForcesRefetchOnNextResolve() throws Exception {
    JwksKeyResolver r = resolver();
    r.resolve("r1", "RS256");
    published.set(jwks(rsaJwk("r2", RSA2, "sig")));
    r.invalidate();
    assertThrows(UnknownKeyException.class, () -> r.resolve("r1", "RS256"), "aviso de rotação do IdP tira a chave na hora");
  }

  @Test
  void keyRotationAtTheIdpDoesNotBreakVerification() throws Exception {
    AccessTokenVerifier v = verifier(resolver());
    v.verify(jwt("RS256", "r1", RSA1, claims(now.get() + 300)));
    published.set(jwks(rsaJwk("r2", RSA2, "sig"), rsaJwk("r1", RSA1, "sig")));
    assertEquals("user-1", v.verify(jwt("RS256", "r2", RSA2, claims(now.get() + 300))).subject());
  }

  @Test
  void availabilityTellsAnUnreachableJwksFromAnUnknownKid() throws Exception { // BK-X5: 503, não 401
    JwksKeyResolver r = resolver();
    assertFalse(r.available(), "nunca buscou");
    r.resolve("r1", "RS256");
    assertTrue(r.available());
    assertThrows(UnknownKeyException.class, () -> r.resolve("nope", "RS256"));
    assertTrue(r.available(), "kid desconhecido com JWKS no ar continua disponível");
    published.set(null);
    now.addAndGet(JwksKeyResolver.DEFAULT_MAX_STALENESS.getSeconds() + 1);
    assertThrows(UnknownKeyException.class, () -> r.resolve("r1", "RS256"));
    assertFalse(r.available(), "sem busca bem-sucedida dentro da idade máxima");
  }
}

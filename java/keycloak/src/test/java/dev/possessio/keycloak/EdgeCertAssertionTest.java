// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only
package dev.possessio.keycloak;

import static dev.possessio.keycloak.Fixtures.*;
import static org.junit.jupiter.api.Assertions.*;

import dev.possessio.server.InMemoryReplayCache;
import dev.possessio.server.JwksKeyResolver;
import java.security.cert.X509Certificate;
import java.time.Clock;
import java.time.Duration;
import org.junit.jupiter.api.Test;

/** BK-I10, BK-I11, BK-I14: o certificado só entra por uma asserção assinada da borda; qualquer falha é "sem certificado". */
class EdgeCertAssertionTest {
  static final String HEADER = "{\"alg\":\"ES256\",\"typ\":\"possessio-edge-cert+jwt\",\"kid\":\"edge-1\"}";
  static final X509Certificate DEVICE = cert("device");
  static final X509Certificate OTHER_CERT = cert("other");
  static final long T = NOW.getEpochSecond();

  static String claims(X509Certificate c, String x5t, long iat, long exp, String rid) {
    return "{\"x5c\":[\"" + der64(c) + "\"],\"x5t#S256\":\"" + x5t + "\",\"iat\":" + iat + ",\"exp\":" + exp
        + ",\"rid\":\"" + rid + "\",\"iss\":\"https://edge.example.com\"}";
  }

  static String valid(String rid) { return jws(HEADER, claims(DEVICE, x5t(DEVICE), T, T + 30, rid), EDGE); }

  static EdgeCertAssertion verifier(Clock clock, InMemoryReplayCache replay) {
    JwksKeyResolver keys = new JwksKeyResolver(() -> jwks(ecJwk("edge-1", EDGE)), Duration.ofSeconds(30), clock);
    return EdgeCertAssertion.builder().keys(keys).replay(replay).clock(clock).issuer("https://edge.example.com").build();
  }

  static EdgeCertAssertion verifier() { return verifier(clock(), new InMemoryReplayCache(clock())); }

  static EdgeCertAssertion.Failure failure(EdgeCertAssertion v, String header) {
    return assertThrows(EdgeCertAssertion.RejectedException.class, () -> v.verify(header)).failure();
  }

  @Test
  void acceptsValidAssertionAndReturnsTheLeaf() throws Exception {
    EdgeCertAssertion.Result r = verifier().verify(valid("r-1"));
    assertEquals(DEVICE, r.certificate());
    assertEquals(x5t(DEVICE), r.x5tS256());
    assertEquals("r-1", r.requestId());
  }

  @Test
  void missingOrEmptyHeaderIsNoCertificate() {
    assertEquals(EdgeCertAssertion.Failure.MISSING, failure(verifier(), null));
    assertEquals(EdgeCertAssertion.Failure.MISSING, failure(verifier(), ""));
  }

  @Test
  void signatureFromAnotherKeyIsRefused() {
    String forged = jws(HEADER, claims(DEVICE, x5t(DEVICE), T, T + 30, "r-2"), OTHER);
    assertEquals(EdgeCertAssertion.Failure.SIGNATURE, failure(verifier(), forged));
  }

  @Test
  void unknownKidIsRefused() {
    String h = "{\"alg\":\"ES256\",\"typ\":\"possessio-edge-cert+jwt\",\"kid\":\"nope\"}";
    assertEquals(EdgeCertAssertion.Failure.UNKNOWN_KEY, failure(verifier(), jws(h, claims(DEVICE, x5t(DEVICE), T, T + 30, "r"), EDGE)));
  }

  @Test
  void wrongHeaderIsRefused() {
    String[] headers = {
      "{\"alg\":\"RS256\",\"typ\":\"possessio-edge-cert+jwt\",\"kid\":\"edge-1\"}",
      "{\"alg\":\"none\",\"typ\":\"possessio-edge-cert+jwt\",\"kid\":\"edge-1\"}",
      "{\"alg\":\"ES256\",\"typ\":\"JWT\",\"kid\":\"edge-1\"}",
      "{\"alg\":\"ES256\",\"kid\":\"edge-1\"}",
      "{\"alg\":\"ES256\",\"typ\":\"possessio-edge-cert+jwt\",\"kid\":\"edge-1\",\"crit\":[\"x\"]}",
    };
    for (String h : headers) {
      assertEquals(EdgeCertAssertion.Failure.HEADER, failure(verifier(), jws(h, claims(DEVICE, x5t(DEVICE), T, T + 30, "r"), EDGE)), h);
    }
  }

  @Test
  void malformedInputIsRefused() {
    for (String s : new String[] {"abc", "a.b", "a.b.c.d", "!!.@@.##", valid("r").substring(1)}) {
      EdgeCertAssertion.Failure f = failure(verifier(), s);
      assertTrue(f == EdgeCertAssertion.Failure.MALFORMED || f == EdgeCertAssertion.Failure.SIGNATURE, s + " -> " + f);
    }
  }

  @Test
  void lifetimeAbove30SecondsIsRefused() {
    String h = jws(HEADER, claims(DEVICE, x5t(DEVICE), T, T + 31, "r"), EDGE);
    assertEquals(EdgeCertAssertion.Failure.LIFETIME, failure(verifier(), h));
  }

  @Test
  void expiredBeyondSkewIsRefusedWithinSkewAccepted() throws Exception {
    String h = jws(HEADER, claims(DEVICE, x5t(DEVICE), T - 30, T - 6, "r"), EDGE);
    assertEquals(EdgeCertAssertion.Failure.EXPIRED, failure(verifier(), h));
    String ok = jws(HEADER, claims(DEVICE, x5t(DEVICE), T - 30, T - 5, "r2"), EDGE);
    assertNotNull(verifier().verify(ok));
  }

  @Test
  void issuedInTheFutureIsRefused() {
    String h = jws(HEADER, claims(DEVICE, x5t(DEVICE), T + 10, T + 30, "r"), EDGE);
    assertEquals(EdgeCertAssertion.Failure.NOT_YET_VALID, failure(verifier(), h));
  }

  @Test
  void hashThatDoesNotMatchTheCertificateIsRefused() {
    String h = jws(HEADER, claims(DEVICE, x5t(OTHER_CERT), T, T + 30, "r"), EDGE);
    assertEquals(EdgeCertAssertion.Failure.HASH, failure(verifier(), h));
  }

  @Test
  void chainWithMoreThanTheLeafOrGarbageIsRefused() {
    String two = "{\"x5c\":[\"" + der64(DEVICE) + "\",\"" + der64(OTHER_CERT) + "\"],\"x5t#S256\":\"" + x5t(DEVICE)
        + "\",\"iat\":" + T + ",\"exp\":" + (T + 30) + ",\"rid\":\"r\",\"iss\":\"https://edge.example.com\"}";
    assertEquals(EdgeCertAssertion.Failure.CERTIFICATE, failure(verifier(), jws(HEADER, two, EDGE)));
    String junk = "{\"x5c\":[\"AAAA\"],\"x5t#S256\":\"x\",\"iat\":" + T + ",\"exp\":" + (T + 30)
        + ",\"rid\":\"r\",\"iss\":\"https://edge.example.com\"}";
    assertEquals(EdgeCertAssertion.Failure.CERTIFICATE, failure(verifier(), jws(HEADER, junk, EDGE)));
  }

  @Test
  void missingClaimsAreRefused() {
    String noRid = "{\"x5c\":[\"" + der64(DEVICE) + "\"],\"x5t#S256\":\"" + x5t(DEVICE) + "\",\"iat\":" + T + ",\"exp\":" + (T + 30)
        + ",\"iss\":\"https://edge.example.com\"}";
    assertEquals(EdgeCertAssertion.Failure.MALFORMED, failure(verifier(), jws(HEADER, noRid, EDGE)));
    String noExp = "{\"x5c\":[\"" + der64(DEVICE) + "\"],\"x5t#S256\":\"" + x5t(DEVICE) + "\",\"iat\":" + T
        + ",\"rid\":\"r\",\"iss\":\"https://edge.example.com\"}";
    assertEquals(EdgeCertAssertion.Failure.MALFORMED, failure(verifier(), jws(HEADER, noExp, EDGE)));
  }

  @Test
  void issuerMustMatchWhenConfigured() {
    String c = claims(DEVICE, x5t(DEVICE), T, T + 30, "r").replace("https://edge.example.com", "https://evil.example.com");
    assertEquals(EdgeCertAssertion.Failure.ISSUER, failure(verifier(), jws(HEADER, c, EDGE)));
  }

  @Test
  void reuseOfRequestIdIsRefused() throws Exception {
    InMemoryReplayCache replay = new InMemoryReplayCache(clock());
    EdgeCertAssertion v = verifier(clock(), replay);
    v.verify(valid("r-same"));
    assertEquals(EdgeCertAssertion.Failure.REPLAY, failure(v, valid("r-same")));
  }

  @Test
  void replayIsCheckedOnlyAfterSignature() throws Exception {
    // um forjador não consegue "queimar" o rid de uma asserção legítima
    InMemoryReplayCache replay = new InMemoryReplayCache(clock());
    EdgeCertAssertion v = verifier(clock(), replay);
    String forged = jws(HEADER, claims(DEVICE, x5t(DEVICE), T, T + 30, "r-x"), OTHER);
    assertEquals(EdgeCertAssertion.Failure.SIGNATURE, failure(v, forged));
    assertNotNull(v.verify(valid("r-x")));
  }

  @Test
  void oversizedHeaderIsRefused() {
    assertEquals(EdgeCertAssertion.Failure.MALFORMED, failure(verifier(), "a".repeat(20_000) + ".b.c"));
  }
}

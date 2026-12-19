// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only
package dev.possessio.server;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicLong;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

class JsonTest {
  @Test
  void parsesTheJoseSubset() {
    Map<String, Object> m = Json.parseObject("{\"a\":\"x\\u00e9\\n\",\"b\":12,\"c\":true,\"d\":null,\"e\":[1,{\"f\":-2}],\"g\":1.5}");
    assertEquals("x\u00e9\n", m.get("a"));
    assertEquals(12L, m.get("b"));
    assertEquals(Boolean.TRUE, m.get("c"));
    assertTrue(m.containsKey("d"));
    assertNull(m.get("d"));
    assertEquals(List.of(1L, Map.of("f", -2L)), m.get("e"));
    assertEquals(1.5, m.get("g"));
  }

  @ParameterizedTest
  @ValueSource(strings = {
      "{\"a\":1,\"a\":2}", "{\"a\":1} x", "[1]", "{\"a\":01}", "{\"a\":\"\\x\"}", "{'a':1}",
      "{\"a\":1,}", "{\"a\":\"\u0001\"}", "", "{\"a\":[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[[1]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]]}",
      "{\"a\":\"\\ud800\"}"})
  void rejectsWhatJoseMustNotAccept(String input) {
    assertThrows(IllegalArgumentException.class, () -> Json.parseObject(input));
  }
}

class JwkThumbprintTest {
  @Test
  void rfc7638RsaExample() {
    Map<String, Object> v = Vectors.obj(Vectors.load(), "rfc7638");
    assertEquals(v.get("jkt"), Jwk.thumbprint(Vectors.obj(v, "jwk")));
  }

  @Test
  void ecVectors() {
    for (Object o : Vectors.arr(Vectors.load(), "thumbprints")) {
      @SuppressWarnings("unchecked") Map<String, Object> t = (Map<String, Object>) o;
      assertEquals(t.get("jkt"), Jwk.thumbprint(Vectors.obj(t, "jwk")), (String) t.get("key"));
    }
  }

  @Test
  void athVectors() {
    for (Object o : Vectors.arr(Vectors.load(), "ath")) {
      @SuppressWarnings("unchecked") Map<String, Object> t = (Map<String, Object>) o;
      assertEquals(t.get("ath"), DPoPProofValidator.ath((String) t.get("accessToken")));
    }
  }
}

class PublicHtuTest {
  @Test
  void sharedInvalidVectorsAreRejected() {
    for (Object o : Vectors.arr(Vectors.load(), "htuInvalid")) {
      assertThrows(IllegalArgumentException.class, () -> PublicHtu.normalize((String) o), (String) o);
    }
  }

  @Test
  void sharedVectors() {
    for (Object o : Vectors.arr(Vectors.load(), "htu")) {
      @SuppressWarnings("unchecked") Map<String, Object> t = (Map<String, Object>) o;
      assertEquals(t.get("htu"), PublicHtu.normalize((String) t.get("url")), (String) t.get("url"));
    }
  }

  @Test
  void rebuildsFromTrustedForwardedHeaders() {
    assertEquals("https://api.example.com/v1/a", PublicHtu.from("HTTPS", "API.example.com:443", "/v1/a?x=1"));
    assertEquals("https://api.example.com:8443/v1/a", PublicHtu.from("https", "api.example.com:8443", "/v1/a#f"));
    assertThrows(IllegalArgumentException.class, () -> PublicHtu.from("ftp", "a", "/"));
    assertThrows(IllegalArgumentException.class, () -> PublicHtu.from("https", "a b", "/"));
  }

  @Test
  void hostEndingInADotIsRefused() {
    assertThrows(IllegalArgumentException.class, () -> PublicHtu.normalize("https://api.example.com./v1/a"));
    assertThrows(IllegalArgumentException.class, () -> PublicHtu.from("https", "api.example.com.:8443", "/v1/a"));
  }
}

class XfccTest {
  @Test
  void envoyFormatWithQuotedCommasAndSemicolons() {
    String h = "By=spiffe://edge;Hash=ABCDEF0123456789abcdef0123456789abcdef0123456789abcdef0123456789;"
        + "Subject=\"CN=device, O=Ex;ample\";URI=urn:example:device:d1;URI=spiffe://x;DNS=a.example,"
        + "By=spiffe://second;Hash=00";
    List<Xfcc.Element> els = Xfcc.parse(h);
    assertEquals(2, els.size());
    Xfcc.Element e = els.get(0);
    assertEquals("abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789", e.hash());
    assertEquals("CN=device, O=Ex;ample", e.subject());
    assertEquals(List.of("urn:example:device:d1", "spiffe://x"), e.uris());
    assertEquals(List.of("a.example"), e.dns());
    assertEquals("d1", e.uriWithPrefix("urn:example:device:").orElseThrow());
  }

  @Test
  void certFieldIsUrlDecodedPem() {
    String pem = (String) Vectors.obj(Vectors.load(), "certificate").get("pem");
    String encoded = java.net.URLEncoder.encode(pem, StandardCharsets.UTF_8).replace("+", "%20");
    Xfcc.Element e = Xfcc.parse("Hash=" + Vectors.obj(Vectors.load(), "certificate").get("sha256Hex") + ";Cert=\"" + encoded + "\"").get(0);
    assertEquals(pem, e.cert());
    assertEquals(Vectors.obj(Vectors.load(), "certificate").get("x5tS256"), e.x5tS256());
    assertEquals(e.x5tS256(), CertificateBinding.x5tS256(e.certificateDer().orElseThrow()));
  }

  @ParameterizedTest
  @ValueSource(strings = {"Hash=\"abc", "novalue", "=x"})
  void malformedIsRejected(String h) {
    assertThrows(IllegalArgumentException.class, () -> Xfcc.parse(h));
  }

  @Test
  void hashMustBeSha256Hex() {
    assertThrows(IllegalArgumentException.class, () -> Xfcc.parse("Hash=zz").get(0).x5tS256());
  }
}

class TokenBindingTest {
  static final String JKT = "k7PKXvBhR-TbXs9tkYCnFamaZwe81WPTtyEzvM1qlgY";
  static final String X5T = "OAGzQIB8vFrb_AgDBcsolhkiEM3XtIQ0sgpKAkdxsvg";

  @Test
  void unboundTokenIsBearer() throws Exception {
    assertEquals(TokenBinding.Result.BEARER, TokenBinding.check(null, "Bearer", null, null));
  }

  @Test
  void jktBoundTokenRequiresDPoPSchemeAndSameKey() throws Exception {
    Map<String, Object> cnf = Map.of("jkt", JKT);
    assertEquals(TokenBinding.Result.DPOP, TokenBinding.check(cnf, "DPoP", JKT, null));
    assertEquals(TokenBindingException.Reason.DOWNGRADE,
        assertThrows(TokenBindingException.class, () -> TokenBinding.check(cnf, "Bearer", JKT, null)).reason());
    assertEquals(TokenBindingException.Reason.MISSING_PROOF,
        assertThrows(TokenBindingException.class, () -> TokenBinding.check(cnf, "DPoP", null, null)).reason());
    assertEquals(TokenBindingException.Reason.JKT_MISMATCH,
        assertThrows(TokenBindingException.class, () -> TokenBinding.check(cnf, "DPoP", "other", null)).reason());
  }

  @Test
  void certificateBoundTokenRequiresTheSameCertificate() throws Exception {
    Map<String, Object> cnf = Map.of("x5t#S256", X5T);
    assertEquals(TokenBinding.Result.MTLS, TokenBinding.check(cnf, "Bearer", null, X5T));
    assertEquals(TokenBindingException.Reason.MISSING_CERTIFICATE,
        assertThrows(TokenBindingException.class, () -> TokenBinding.check(cnf, "Bearer", null, null)).reason());
    assertEquals(TokenBindingException.Reason.CERTIFICATE_MISMATCH,
        assertThrows(TokenBindingException.class, () -> TokenBinding.check(cnf, "Bearer", null, "other")).reason());
  }

  @Test
  void bothBindingsMustHold() throws Exception {
    Map<String, Object> cnf = Map.of("jkt", JKT, "x5t#S256", X5T);
    assertEquals(TokenBinding.Result.DPOP_AND_MTLS, TokenBinding.check(cnf, "DPoP", JKT, X5T));
    assertThrows(TokenBindingException.class, () -> TokenBinding.check(cnf, "DPoP", JKT, null));
    assertThrows(TokenBindingException.class, () -> TokenBinding.check(cnf, "DPoP", null, X5T));
  }

  @Test
  void schemeComparisonIsCaseInsensitive() throws Exception {
    assertEquals(TokenBinding.Result.DPOP, TokenBinding.check(Map.of("jkt", JKT), "dpop", JKT, null));
  }

  @Test
  void authorizationHeaderParsing() {
    assertEquals(new TokenBinding.Authorization("DPoP", "abc.def"), TokenBinding.parseAuthorization("DPoP abc.def"));
    assertEquals(new TokenBinding.Authorization("Bearer", "x"), TokenBinding.parseAuthorization("Bearer   x"));
    assertThrows(IllegalArgumentException.class, () -> TokenBinding.parseAuthorization("DPoP"));
  }
}

class NonceAndReplayTest {
  @Test
  void statelessNonceValidForCurrentAndPreviousWindow() {
    AtomicLong now = new AtomicLong(1_000_000);
    Clock clock = new Clock() {
      public ZoneOffset getZone() { return ZoneOffset.UTC; }
      public Clock withZone(java.time.ZoneId z) { return this; }
      public Instant instant() { return Instant.ofEpochSecond(now.get()); }
    };
    StatelessNonceService n = new StatelessNonceService("segredo-de-teste-com-32-bytes!!!".getBytes(StandardCharsets.UTF_8), Duration.ofMinutes(5), clock);
    String first = n.current();
    assertTrue(n.isValid(first));
    now.addAndGet(300);
    assertTrue(n.isValid(first));
    now.addAndGet(300);
    assertFalse(n.isValid(first));
    assertFalse(n.isValid("garbage"));
    assertFalse(new StatelessNonceService("outro-segredo-com-32-bytes-aqui!".getBytes(StandardCharsets.UTF_8), Duration.ofMinutes(5), clock).isValid(n.current()));
  }

  @Test
  void shortSecretIsRefused() {
    assertThrows(IllegalArgumentException.class, () -> new StatelessNonceService(new byte[8], Duration.ofMinutes(5), Clock.systemUTC()));
  }

  @Test
  void replayCacheExpiresEntries() {
    AtomicLong now = new AtomicLong(0);
    Clock clock = new Clock() {
      public ZoneOffset getZone() { return ZoneOffset.UTC; }
      public Clock withZone(java.time.ZoneId z) { return this; }
      public Instant instant() { return Instant.ofEpochSecond(now.get()); }
    };
    InMemoryReplayCache c = new InMemoryReplayCache(clock);
    assertTrue(c.firstSeen("jkt", "jti-1", Duration.ofSeconds(60)));
    assertFalse(c.firstSeen("jkt", "jti-1", Duration.ofSeconds(60)));
    assertTrue(c.firstSeen("other", "jti-1", Duration.ofSeconds(60)));
    now.addAndGet(61);
    assertTrue(c.firstSeen("jkt", "jti-1", Duration.ofSeconds(60)));
  }

  @Test
  void x5tHelpers() {
    Map<String, Object> c = Vectors.obj(Vectors.load(), "certificate");
    assertEquals(c.get("x5tS256"), CertificateBinding.x5tS256(Base64.getUrlDecoder().decode((String) c.get("der"))));
    assertEquals(c.get("x5tS256"), CertificateBinding.x5tS256FromHex((String) c.get("sha256Hex")));
  }

  @Test
  void wwwAuthenticateValues() {
    assertEquals("DPoP error=\"invalid_dpop_proof\", algs=\"ES384 ES256\"",
        new DPoPValidationException(DPoPValidationException.Reason.HTU).wwwAuthenticate());
    assertEquals("{\"error\":\"use_dpop_nonce\"}",
        new DPoPValidationException(DPoPValidationException.Reason.NONCE).tokenEndpointBody());
  }
}

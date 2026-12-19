// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only
package dev.possessio.server;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.AlgorithmParameters;
import java.security.KeyFactory;
import java.security.PrivateKey;
import java.security.Signature;
import java.security.spec.ECGenParameterSpec;
import java.security.spec.ECParameterSpec;
import java.security.spec.ECPrivateKeySpec;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

class DPoPProofValidatorTest {
  static final Map<String, Object> V = Vectors.load();
  static final Map<String, Object> PROOF = Vectors.obj(V, "proof");
  static final long IAT = ((Number) PROOF.get("iat")).longValue();
  static final Clock AT_IAT = Clock.fixed(Instant.ofEpochSecond(IAT), ZoneOffset.UTC);

  static DPoPProofValidator.Builder builder() {
    return DPoPProofValidator.builder()
        .clock(AT_IAT)
        .replayCache(new InMemoryReplayCache(AT_IAT))
        .nonceVerifier(n -> n.equals("test-nonce-1"));
  }

  static DPoPRequest vectorRequest() {
    return new DPoPRequest(List.of((String) PROOF.get("jwt")), "POST", (String) PROOF.get("url"),
        (String) PROOF.get("accessToken"), (String) PROOF.get("jkt"));
  }

  // ---- proofs sob medida, assinados com a chave primária dos vetores ----

  static final Map<String, Object> KEY = Vectors.obj(Vectors.obj(V, "keys"), "primary");

  static PrivateKey privateKey() throws Exception {
    ECParameterSpec params = init(AlgorithmParameters.getInstance("EC"));
    BigInteger d = new BigInteger(1, b64(KEY.get("d")));
    return KeyFactory.getInstance("EC").generatePrivate(new ECPrivateKeySpec(d, params));
  }

  static ECParameterSpec init(AlgorithmParameters ap) throws Exception {
    ap.init(new ECGenParameterSpec("secp256r1"));
    return ap.getParameterSpec(ECParameterSpec.class);
  }

  static byte[] b64(Object s) { return Base64.getUrlDecoder().decode((String) s); }

  static String enc(String json) {
    return Base64.getUrlEncoder().withoutPadding().encodeToString(json.getBytes(StandardCharsets.UTF_8));
  }

  static String jwkJson() {
    return "{\"kty\":\"EC\",\"crv\":\"P-256\",\"x\":\"" + KEY.get("x") + "\",\"y\":\"" + KEY.get("y") + "\"}";
  }

  static String sign(String header, String payload) throws Exception {
    String input = enc(header) + "." + enc(payload);
    Signature s = Signature.getInstance("SHA256withECDSAinP1363Format");
    s.initSign(privateKey());
    s.update(input.getBytes(StandardCharsets.US_ASCII));
    return input + "." + Base64.getUrlEncoder().withoutPadding().encodeToString(s.sign());
  }

  static String header() { return "{\"typ\":\"dpop+jwt\",\"alg\":\"ES256\",\"jwk\":" + jwkJson() + "}"; }

  static String payload(Map<String, Object> claims) {
    StringBuilder sb = new StringBuilder("{");
    claims.forEach((k, v) -> {
      if (sb.length() > 1) sb.append(',');
      sb.append('"').append(k).append("\":");
      sb.append(v instanceof String str ? "\"" + str + "\"" : String.valueOf(v));
    });
    return sb.append('}').toString();
  }

  static Map<String, Object> claims() {
    Map<String, Object> c = new LinkedHashMap<>();
    c.put("jti", UUID.randomUUID().toString());
    c.put("htm", "GET");
    c.put("htu", "https://api.example.com/v1/accounts");
    c.put("iat", IAT);
    return c;
  }

  static DPoPRequest get(String jwt) {
    return new DPoPRequest(List.of(jwt), "GET", "https://api.example.com/v1/accounts", null, null);
  }

  static DPoPValidationException.Reason reasonOf(DPoPProofValidator v, DPoPRequest r) {
    return assertThrows(DPoPValidationException.class, () -> v.validate(r)).reason();
  }

  // ---- casos ----

  @Test
  void acceptsProofFromIndependentImplementation() throws Exception {
    ValidatedProof p = builder().requireNonce(true).build().validate(vectorRequest());
    assertEquals(PROOF.get("jkt"), p.jkt());
    assertEquals(IAT, p.issuedAt());
  }

  @Test
  void replayedJtiIsRejected() throws Exception {
    DPoPProofValidator v = builder().build();
    v.validate(vectorRequest());
    assertEquals(DPoPValidationException.Reason.JTI, reasonOf(v, vectorRequest()));
  }

  /** O jti fica no cache enquanto o proof ainda é aceito, mesmo com o iat no limite da tolerância do relógio. */
  @Test
  void replayEntryOutlivesTheProof() throws Exception {
    java.util.concurrent.atomic.AtomicReference<Instant> now =
        new java.util.concurrent.atomic.AtomicReference<>(Instant.ofEpochSecond(IAT - 60).plusMillis(100));
    Clock clock = new Clock() {
      @Override public java.time.ZoneId getZone() { return ZoneOffset.UTC; }
      @Override public Clock withZone(java.time.ZoneId z) { return this; }
      @Override public Instant instant() { return now.get(); }
    };
    DPoPProofValidator v = builder().clock(clock).replayCache(new InMemoryReplayCache(clock)).build();
    v.validate(vectorRequest()); // relógio do cliente 60 s adiantado: iat = agora + tolerância
    now.set(Instant.ofEpochSecond(IAT + 300).plusMillis(500)); // último segundo em que o iat ainda é aceito
    assertEquals(DPoPValidationException.Reason.JTI, reasonOf(v, vectorRequest()));
  }

  @Test
  void checkDoesNotRecordTheJti() throws Exception { // BK-E21: o gate grava o jti só depois de todas as etapas
    DPoPProofValidator v = builder().build();
    ValidatedProof first = v.check(vectorRequest());
    ValidatedProof again = v.check(vectorRequest());
    assertEquals(first.jti(), again.jti());
    assertTrue(v.record(first));
    assertFalse(v.record(first));
    assertEquals(DPoPValidationException.Reason.JTI, reasonOf(v, vectorRequest()));
  }

  @Test
  void invalidProofDoesNotBurnTheJti() throws Exception {
    DPoPProofValidator v = builder().build();
    DPoPRequest wrongToken = new DPoPRequest(vectorRequest().dpopHeaders(), "POST", (String) PROOF.get("url"), "other", null);
    assertEquals(DPoPValidationException.Reason.ATH, reasonOf(v, wrongToken));
    v.validate(vectorRequest()); // o mesmo jti continua válido
  }

  @Test
  void missingAndMultipleHeaders() {
    DPoPProofValidator v = builder().build();
    assertEquals(DPoPValidationException.Reason.MISSING,
        reasonOf(v, new DPoPRequest(List.of(), "GET", "https://a.example/", null, null)));
    assertEquals(DPoPValidationException.Reason.MULTIPLE,
        reasonOf(v, new DPoPRequest(List.of("a.b.c", "a.b.c"), "GET", "https://a.example/", null, null)));
    assertEquals(DPoPValidationException.Reason.MULTIPLE,
        reasonOf(v, new DPoPRequest(List.of("a.b.c, a.b.c"), "GET", "https://a.example/", null, null)));
  }

  @ParameterizedTest
  @ValueSource(strings = {"", "a.b", "!!.??.##", "e30.e30.", "x.y.z.w"})
  void malformedJwt(String jwt) {
    assertEquals(DPoPValidationException.Reason.MALFORMED, reasonOf(builder().build(), get(jwt)));
  }

  @Test
  void wrongTypAlgAndPrivateJwk() throws Exception {
    DPoPProofValidator v = builder().build();
    String p = payload(claims());
    assertEquals(DPoPValidationException.Reason.TYP,
        reasonOf(v, get(sign("{\"typ\":\"JWT\",\"alg\":\"ES256\",\"jwk\":" + jwkJson() + "}", p))));
    assertEquals(DPoPValidationException.Reason.ALG,
        reasonOf(v, get(sign("{\"typ\":\"dpop+jwt\",\"alg\":\"none\",\"jwk\":" + jwkJson() + "}", p))));
    assertEquals(DPoPValidationException.Reason.ALG,
        reasonOf(v, get(sign("{\"typ\":\"dpop+jwt\",\"alg\":\"HS256\",\"jwk\":" + jwkJson() + "}", p))));
    String priv = jwkJson().replace("}", ",\"d\":\"" + KEY.get("d") + "\"}");
    assertEquals(DPoPValidationException.Reason.JWK,
        reasonOf(v, get(sign("{\"typ\":\"dpop+jwt\",\"alg\":\"ES256\",\"jwk\":" + priv + "}", p))));
  }

  @Test
  void critHeaderIsRejected() throws Exception {
    String h = "{\"typ\":\"dpop+jwt\",\"alg\":\"ES256\",\"crit\":[\"x\"],\"x\":1,\"jwk\":" + jwkJson() + "}";
    assertEquals(DPoPValidationException.Reason.MALFORMED, reasonOf(builder().build(), get(sign(h, payload(claims())))));
  }

  @Test
  void duplicateJsonMembersAreRejected() throws Exception {
    String p = payload(claims()).replace("{", "{\"htm\":\"POST\",");
    assertEquals(DPoPValidationException.Reason.MALFORMED, reasonOf(builder().build(), get(sign(header(), p))));
  }

  @Test
  void pointNotOnCurveIsRejected() throws Exception {
    String bad = "{\"kty\":\"EC\",\"crv\":\"P-256\",\"x\":\"" + KEY.get("x") + "\",\"y\":\"" + KEY.get("x") + "\"}";
    String h = "{\"typ\":\"dpop+jwt\",\"alg\":\"ES256\",\"jwk\":" + bad + "}";
    assertEquals(DPoPValidationException.Reason.JWK, reasonOf(builder().build(), get(sign(h, payload(claims())))));
  }

  @Test
  void tamperedPayloadFailsSignature() throws Exception {
    String jwt = sign(header(), payload(claims()));
    String[] parts = jwt.split("\\.");
    Map<String, Object> other = claims();
    other.put("htm", "DELETE");
    String forged = parts[0] + "." + enc(payload(other)) + "." + parts[2];
    DPoPRequest r = new DPoPRequest(List.of(forged), "DELETE", "https://api.example.com/v1/accounts", null, null);
    assertEquals(DPoPValidationException.Reason.SIGNATURE, reasonOf(builder().build(), r));
  }

  @Test
  void htmAndHtuMustMatch() throws Exception {
    DPoPProofValidator v = builder().build();
    String jwt = sign(header(), payload(claims()));
    assertEquals(DPoPValidationException.Reason.HTM,
        reasonOf(v, new DPoPRequest(List.of(jwt), "POST", "https://api.example.com/v1/accounts", null, null)));
    assertEquals(DPoPValidationException.Reason.HTU,
        reasonOf(v, new DPoPRequest(List.of(jwt), "GET", "https://api.example.com/v1/other", null, null)));
  }

  @Test
  void htuComparisonIgnoresQueryCaseAndDefaultPort() throws Exception {
    String jwt = sign(header(), payload(claims()));
    builder().build().validate(new DPoPRequest(List.of(jwt), "get", "HTTPS://API.example.com:443/v1/accounts?page=2", null, null));
  }

  @Test
  void iatWindow() throws Exception {
    DPoPProofValidator v = builder().maxAge(Duration.ofSeconds(60)).clockSkew(Duration.ofSeconds(60)).build();
    Map<String, Object> old = claims();
    old.put("iat", IAT - 61);
    assertEquals(DPoPValidationException.Reason.IAT, reasonOf(v, get(sign(header(), payload(old)))));
    Map<String, Object> future = claims();
    future.put("iat", IAT + 61);
    assertEquals(DPoPValidationException.Reason.IAT, reasonOf(v, get(sign(header(), payload(future)))));
    Map<String, Object> fractional = claims();
    fractional.put("iat", IAT + ".5");
    assertEquals(DPoPValidationException.Reason.IAT, reasonOf(v, get(sign(header(), payload(fractional)))));
    Map<String, Object> edge = claims();
    edge.put("iat", IAT - 60);
    v.validate(get(sign(header(), payload(edge))));
  }

  @Test
  void nonceRequiredAndInvalidAskForANewOne() throws Exception {
    DPoPProofValidator v = builder().requireNonce(true).build();
    DPoPValidationException missing = assertThrows(DPoPValidationException.class,
        () -> v.validate(get(sign(header(), payload(claims())))));
    assertEquals(DPoPValidationException.Reason.NONCE, missing.reason());
    assertTrue(missing.useDPoPNonce());
    assertEquals("DPoP error=\"use_dpop_nonce\", algs=\"ES384 ES256\"", missing.wwwAuthenticate());
    Map<String, Object> wrong = claims();
    wrong.put("nonce", "stale");
    assertEquals(DPoPValidationException.Reason.NONCE, reasonOf(v, get(sign(header(), payload(wrong)))));
  }

  @Test
  void jtiLengthLimits() throws Exception {
    Map<String, Object> shortJti = claims();
    shortJti.put("jti", "abc");
    assertEquals(DPoPValidationException.Reason.MALFORMED, reasonOf(builder().build(), get(sign(header(), payload(shortJti)))));
  }

  @Test
  void accessTokenRequiresAth() throws Exception {
    DPoPRequest r = new DPoPRequest(List.of(sign(header(), payload(claims()))), "GET",
        "https://api.example.com/v1/accounts", "tok", null);
    assertEquals(DPoPValidationException.Reason.ATH, reasonOf(builder().build(), r));
  }

  @Test
  void expectedJktMustMatch() {
    DPoPRequest r = new DPoPRequest(vectorRequest().dpopHeaders(), "POST", (String) PROOF.get("url"),
        (String) PROOF.get("accessToken"), "not-the-jkt");
    assertEquals(DPoPValidationException.Reason.JKT_MISMATCH, reasonOf(builder().build(), r));
  }

  @Test
  void oversizedProofIsRejectedBeforeParsing() {
    String huge = "a".repeat(9000) + ".b.c";
    assertEquals(DPoPValidationException.Reason.MALFORMED, reasonOf(builder().build(), get(huge)));
  }

  @Test
  void errorMessagesNeverEchoTheProof() {
    DPoPValidationException e = assertThrows(DPoPValidationException.class,
        () -> builder().build().validate(get("eyJzZWNyZXQiOiJ4In0.e30.c2ln")));
    assertFalse(e.getMessage().contains("eyJ"));
  }
}

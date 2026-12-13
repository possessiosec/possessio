// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only
package dev.possessio.server;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.util.LinkedHashMap;
import java.util.Map;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

/** Achados do Reversa: entradas não canônicas que o validador aceitava. */
class CanonicalInputTest {
  static final Map<String, Object> KEY = Vectors.obj(Vectors.obj(Vectors.load(), "keys"), "primary");

  static Map<String, Object> jwk(String x) {
    Map<String, Object> m = new LinkedHashMap<>();
    m.put("kty", "EC");
    m.put("crv", "P-256");
    m.put("x", x);
    m.put("y", KEY.get("y"));
    return m;
  }

  static String flipTrailingBits(String s) {
    String a = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    int i = a.indexOf(s.charAt(s.length() - 1));
    return s.substring(0, s.length() - 1) + a.charAt(i ^ 1);
  }

  @Test
  void canonicalJwkIsAccepted() {
    Jwk.p256PublicKey(jwk((String) KEY.get("x")));
  }

  @Test
  void paddedCoordinateIsRejected() {
    assertThrows(IllegalArgumentException.class, () -> Jwk.p256PublicKey(jwk(KEY.get("x") + "=")));
  }

  @Test
  void nonZeroTrailingBitsAreRejected() {
    assertThrows(IllegalArgumentException.class, () -> Jwk.p256PublicKey(jwk(flipTrailingBits((String) KEY.get("x")))));
  }

  @Test
  void standardBase64AlphabetIsRejected() {
    String x = ((String) KEY.get("x")).replace('-', '+').replace('_', '/');
    if (!x.equals(KEY.get("x"))) assertThrows(IllegalArgumentException.class, () -> Jwk.p256PublicKey(jwk(x)));
  }

  @ParameterizedTest
  @ValueSource(strings = {"{\"a\":\"\\u-041\"}", "{\"a\":\"\\u+041\"}", "{\"a\":\"\\u 041\"}", "{\"a\":\"\\u0x41\"}", "{\"a\":\"\\u\u0660\u0660\u0664\u0661\"}"})
  void unicodeEscapeNeedsExactlyFourHexDigits(String json) {
    assertThrows(IllegalArgumentException.class, () -> Json.parseObject(json));
  }

  @Test
  void validUnicodeEscapeStillWorks() {
    assertEquals("A\u00e9", Json.parseObject("{\"a\":\"\\u0041\\u00E9\"}").get("a"));
  }

  @Test
  void canonicalPortsAreKept() {
    assertEquals("https://api.example.com/x", PublicHtu.normalize("https://api.example.com:443/x"));
    assertEquals("https://api.example.com:8443/x", PublicHtu.from("https", "api.example.com:8443", "/x"));
    assertEquals("http://api.example.com/x", PublicHtu.from("http", "api.example.com:80", "/x"));
    assertEquals("https://[::1]/x", PublicHtu.from("https", "[::1]:443", "/x"));
  }

  @ParameterizedTest
  @ValueSource(strings = {"api.example.com:0443", "api.example.com:00443", "api.example.com:08443", "api.example.com:080"})
  void portWithLeadingZeroIsRejected(String hostPort) {
    assertThrows(IllegalArgumentException.class, () -> PublicHtu.from("https", hostPort, "/x"));
  }

  @ParameterizedTest
  @ValueSource(strings = {"api.example.com:65536", "api.example.com:99999", "api.example.com:", "api.example.com:0"})
  void invalidPortIsRejected(String hostPort) {
    assertThrows(IllegalArgumentException.class, () -> PublicHtu.from("https", hostPort, "/x"));
  }
}

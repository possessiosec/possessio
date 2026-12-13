// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only
package dev.possessio.keycloak;

import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.time.Clock;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Objects;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

/**
 * Header {@code Possessio-Signature} (BK-I43): {@code t=<unix>,kid=<id>,v1=<base64url HMAC-SHA256(chave, t + "." + corpo)>}.
 * Assina com a chave atual; aceita qualquer chave do chaveiro (atual e anterior durante a troca).
 */
public final class WebhookSignature {
  public static final String HEADER = "Possessio-Signature";
  static final long WINDOW_SECONDS = 300;

  /** Resultado da verificação. Só {@link #VALID} autoriza. */
  public enum Check { VALID, MALFORMED, UNKNOWN_KEY, STALE, BAD_SIGNATURE }

  private final String currentKid;
  private final Map<String, byte[]> keys;
  private final Clock clock;

  public WebhookSignature(String currentKid, Map<String, byte[]> keys, Clock clock) {
    Objects.requireNonNull(currentKid, "currentKid");
    Map<String, byte[]> copy = new LinkedHashMap<>();
    keys.forEach((k, v) -> {
      if (v == null || v.length < 32) throw new IllegalArgumentException("chave " + k + " com menos de 32 bytes");
      if (k.isEmpty() || !k.matches("[A-Za-z0-9._-]{1,64}")) throw new IllegalArgumentException("kid inválido");
      copy.put(k, v.clone());
    });
    if (!copy.containsKey(currentKid)) throw new IllegalArgumentException("a chave atual não está no chaveiro");
    this.currentKid = currentKid;
    this.keys = Map.copyOf(copy);
    this.clock = Objects.requireNonNull(clock);
  }

  /** Configuração {@code kid:base64url,kid:base64url}; a primeira assina. */
  public static WebhookSignature fromConfig(String value, Clock clock) {
    if (value == null || value.isBlank()) throw new IllegalArgumentException("chaveiro vazio");
    Map<String, byte[]> keys = new LinkedHashMap<>();
    String first = null;
    for (String part : value.split(",")) {
      int i = part.indexOf(':');
      if (i <= 0) throw new IllegalArgumentException("entrada sem kid:chave");
      String kid = part.substring(0, i).trim();
      byte[] key;
      try {
        key = Base64.getUrlDecoder().decode(part.substring(i + 1).trim());
      } catch (IllegalArgumentException e) {
        throw new IllegalArgumentException("chave não é base64url");
      }
      if (first == null) first = kid;
      keys.put(kid, key);
    }
    return new WebhookSignature(first, keys, clock);
  }

  public String sign(byte[] body) {
    long t = clock.instant().getEpochSecond();
    return "t=" + t + ",kid=" + currentKid + ",v1=" + b64u(mac(keys.get(currentKid), t, body));
  }

  public Check verify(String header, byte[] body) {
    if (header == null) return Check.MALFORMED;
    String[] parts = header.split(",", -1);
    if (parts.length != 3 || !parts[0].startsWith("t=") || !parts[1].startsWith("kid=") || !parts[2].startsWith("v1=")) {
      return Check.MALFORMED;
    }
    long t;
    byte[] given;
    try {
      t = Long.parseLong(parts[0].substring(2));
      given = Base64.getUrlDecoder().decode(parts[2].substring(3));
    } catch (IllegalArgumentException e) {
      return Check.MALFORMED;
    }
    if (given.length != 32) return Check.MALFORMED;
    byte[] key = keys.get(parts[1].substring(4));
    if (key == null) return Check.UNKNOWN_KEY;
    long now = clock.instant().getEpochSecond();
    if (Math.abs(now - t) > WINDOW_SECONDS) return Check.STALE;
    return MessageDigest.isEqual(mac(key, t, body), given) ? Check.VALID : Check.BAD_SIGNATURE;
  }

  private static byte[] mac(byte[] key, long t, byte[] body) {
    try {
      Mac m = Mac.getInstance("HmacSHA256");
      m.init(new SecretKeySpec(key, "HmacSHA256"));
      m.update((t + ".").getBytes(StandardCharsets.US_ASCII));
      return m.doFinal(body);
    } catch (GeneralSecurityException e) {
      throw new IllegalStateException(e);
    }
  }

  private static String b64u(byte[] b) { return Base64.getUrlEncoder().withoutPadding().encodeToString(b); }
}

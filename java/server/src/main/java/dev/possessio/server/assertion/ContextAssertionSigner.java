// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only
package dev.possessio.server.assertion;

import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.time.Clock;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import java.util.Objects;

/**
 * Assina o {@code Possessio-Context}: JWS ES256, {@code typ} {@code possessio-context+jwt}, vida de no
 * máximo 30 s, {@code jti} aleatório de 128 bits (BK-X10, S-0002). Seguro para uso concorrente.
 */
public final class ContextAssertionSigner {
  /** Vida máxima da asserção (BK-X10). */
  public static final Duration MAX_LIFETIME = Duration.ofSeconds(30);

  public static final String TYP = "possessio-context+jwt";

  private static final SecureRandom RANDOM = new SecureRandom();
  private static final Base64.Encoder B64 = Base64.getUrlEncoder().withoutPadding();

  private final AssertionKeyRing keys;
  private final String issuer;
  private final long lifetime;
  private final Clock clock;

  public ContextAssertionSigner(AssertionKeyRing keys, String issuer, Duration lifetime, Clock clock) {
    this.keys = Objects.requireNonNull(keys);
    this.issuer = Objects.requireNonNull(issuer);
    if (lifetime.isNegative() || lifetime.isZero() || lifetime.compareTo(MAX_LIFETIME) > 0) {
      throw new IllegalArgumentException("vida da asserção precisa ficar entre 1 e 30 s");
    }
    this.lifetime = lifetime.getSeconds();
    this.clock = Objects.requireNonNull(clock);
  }

  public String sign(ContextClaims c) {
    AssertionKey key = keys.active();
    long iat = clock.instant().getEpochSecond();
    byte[] jti = new byte[16];
    RANDOM.nextBytes(jti);
    List<String> m = new ArrayList<>();
    m.add(pair("iss", issuer));
    m.add(pair("aud", c.aud()));
    m.add("\"iat\":" + iat);
    m.add("\"exp\":" + (iat + lifetime));
    m.add(pair("jti", B64.encodeToString(jti)));
    if (c.sub() != null) m.add(pair("sub", c.sub()));
    c.deviceId().ifPresent(v -> m.add(pair("device_id", v)));
    c.jkt().ifPresent(v -> m.add(pair("jkt", v)));
    c.x5tS256().ifPresent(v -> m.add(pair("x5t#S256", v)));
    c.acr().ifPresent(v -> m.add(pair("acr", v)));
    if (!c.amr().isEmpty()) {
      List<String> a = new ArrayList<>();
      for (String s : c.amr()) a.add(quote(s));
      m.add("\"amr\":[" + String.join(",", a) + "]");
    }
    m.add(pair("mode", c.mode().wire()));
    m.add(pair("checks", c.checksPassed() ? "passed" : "failed"));
    m.add(pair("htm", c.htm()));
    m.add(pair("htu", c.htu()));
    m.add(pair("rid", c.rid()));
    String header = "{\"alg\":\"ES256\",\"typ\":\"" + TYP + "\",\"kid\":" + quote(key.kid()) + "}";
    String input = b64(header) + "." + b64("{" + String.join(",", m) + "}");
    return input + "." + B64.encodeToString(key.sign(input.getBytes(StandardCharsets.US_ASCII)));
  }

  private static String b64(String s) { return B64.encodeToString(s.getBytes(StandardCharsets.UTF_8)); }

  private static String pair(String k, String v) { return quote(k) + ":" + quote(v); }

  /** String JSON com escape de aspas, barra invertida e controles. */
  static String quote(String s) {
    StringBuilder b = new StringBuilder(s.length() + 2).append('"');
    for (int i = 0; i < s.length(); i++) {
      char ch = s.charAt(i);
      switch (ch) {
        case '"' -> b.append("\\\"");
        case '\\' -> b.append("\\\\");
        default -> {
          if (ch < 0x20) b.append(String.format("\\u%04x", (int) ch));
          else b.append(ch);
        }
      }
    }
    return b.append('"').toString();
  }
}

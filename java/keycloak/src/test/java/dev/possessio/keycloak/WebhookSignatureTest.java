// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only
package dev.possessio.keycloak;

import static dev.possessio.keycloak.Fixtures.*;
import static org.junit.jupiter.api.Assertions.*;

import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.Map;
import org.junit.jupiter.api.Test;

/** BK-I42, BK-I43: corpo assinado com chave rotativa; nada sem assinatura válida passa. */
class WebhookSignatureTest {
  static final byte[] K1 = "0123456789abcdef0123456789abcdef".getBytes(StandardCharsets.US_ASCII);
  static final byte[] K2 = "fedcba9876543210fedcba9876543210".getBytes(StandardCharsets.US_ASCII);
  static final byte[] BODY = "{\"event\":\"logout\"}".getBytes(StandardCharsets.UTF_8);

  static WebhookSignature current() { return new WebhookSignature("k2", Map.of("k2", K2, "k1", K1), clock()); }

  @Test
  void signsWithCurrentKeyAndVerifies() {
    WebhookSignature s = current();
    String h = s.sign(BODY);
    assertTrue(h.startsWith("t=" + NOW.getEpochSecond() + ",kid=k2,v1="), h);
    assertEquals(WebhookSignature.Check.VALID, s.verify(h, BODY));
  }

  @Test
  void previousKeyStillAcceptedDuringRotation() {
    WebhookSignature old = new WebhookSignature("k1", Map.of("k1", K1), clock());
    assertEquals(WebhookSignature.Check.VALID, current().verify(old.sign(BODY), BODY));
  }

  @Test
  void unknownKeyIsRefused() {
    WebhookSignature other = new WebhookSignature("k9", Map.of("k9", K1), clock());
    assertEquals(WebhookSignature.Check.UNKNOWN_KEY, current().verify(other.sign(BODY), BODY));
  }

  @Test
  void changedBodyIsRefused() {
    String h = current().sign(BODY);
    assertEquals(WebhookSignature.Check.BAD_SIGNATURE, current().verify(h, "{\"event\":\"x\"}".getBytes(StandardCharsets.UTF_8)));
  }

  @Test
  void staleOrFutureTimestampIsRefused() {
    String h = current().sign(BODY);
    WebhookSignature later = new WebhookSignature("k2", Map.of("k2", K2), clockPlus(Duration.ofSeconds(301)));
    assertEquals(WebhookSignature.Check.STALE, later.verify(h, BODY));
    WebhookSignature earlier = new WebhookSignature("k2", Map.of("k2", K2), clockPlus(Duration.ofSeconds(-301)));
    assertEquals(WebhookSignature.Check.STALE, earlier.verify(h, BODY));
    WebhookSignature edge = new WebhookSignature("k2", Map.of("k2", K2), clockPlus(Duration.ofSeconds(300)));
    assertEquals(WebhookSignature.Check.VALID, edge.verify(h, BODY));
  }

  @Test
  void missingOrMalformedHeaderIsRefused() {
    for (String h : new String[] {null, "", "v1=abc", "t=1,kid=k2", "t=x,kid=k2,v1=abc", "t=1,kid=k2,v1=@@", "t=1;kid=k2;v1=a"}) {
      assertEquals(WebhookSignature.Check.MALFORMED, current().verify(h, BODY), String.valueOf(h));
    }
  }

  @Test
  void signatureIsHmacSha256OverTimestampDotBody() throws Exception {
    javax.crypto.Mac mac = javax.crypto.Mac.getInstance("HmacSHA256");
    mac.init(new javax.crypto.spec.SecretKeySpec(K2, "HmacSHA256"));
    mac.update((NOW.getEpochSecond() + ".").getBytes(StandardCharsets.US_ASCII));
    String expected = b64u(mac.doFinal(BODY));
    assertEquals("t=" + NOW.getEpochSecond() + ",kid=k2,v1=" + expected, current().sign(BODY));
  }

  @Test
  void shortKeysAreRejectedAtConstruction() {
    assertThrows(IllegalArgumentException.class, () -> new WebhookSignature("k", Map.of("k", new byte[31]), clock()));
    assertThrows(IllegalArgumentException.class, () -> new WebhookSignature("k", Map.of("x", K1), clock()));
  }

  @Test
  void parsesKeyringFromConfiguration() {
    // formato de configuração: kid:base64url,kid:base64url (o primeiro assina)
    String cfg = "k2:" + b64u(K2) + ",k1:" + b64u(K1);
    WebhookSignature s = WebhookSignature.fromConfig(cfg, clock());
    assertEquals(WebhookSignature.Check.VALID, current().verify(s.sign(BODY), BODY));
    assertTrue(s.sign(BODY).contains("kid=k2"));
    assertThrows(IllegalArgumentException.class, () -> WebhookSignature.fromConfig("", clock()));
    assertThrows(IllegalArgumentException.class, () -> WebhookSignature.fromConfig("k2", clock()));
  }
}

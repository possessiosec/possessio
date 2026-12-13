// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only
package dev.possessio.passkey;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.Base64;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;

class FormatTest {
  @Test
  void pkceIgualAosVetores() {
    for (Map<String, Object> v : PasskeyVectors.objects("pkce")) {
      String verifier = (String) v.get("verifier");
      assertTrue(Pkce.isValidVerifier(verifier), verifier);
      assertEquals(v.get("challenge"), Pkce.challengeS256(verifier));
      assertTrue(Pkce.verify(verifier, (String) v.get("challenge")));
    }
  }

  @Test
  void pkceRecusaVerifierForaDoFormato() {
    for (String bad : PasskeyVectors.strings("pkceInvalid")) {
      assertFalse(Pkce.isValidVerifier(bad), bad);
      assertThrows(IllegalArgumentException.class, () -> Pkce.challengeS256(bad));
      assertFalse(Pkce.verify(bad, "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"));
    }
  }

  @Test
  void pkceComOutroVerifierNaoConfere() {
    List<Map<String, Object>> v = PasskeyVectors.objects("pkce");
    assertFalse(Pkce.verify((String) v.get(1).get("verifier"), (String) v.get(0).get("challenge")));
    assertFalse(Pkce.verify((String) v.get(0).get("verifier"), null));
  }

  @Test
  void hashDaOperacaoIgualAosVetores() {
    for (Map<String, Object> v : PasskeyVectors.objects("operation")) {
      var fields = PasskeyVectors.fields(v);
      String method = (String) v.get("method");
      String path = (String) v.get("path");
      assertEquals(v.get("input"), Base64.getUrlEncoder().withoutPadding().encodeToString(OperationHash.canonicalInput(method, path, fields)));
      assertEquals(v.get("op"), OperationHash.of(method, path, fields));
    }
  }

  @Test
  void hashDaOperacaoMudaComOValorENaoComAOrdem() {
    var ops = PasskeyVectors.objects("operation");
    assertEquals(ops.get(0).get("op"), ops.get(1).get("op"));
    assertNotEquals(ops.get(1).get("op"), ops.get(2).get("op"));
    assertNotEquals(ops.get(5).get("op"), ops.get(6).get("op"));
  }

  @Test
  void hashDaOperacaoRecusaEntradaAmbigua() {
    for (Map<String, Object> v : PasskeyVectors.objects("operationInvalid")) {
      var fields = PasskeyVectors.fields(v);
      assertThrows(IllegalArgumentException.class,
          () -> OperationHash.of((String) v.get("method"), (String) v.get("path"), fields), (String) v.get("reason"));
    }
  }
}

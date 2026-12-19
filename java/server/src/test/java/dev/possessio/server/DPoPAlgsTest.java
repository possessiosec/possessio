// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only
package dev.possessio.server;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.util.List;
import org.junit.jupiter.api.Test;

/** S-0064: lista de algoritmos DPoP da integração JVM (BK-CA03). Os casos de proof estão no contrato. */
class DPoPAlgsTest {
  @Test
  void defaultIsEs384ThenEs256() {
    assertEquals(List.of("ES384", "ES256"), DPoPProofValidator.builder().build().algs());
  }

  @Test
  void operatorListIsCheckedAndAnnounced() {
    DPoPProofValidator v = DPoPProofValidator.builder().algs(List.of("ES384")).build();
    assertEquals(List.of("ES384"), v.algs());
    assertEquals("DPoP error=\"invalid_dpop_proof\", algs=\"ES384\"",
        new DPoPValidationException(DPoPValidationException.Reason.ALG, v.algs()).wwwAuthenticate());
    for (List<String> bad : List.of(List.<String>of(), List.of("ES512"), List.of("ES256", "ES256"), List.of("none"), List.of("ML-DSA-65"))) {
      assertThrows(IllegalArgumentException.class, () -> DPoPProofValidator.builder().algs(bad), bad.toString());
    }
  }
}

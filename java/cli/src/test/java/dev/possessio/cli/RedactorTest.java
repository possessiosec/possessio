// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only
package dev.possessio.cli;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;

import org.junit.jupiter.api.Test;

class RedactorTest {
  @Test
  void removesTokensProofsCookiesAndKeys() {
    // BK-L25: nenhuma saída contém token, proof, cookie ou chave privada.
    String jwt = "eyJhbGciOiJFUzI1NiJ9.eyJzdWIiOiJ1In0.c2ln";
    String in = "authorization: DPoP " + jwt + " dpop=" + jwt + " cookie: sid=abc123; other=x\n"
        + "-----BEGIN PRIVATE KEY-----\nMIGH\n-----END PRIVATE KEY-----\nset-cookie: s=1";
    String out = Redactor.redact(in);
    assertFalse(out.contains("c2ln"), out);
    assertFalse(out.contains("abc123"), out);
    assertFalse(out.contains("MIGH"), out);
    assertFalse(out.contains("s=1"), out);
    assertEquals("plain text stays", Redactor.redact("plain text stays"));
  }
}

// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only
package dev.possessio.server.attest;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;

/** Decodificador CBOR estrito (ST-214): só o que a atestação precisa, nada de tamanho indefinido. */
class CborTest {
  static Object d(String hex) { return Cbor.decode(HexFormat.of().parseHex(hex)); }

  static void bad(String hex) { assertThrows(IllegalArgumentException.class, () -> d(hex), hex); }

  @Test
  void decodesTheTypesAttestationUses() {
    assertEquals(0L, d("00"));
    assertEquals(23L, d("17"));
    assertEquals(24L, d("1818"));
    assertEquals(1000L, d("1903e8"));
    assertEquals(-7L, d("26"));
    assertEquals(-1L, d("20"));
    assertEquals("fmt", d("63666d74"));
    assertArrayEquals(new byte[] {1, 2}, (byte[]) d("420102"));
    assertEquals(List.of(1L, 2L), d("820102"));
    Map<?, ?> m = (Map<?, ?>) d("a201020326");
    assertEquals(2L, m.get(1L));
    assertEquals(-7L, m.get(3L));
  }

  @Test
  void refusesWhatTheStrictProfileForbids() {
    bad("");                  // vazio
    bad("0000");              // bytes sobrando
    bad("5f42010243030405ff"); // bytes com tamanho indefinido
    bad("9f01ff");            // array indefinido
    bad("bf0102ff");          // mapa indefinido
    bad("a2010201 03".replace(" ", "")); // chave inteira repetida
    bad("a2616101616102");    // chave texto repetida
    bad("a2410101410102");    // chave bytes repetida
    bad("c00102");            // tag
    bad("f93c00");            // float
    bad("f5");                // true: fora do perfil
    bad("1c");                // informação adicional reservada
    bad("62c328");            // UTF-8 inválido
    bad("1b8000000000000000"); // inteiro acima de Long
    bad("5a7fffffff");        // tamanho maior que os dados
    bad("81".repeat(20) + "00"); // profundidade acima do limite
  }
}

// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only
package dev.possessio.server;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.util.Arrays;
import java.util.Base64;
import org.junit.jupiter.api.Test;

/**
 * DER estrito do {@link ClientCertificatePolicy#parse}: comprimento em forma longa lido sem estouro (CodeQL
 * java/unreachable-exit-in-loop). O certificado dos vetores, com comprimentos longos, passa; cada desvio da forma
 * mínima recusa como {@code cert.MALFORMED}.
 */
class ClientCertificateDerTest {
  private static byte[] vectorCert() {
    return Base64.getUrlDecoder().decode((String) Vectors.obj(Vectors.load(), "certificate").get("der"));
  }

  private static void refused(byte[] der) {
    ClientCertificateException e = assertThrows(ClientCertificateException.class, () -> ClientCertificatePolicy.parse(der));
    assertEquals("cert.MALFORMED", e.reason());
  }

  @Test
  void certificadoDosVetoresPassa() {
    byte[] der = vectorCert();
    assertEquals(0x82, der[1] & 0xff, "o vetor usa comprimento longo de 2 bytes");
    ClientCertificatePolicy.parse(der);
  }

  @Test
  void comprimentoDeQuatroBytesComBitAltoRecusa() {
    // 0x84 FF FF FF FF: como int seria negativo; em long é maior que o resto do arquivo
    refused(new byte[] {0x30, (byte) 0x84, (byte) 0xff, (byte) 0xff, (byte) 0xff, (byte) 0xff, 0x00});
    refused(new byte[] {0x30, (byte) 0x84, (byte) 0x80, 0x00, 0x00, 0x00, 0x00});
  }

  @Test
  void formaLongaParaComprimentoCurtoRecusa() {
    refused(new byte[] {0x30, (byte) 0x81, 0x03, 0x02, 0x01, 0x00});
  }

  @Test
  void formaLongaComZeroAEsquerdaOuIndefinidaRecusa() {
    refused(new byte[] {0x30, (byte) 0x82, 0x00, (byte) 0x80, 0x00});
    refused(new byte[] {0x30, (byte) 0x80, 0x00, 0x00});
  }

  @Test
  void comprimentoAlemDoFimOuBytesDepoisRecusa() {
    byte[] der = vectorCert();
    refused(Arrays.copyOf(der, der.length - 1));
    refused(Arrays.copyOf(der, der.length + 1));
  }
}

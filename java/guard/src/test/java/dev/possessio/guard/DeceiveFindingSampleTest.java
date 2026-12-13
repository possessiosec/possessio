// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only
package dev.possessio.guard;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import org.junit.jupiter.api.Test;

/**
 * A zona de engano alimenta a fábrica de patches (BK-V43, BK-G83): o leitor de achados aceita, sem adaptação,
 * a amostra que go/deceive/finding produz (spec/contract/deceive-finding-sample.json), e nenhuma credencial
 * chega ao achado (BK-V44).
 */
class DeceiveFindingSampleTest {
  static Path sample() {
    Path p = Path.of("").toAbsolutePath();
    while (p != null) {
      Path f = p.resolve("spec/contract/deceive-finding-sample.json");
      if (Files.exists(f)) return f;
      p = p.getParent();
    }
    throw new IllegalStateException("spec/contract/deceive-finding-sample.json não encontrado");
  }

  @Test
  void pentestReaderAcceptsTheDeceiveSample() throws Exception {
    byte[] json = Files.readAllBytes(sample());
    String text = new String(json, java.nio.charset.StandardCharsets.UTF_8);
    for (String banned : List.of("Authorization", "DPoP", "Cookie")) assertFalse(text.contains(banned), banned);
    List<Finding> fs = Findings.fromPentest(json);
    assertEquals(1, fs.size());
    assertTrue(fs.get(0).reference().startsWith("deceive:JTI_REPLAY:"));
    assertEquals("/orders", fs.get(0).location());
    assertTrue(fs.get(0).evidence().isPresent());
  }
}

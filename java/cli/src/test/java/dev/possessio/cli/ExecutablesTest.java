// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only
package dev.possessio.cli;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.File;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.util.Optional;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/** Executables: resolve por lista fixa e só por entrada absoluta do PATH (CodeQL java/relative-path-command). */
class ExecutablesTest {
  @TempDir Path tmp;

  private Path exe(Path dir, String name, boolean executable) throws Exception {
    Files.createDirectories(dir);
    Path p = dir.resolve(name);
    Files.writeString(p, "#!/bin/sh\n");
    Files.setPosixFilePermissions(p, PosixFilePermissions.fromString(executable ? "rwx------" : "rw-------"));
    return p;
  }

  @Test
  void primeiraEntradaAbsolutaComExecutavel() throws Exception {
    exe(tmp.resolve("a"), "docker", false); // não executável: pula
    Path b = exe(tmp.resolve("b"), "docker", true);
    exe(tmp.resolve("c"), "docker", true);
    String path = String.join(File.pathSeparator, tmp.resolve("a").toString(), tmp.resolve("b").toString(), tmp.resolve("c").toString());
    assertEquals(Optional.of(b.toAbsolutePath().normalize()), Executables.resolve("docker", path));
  }

  @Test
  void entradaRelativaOuVaziaNaoConta() throws Exception {
    exe(tmp.resolve("rel"), "bash", true);
    String path = String.join(File.pathSeparator, "", ".", "rel", tmp.resolve("nada").toString());
    assertTrue(Executables.resolve("bash", path).isEmpty());
    assertTrue(Executables.resolve("bash", null).isEmpty());
  }

  @Test
  void diretorioComONomeNaoConta() throws Exception {
    Files.createDirectories(tmp.resolve("d/docker"));
    assertTrue(Executables.resolve("docker", tmp.resolve("d").toString()).isEmpty());
  }

  @Test
  void nomeForaDaListaRecusado() {
    assertThrows(IllegalArgumentException.class, () -> Executables.resolve("sh", "/bin"));
    assertThrows(IllegalArgumentException.class, () -> Executables.resolve("../docker", "/bin"));
  }
}

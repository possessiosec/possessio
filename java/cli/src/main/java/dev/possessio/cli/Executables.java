// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only
package dev.possessio.cli;

import java.nio.file.Files;
import java.nio.file.InvalidPathException;
import java.nio.file.Path;
import java.util.Optional;
import java.util.Set;

/**
 * Programas externos que a CLI chama, resolvidos para caminho absoluto antes de executar (o equivalente do
 * {@code exec.LookPath} do Go): só nomes de uma lista fixa, procurados nas entradas absolutas do PATH; entrada
 * relativa ou vazia (o diretório atual) é ignorada, como o Go recusa com {@code ErrDot}. O resultado é um arquivo
 * comum e executável; sem ele, vazio, e quem chama trata como ferramenta ausente.
 */
final class Executables {
  static final Set<String> ALLOWED = Set.of("docker", "bash");

  private Executables() {}

  static Optional<Path> resolve(String name) {
    return resolve(name, System.getenv("PATH"));
  }

  static Optional<Path> resolve(String name, String path) {
    if (!ALLOWED.contains(name)) throw new IllegalArgumentException("programa fora da lista: " + name);
    if (path == null) return Optional.empty();
    for (String dir : path.split(java.io.File.pathSeparator, -1)) {
      if (dir.isEmpty()) continue;
      Path d;
      try {
        d = Path.of(dir);
      } catch (InvalidPathException e) {
        continue;
      }
      if (!d.isAbsolute()) continue;
      Path p = d.resolve(name);
      if (Files.isRegularFile(p) && Files.isExecutable(p)) return Optional.of(p.toAbsolutePath().normalize());
    }
    return Optional.empty();
  }
}

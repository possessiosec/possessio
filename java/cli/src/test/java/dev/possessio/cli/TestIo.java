// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only
package dev.possessio.cli;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.security.SecureRandom;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;

/** Execução da CLI em memória para os testes. */
final class TestIo {
  static final Instant NOW = Instant.parse("2026-11-28T12:00:00Z");
  final ByteArrayOutputStream out = new ByteArrayOutputStream();
  final ByteArrayOutputStream err = new ByteArrayOutputStream();
  final Path dir;
  String stdin = "";
  Clock clock = Clock.fixed(NOW, ZoneOffset.UTC);

  TestIo(Path dir) { this.dir = dir; }

  int run(String... args) {
    out.reset();
    err.reset();
    Cli.Io io = new Cli.Io(dir, clock, new PrintStream(out, true, StandardCharsets.UTF_8),
        new PrintStream(err, true, StandardCharsets.UTF_8),
        new ByteArrayInputStream(stdin.getBytes(StandardCharsets.UTF_8)), new SecureRandom());
    return Cli.run(args, io);
  }

  String out() { return out.toString(StandardCharsets.UTF_8); }

  String err() { return err.toString(StandardCharsets.UTF_8); }
}

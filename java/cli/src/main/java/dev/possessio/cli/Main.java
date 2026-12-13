// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only
package dev.possessio.cli;

import java.nio.file.Path;
import java.security.SecureRandom;
import java.time.Clock;

/** {@code possessio}. */
public final class Main {
  private Main() {}

  public static void main(String[] args) {
    Cli.Io io = new Cli.Io(Path.of("").toAbsolutePath(), Clock.systemUTC(), System.out, System.err, System.in, new SecureRandom());
    System.exit(Cli.run(args, io));
  }
}

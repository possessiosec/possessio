// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only
package dev.possessio.cli;

import java.io.BufferedReader;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.security.SecureRandom;
import java.time.Clock;
import java.util.Arrays;
import java.util.List;

/**
 * Ponto de entrada testável da CLI. Códigos de saída: 0 sucesso, 1 verificação falhou ou erro de
 * execução, 2 uso incorreto ou configuração recusada.
 */
public final class Cli {
  private Cli() {}

  /** Tudo o que a CLI toca do ambiente, injetável nos testes. */
  public static final class Io {
    private final Path cwd;
    private final Clock clock;
    private final PrintStream out;
    private final PrintStream err;
    private final BufferedReader in;
    private final SecureRandom random;

    public Io(Path cwd, Clock clock, PrintStream out, PrintStream err, InputStream in, SecureRandom random) {
      this.cwd = cwd;
      this.clock = clock;
      this.out = out;
      this.err = err;
      this.in = new BufferedReader(new InputStreamReader(in, StandardCharsets.UTF_8));
      this.random = random;
    }

    public Path cwd() { return cwd; }

    public Clock clock() { return clock; }

    public PrintStream out() { return out; }

    public PrintStream err() { return err; }

    public SecureRandom random() { return random; }

    /** Lê uma linha da entrada (vazio no fim do fluxo). */
    public String readLine() {
      try {
        String l = in.readLine();
        return l == null ? "" : l.strip();
      } catch (java.io.IOException e) {
        return "";
      }
    }

    /** Pergunta (na saída de erro, para não sujar o JSON) e lê a resposta. */
    public String ask(String question) {
      err.print(question + " ");
      err.flush();
      return readLine();
    }
  }

  static final String USAGE = String.join("\n",
      "usage: possessio <command> [options]",
      "",
      "commands:",
      "  init      generate a lab or production stack (wizard without flags)",
      "  doctor    check the configuration without changing anything (--probe for active probes)",
      "  sync      sign, delegate or verify a control plane bundle (possessio sync for usage)",
      "  edge      render the edge TLS terminator: edge render --target envoy|nginx|kong|f5xc",
      "  version   print the CLI version",
      "");

  public static final String VERSION = "0.1.0-dev";

  public static int run(String[] argv, Io io) {
    List<String> args = Arrays.asList(argv);
    if (args.isEmpty() || args.get(0).equals("--help") || args.get(0).equals("help")) {
      io.out().print(USAGE);
      return args.isEmpty() ? 2 : 0;
    }
    List<String> rest = args.subList(1, args.size());
    try {
      switch (args.get(0)) {
        case "init": return new Init(io).run(rest);
        case "doctor": return new Doctor(io).run(rest);
        case "sync": return new Sync(io).run(rest);
        case "edge": return new Edge(io).run(rest);
        case "version": io.out().println("possessio " + VERSION); return 0;
        default:
          io.err().println("unknown command: " + args.get(0));
          io.err().print(USAGE);
          return 2;
      }
    } catch (Args.UsageException | Config.ConfigException | Lock.LockException | Yaml.YamlException e) {
      io.err().println("error: " + e.getMessage());
      return 2;
    } catch (java.io.IOException | java.io.UncheckedIOException e) {
      io.err().println("error: " + e.getMessage());
      return 1;
    }
  }
}

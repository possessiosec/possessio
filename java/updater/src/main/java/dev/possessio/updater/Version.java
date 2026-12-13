// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only
package dev.possessio.updater;

import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Versão estável da suíte: só {@code MAJOR.MINOR.PATCH}, sem zero à esquerda. Pré-release não
 * existe no canal estável (BK-L40), então não tem forma aqui.
 */
public record Version(int major, int minor, int patch) implements Comparable<Version> {
  private static final Pattern FORM =
      Pattern.compile("(0|[1-9][0-9]{0,8})\\.(0|[1-9][0-9]{0,8})\\.(0|[1-9][0-9]{0,8})");

  public Version {
    if (major < 0 || minor < 0 || patch < 0) throw new IllegalArgumentException("versão negativa");
  }

  public static Version parse(String text) {
    Matcher m = FORM.matcher(text);
    if (!m.matches()) throw new IllegalArgumentException("versão fora de MAJOR.MINOR.PATCH: " + text);
    return new Version(
        Integer.parseInt(m.group(1)), Integer.parseInt(m.group(2)), Integer.parseInt(m.group(3)));
  }

  @Override
  public int compareTo(Version o) {
    if (major != o.major) return Integer.compare(major, o.major);
    if (minor != o.minor) return Integer.compare(minor, o.minor);
    return Integer.compare(patch, o.patch);
  }

  public boolean isAfter(Version o) {
    return compareTo(o) > 0;
  }

  @Override
  public String toString() {
    return major + "." + minor + "." + patch;
  }
}

// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only
package dev.possessio.updater;

import java.util.Objects;
import java.util.regex.Pattern;

/**
 * Uma linha do {@code possessio.lock}: componente fixado por digest, com a identidade do assinante e
 * o digest do SBOM (BK-L42). Tag móvel não tem lugar aqui (BK-H21).
 */
public record Component(String name, String version, String digest, String signer, String sbomDigest) {
  private static final Pattern SHA256 = Pattern.compile("sha256:[0-9a-f]{64}");

  public Component {
    Objects.requireNonNull(name, "name");
    Objects.requireNonNull(version, "version");
    Objects.requireNonNull(signer, "signer");
    if (name.isBlank()) throw new IllegalArgumentException("componente sem nome");
    if (digest == null || !SHA256.matcher(digest).matches())
      throw new IllegalArgumentException("componente " + name + " sem digest sha256 (BK-H21)");
    if (sbomDigest == null || !SHA256.matcher(sbomDigest).matches())
      throw new IllegalArgumentException("componente " + name + " sem digest de SBOM (BK-L42)");
  }
}

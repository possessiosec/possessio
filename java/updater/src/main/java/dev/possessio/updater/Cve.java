// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only
package dev.possessio.updater;

import java.util.Objects;

/** Uma CVE que afeta um componente. */
public record Cve(String id, Severity severity) {
  public Cve {
    Objects.requireNonNull(id, "id");
    Objects.requireNonNull(severity, "severity");
  }

  public boolean critical() {
    return severity == Severity.CRITICAL;
  }
}

// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only
package dev.possessio.cli.sync;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/** Resultado de {@link Verifier#verify}: apply, unchanged ou refuse, com o motivo do control-plane-sync §5. */
public record Decision(String kind, String reason, boolean loosening, List<String> loosened, Verifier.Bundle bundle) {
  public static final String APPLY = "apply";
  public static final String UNCHANGED = "unchanged";
  public static final String REFUSE = "refuse";

  /** Uma assinatura conferida. */
  public record Signer(String role, String kid, boolean delegated) {}

  public Decision {
    loosened = List.copyOf(loosened);
  }

  static Decision refuse(String reason) { return new Decision(REFUSE, reason, false, List.of(), null); }

  public boolean accepted() { return !kind.equals(REFUSE); }

  /** Saída de {@code sync verify --json}. */
  public Map<String, Object> toMap() {
    Map<String, Object> m = new LinkedHashMap<>();
    m.put("decision", kind);
    if (!reason.isEmpty()) m.put("reason", reason);
    m.put("loosening", loosening);
    m.put("loosened", new ArrayList<Object>(loosened));
    if (bundle != null) {
      m.putAll(bundle.summary());
      List<Object> s = new ArrayList<>();
      for (Signer x : bundle.signers()) s.add(Map.of("role", x.role(), "kid", x.kid(), "delegated", x.delegated()));
      m.put("signers", s);
    }
    return m;
  }
}

// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only
package dev.possessio.updater;

import java.time.Instant;
import java.util.Objects;

/**
 * Uma decisão do updater (BK-U44). {@link #toJson()} gera uma linha JSON para o SIEM, sem
 * dependência externa.
 */
public record AuditEvent(Instant at, String environment, Action action, String version, String detail) {
  public enum Action {
    FETCH,
    UP_TO_DATE,
    NO_RELEASE,
    DISCARD,
    REFUSE_AUTOMATIC,
    VERIFY_OK,
    GREEN_DEPLOYED,
    PRECHECK_FAILED,
    STEP,
    AWAIT_APPROVAL,
    APPROVED,
    HOLD,
    PROMOTE,
    OBSERVED_OK,
    ROLLBACK,
    MARK_BAD,
    FREEZE_SKIP,
    FREEZE_ROLLBACK,
    CRITICAL_CVE,
    PAGE,
    BUNDLE_VERIFY_OK,
    BUNDLE_DISCARD,
    BUNDLE_STEP,
    BUNDLE_PROMOTE,
    BUNDLE_HALT,
    // Patch virtual (BK-EX59)
    VPATCH_ACCEPT,
    VPATCH_REFUSE,
    VPATCH_ENFORCE,
    VPATCH_HOLD,
    VPATCH_EXPIRE,
    VPATCH_SUPERSEDE
  }

  public AuditEvent {
    Objects.requireNonNull(at, "at");
    Objects.requireNonNull(environment, "environment");
    Objects.requireNonNull(action, "action");
    version = version == null ? "" : version;
    detail = detail == null ? "" : detail;
  }

  public String toJson() {
    return "{\"at\":\""
        + at
        + "\",\"component\":\"possessio-updater\",\"environment\":"
        + quote(environment)
        + ",\"action\":\""
        + action.name().toLowerCase(java.util.Locale.ROOT)
        + "\",\"version\":"
        + quote(version)
        + ",\"detail\":"
        + quote(detail)
        + "}";
  }

  static String quote(String s) {
    StringBuilder b = new StringBuilder(s.length() + 2).append('"');
    for (int i = 0; i < s.length(); i++) {
      char c = s.charAt(i);
      switch (c) {
        case '"' -> b.append("\\\"");
        case '\\' -> b.append("\\\\");
        case '\n' -> b.append("\\n");
        case '\r' -> b.append("\\r");
        case '\t' -> b.append("\\t");
        default -> {
          if (c < 0x20 || c == 0x2028 || c == 0x2029) b.append(String.format("\\u%04x", (int) c));
          else b.append(c);
        }
      }
    }
    return b.append('"').toString();
  }
}

// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only
package dev.possessio.passkey;

import java.util.EnumSet;
import java.util.Set;

/** BK-W7: aparelho e passkey têm ciclos de vida separados. */
public final class Lifecycle {
  private Lifecycle() {}

  public enum Event { DEVICE_REVOKED, PASSKEY_REMOVED }

  public enum Effect { REVOKE_DEVICE, END_DEVICE_SESSIONS, REMOVE_PASSKEY, REMOVE_PASSKEYS, NOTIFY_USER }

  /** O que cada evento faz; nenhum alcança o outro lado. */
  public static Set<Effect> effectsOf(Event event) {
    return switch (event) {
      case DEVICE_REVOKED -> EnumSet.of(Effect.REVOKE_DEVICE, Effect.END_DEVICE_SESSIONS, Effect.NOTIFY_USER);
      case PASSKEY_REMOVED -> EnumSet.of(Effect.REMOVE_PASSKEY, Effect.NOTIFY_USER);
    };
  }
}

// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only
package dev.possessio.updater;

import java.net.URI;
import java.util.Locale;
import java.util.Objects;

/**
 * De onde o updater puxa releases: o canal assinado ou o espelho interno (BK-U51, BK-L45). Só
 * puxa; não existe porta de entrada para alguém empurrar código ou configuração.
 */
public record ChannelSource(Kind kind, URI uri) {
  public enum Kind {
    SIGNED_CHANNEL,
    MIRROR
  }

  public ChannelSource {
    Objects.requireNonNull(kind, "kind");
    Objects.requireNonNull(uri, "uri");
    String scheme = uri.getScheme() == null ? "" : uri.getScheme().toLowerCase(Locale.ROOT);
    if (!scheme.equals("https") && !scheme.equals("oci"))
      throw new IllegalArgumentException("canal só por https ou oci: " + uri);
    if (uri.getHost() == null || uri.getHost().isBlank())
      throw new IllegalArgumentException("canal sem host: " + uri);
    if (uri.getUserInfo() != null)
      throw new IllegalArgumentException("credencial no URI do canal");
  }
}

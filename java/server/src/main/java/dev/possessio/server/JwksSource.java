// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only
package dev.possessio.server;

import java.io.IOException;

/** Busca o JWKS do IdP (texto JSON). Implemente com o cliente HTTP do seu ambiente, com timeout curto. */
@FunctionalInterface
public interface JwksSource {
  String fetch() throws IOException;
}

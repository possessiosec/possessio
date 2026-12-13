// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only
package dev.possessio.cli;

import dev.possessio.server.Json;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Map;

/** Chaves de exemplo do arquivo de contrato do sync (nunca usadas fora dos testes). */
final class SyncContractKeys {
  private SyncContractKeys() {}

  static Map<String, Object> contract() throws java.io.IOException {
    return Json.parseObject(Files.readString(Path.of(System.getProperty("possessio.syncContract"))));
  }

  static Object keys() throws java.io.IOException { return contract().get("keys"); }
}

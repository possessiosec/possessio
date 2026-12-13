// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only
package dev.possessio.server;

import java.util.Objects;
import java.util.Optional;
import java.util.Set;

/**
 * Entrada do cadastro de aparelhos, escrita só pelo serviço de matrícula.
 *
 * @param deviceId identificador do aparelho
 * @param subject usuário dono do aparelho ({@code sub} do token)
 * @param registeredJkts {@code jkt} das chaves DPoP aceitas para este aparelho (a da sessão atual,
 *     e a anterior durante uma troca)
 * @param certificateX5t {@code x5t#S256} do certificado atual, quando o aparelho usa mTLS
 * @param active {@code false} depois de revogado
 */
public record DeviceRecord(String deviceId, String subject, Set<String> registeredJkts,
    Optional<String> certificateX5t, boolean active) {
  public DeviceRecord {
    Objects.requireNonNull(deviceId, "deviceId");
    Objects.requireNonNull(subject, "subject");
    registeredJkts = Set.copyOf(registeredJkts);
    Objects.requireNonNull(certificateX5t, "certificateX5t");
  }
}

// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only
package dev.possessio.server.contract;

import dev.possessio.server.DeviceRecord;
import java.util.Map;

/**
 * O que uma implementação expõe para rodar o contrato. Um gateway que embrulha a Possessio
 * (ou qualquer outra implementação) escreve um adaptador fino e roda {@link ContractSuite}.
 */
public interface Adapter {
  ValidatorSession newValidator(ValidatorConfig config);

  /** Regra anti-downgrade: cnf pode ser nulo; os outros valores também. */
  Outcome binding(Map<String, Object> cnf, String scheme, String proofJkt, String presentedX5t);

  /** Vínculo ao aparelho: {@code device} nulo = fora do cadastro. */
  Outcome device(DeviceRecord device, String subject, String proofJkt, String presentedX5t);
}

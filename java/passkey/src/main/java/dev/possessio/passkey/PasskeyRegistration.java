// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only
package dev.possessio.passkey;

import java.util.Objects;

/** BK-W5: cadastrar passkey exige sessão em aparelho cadastrado e step-up, e avisa os outros aparelhos. */
public final class PasskeyRegistration {
  private PasskeyRegistration() {}

  /**
   * Aviso que o chamador precisa entregar a todos os outros aparelhos e canais do usuário.
   *
   * @param originDeviceId aparelho em que a passkey foi cadastrada (fica de fora do aviso por push)
   */
  public record Notice(String subject, String originDeviceId) {}

  /**
   * @param sessionDeviceRegistered o {@code jkt} da sessão pertence a aparelho ativo do usuário
   * @param stepUp resultado do step-up feito para a operação de cadastro
   */
  public static Notice approve(String subject, String sessionDeviceId, boolean sessionDeviceRegistered,
      StepUpChallenges.Outcome stepUp) throws PasskeyException {
    Objects.requireNonNull(subject, "subject");
    if (!sessionDeviceRegistered || sessionDeviceId == null) throw new PasskeyException(PasskeyException.Reason.DEVICE_NOT_REGISTERED);
    if (stepUp != StepUpChallenges.Outcome.OK) throw new PasskeyException(PasskeyException.Reason.STEP_UP_REQUIRED);
    return new Notice(subject, sessionDeviceId);
  }
}

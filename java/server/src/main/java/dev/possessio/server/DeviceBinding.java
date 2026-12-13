// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only
package dev.possessio.server;

import java.util.Optional;

/**
 * Vínculo ao aparelho feito no servidor (padrão recomendado): DPoP obrigatório e o {@code jkt}
 * do proof precisa estar registrado para um aparelho ativo do mesmo usuário. O certificado mTLS
 * ({@code x5t#S256}) é uma camada extra e opcional: quando chega, precisa ser o registrado.
 *
 * <p>Use depois de {@link DPoPProofValidator#validate} e de {@link TokenBinding#check}. A busca
 * no cadastro (por {@code jkt}, por certificado ou por identificador do aparelho) é do chamador;
 * com cache, invalide na revogação e falhe fechado se o cadastro estiver indisponível.
 */
public final class DeviceBinding {
  private DeviceBinding() {}

  /**
   * @param device entrada encontrada no cadastro, ou vazio
   * @param tokenSubject {@code sub} do access token
   * @param proofJkt {@code jkt} do proof DPoP validado ({@code null} se não houve proof)
   * @param presentedX5t {@code x5t#S256} do certificado do handshake, ou {@code null}
   * @return o aparelho, quando tudo confere
   */
  public static DeviceRecord check(Optional<DeviceRecord> device, String tokenSubject, String proofJkt,
      String presentedX5t) throws DeviceBindingException {
    DeviceRecord d = device.orElseThrow(() -> new DeviceBindingException(DeviceBindingException.Reason.UNKNOWN_DEVICE));
    if (!d.active()) throw new DeviceBindingException(DeviceBindingException.Reason.REVOKED);
    if (tokenSubject == null || !DPoPProofValidator.constantTimeEquals(d.subject(), tokenSubject)) {
      throw new DeviceBindingException(DeviceBindingException.Reason.USER_MISMATCH);
    }
    if (proofJkt == null || d.registeredJkts().stream().noneMatch(k -> DPoPProofValidator.constantTimeEquals(k, proofJkt))) {
      throw new DeviceBindingException(DeviceBindingException.Reason.KEY_NOT_REGISTERED);
    }
    if (presentedX5t != null) {
      String registered = d.certificateX5t().orElse(null);
      if (registered == null || !DPoPProofValidator.constantTimeEquals(registered, presentedX5t)) {
        throw new DeviceBindingException(DeviceBindingException.Reason.CERTIFICATE_MISMATCH);
      }
    }
    return d;
  }
}

// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only
package dev.possessio.passkey;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.time.Duration;
import java.util.EnumSet;
import java.util.Set;
import org.junit.jupiter.api.Test;

class BindingTest {
  static final String A = "0ZcOCORZNYy-DWpqq30jZyJGHTN0d2HglBV3uiguA4I";
  static final String B = "NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs";

  @Test
  void codigoResgatadoComProofDaMesmaChave() {
    assertDoesNotThrow(() -> CodeRedemption.check(A, A));
  }

  @Test
  void codigoPedidoComARecusadoComProofDeB() { // critério de aceite 1 (BK-W2)
    var e = assertThrows(PasskeyException.class, () -> CodeRedemption.check(A, B));
    assertEquals(PasskeyException.Reason.KEY_MISMATCH, e.reason());
  }

  @Test
  void codigoSemProofRecusado() {
    var e = assertThrows(PasskeyException.class, () -> CodeRedemption.check(A, null));
    assertEquals(PasskeyException.Reason.PROOF_REQUIRED, e.reason());
  }

  @Test
  void pedidoSemDpopJktNaoServeParaPasskey() { // BK-W1: sem dpop_jkt não há o que amarrar
    var e = assertThrows(PasskeyException.class, () -> CodeRedemption.check(null, A));
    assertEquals(PasskeyException.Reason.NOT_BOUND, e.reason());
    assertThrows(PasskeyException.class, () -> CodeRedemption.check("curto", "curto"));
  }

  @Test
  void aparelhoNaoCadastradoSoRecebeOEscopoDeMatricula() { // critério de aceite 2 (BK-W3)
    assertEquals(Set.of("enroll"), LoginScope.afterPasskeyLogin(false, Set.of("openid", "accounts", "transfers"), "enroll"));
    assertEquals(Set.of("enroll"), LoginScope.afterPasskeyLogin(false, Set.of(), "enroll"));
  }

  @Test
  void aparelhoCadastradoRecebeOPedidoSemOEscopoDeMatricula() {
    assertEquals(Set.of("openid", "accounts"), LoginScope.afterPasskeyLogin(true, Set.of("openid", "accounts"), "enroll"));
    assertEquals(Set.of("openid"), LoginScope.afterPasskeyLogin(true, Set.of("openid", "enroll"), "enroll"));
  }

  @Test
  void cadastrarPasskeyExigeAparelhoCadastradoEStepUp() throws Exception { // BK-W5
    var notice = PasskeyRegistration.approve("user-1", "device-1", true, StepUpChallenges.Outcome.OK);
    assertEquals("user-1", notice.subject());
    assertEquals("device-1", notice.originDeviceId());
    assertEquals(PasskeyException.Reason.DEVICE_NOT_REGISTERED, assertThrows(PasskeyException.class,
        () -> PasskeyRegistration.approve("user-1", "device-1", false, StepUpChallenges.Outcome.OK)).reason());
    for (var o : EnumSet.complementOf(EnumSet.of(StepUpChallenges.Outcome.OK))) {
      assertEquals(PasskeyException.Reason.STEP_UP_REQUIRED, assertThrows(PasskeyException.class,
          () -> PasskeyRegistration.approve("user-1", "device-1", true, o)).reason(), o.name());
    }
  }

  @Test
  void flagsDoAutenticadorLidasDosDadosDoAutenticador() {
    byte[] data = new byte[37];
    data[32] = (byte) (0x01 | 0x04 | 0x08 | 0x10);
    var f = AuthenticatorFlags.fromAuthenticatorData(data);
    assertTrue(f.userPresent() && f.userVerified() && f.backupEligible() && f.backupState());
    data[32] = 0x01;
    f = AuthenticatorFlags.fromAuthenticatorData(data);
    assertTrue(f.userPresent());
    assertFalse(f.userVerified() || f.backupEligible() || f.backupState());
    assertThrows(IllegalArgumentException.class, () -> AuthenticatorFlags.fromAuthenticatorData(new byte[36]));
  }

  @Test
  void metadadosSaoSinalDeRiscoENuncaRecusaSozinhos() { // BK-W6
    var synced = RiskSignals.of(new AuthenticatorFlags(true, true, true, true), "00000000-0000-0000-0000-000000000000",
        Duration.ofDays(2), false);
    assertTrue(synced.flagsConsistent());
    assertEquals(Boolean.TRUE, synced.toMap().get("backup_state"));
    assertEquals(Boolean.FALSE, synced.toMap().get("attested"));
    assertEquals(172800L, synced.toMap().get("credential_age_s"));
    // BS sem BE contraria o WebAuthn L3: é sinal, não recusa
    var odd = RiskSignals.of(new AuthenticatorFlags(true, true, false, true), null, Duration.ZERO, false);
    assertFalse(odd.flagsConsistent());
    assertEquals(Boolean.FALSE, odd.toMap().get("flags_consistent"));
  }

  @Test
  void revogarAparelhoNaoRemovePasskeyENemOContrario() { // BK-W7
    var device = Lifecycle.effectsOf(Lifecycle.Event.DEVICE_REVOKED);
    var passkey = Lifecycle.effectsOf(Lifecycle.Event.PASSKEY_REMOVED);
    assertFalse(device.contains(Lifecycle.Effect.REMOVE_PASSKEYS));
    assertFalse(passkey.contains(Lifecycle.Effect.REVOKE_DEVICE));
    assertFalse(passkey.contains(Lifecycle.Effect.END_DEVICE_SESSIONS));
    assertTrue(device.contains(Lifecycle.Effect.REVOKE_DEVICE));
    assertTrue(passkey.contains(Lifecycle.Effect.REMOVE_PASSKEY));
  }
}

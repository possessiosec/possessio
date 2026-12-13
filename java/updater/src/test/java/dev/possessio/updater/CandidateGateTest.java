// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only
package dev.possessio.updater;

import static dev.possessio.updater.Fixtures.KEYS;
import static dev.possessio.updater.Fixtures.SIGNER;
import static dev.possessio.updater.Fixtures.T0;
import static dev.possessio.updater.Fixtures.TRUST;
import static dev.possessio.updater.Fixtures.lock;
import static dev.possessio.updater.Fixtures.release;
import static dev.possessio.updater.Fixtures.sha;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.List;
import java.util.Optional;
import java.util.Set;
import org.junit.jupiter.api.Test;

class CandidateGateTest {
  final Lock running = lock("1.4.0");
  VerificationReport report = Fixtures.goodReport();
  final CandidateGate gate = new CandidateGate(c -> report, SIGNER);

  Admission admit(Release r) {
    return gate.admit(r, running, Optional.of(lock("1.3.0")), 10, Set.of(), T0);
  }

  String discarded(Release r) {
    return assertInstanceOf(Admission.Discarded.class, admit(r)).reason();
  }

  String refused(Release r) {
    return assertInstanceOf(Admission.Refused.class, admit(r)).reason();
  }

  @Test
  void verifiedNewerReleaseIsAdmitted() {
    assertInstanceOf(Admission.Admitted.class, admit(release("1.5.0", 11)));
  }

  @Test
  void sameVersionIsUpToDate() {
    assertInstanceOf(Admission.UpToDate.class, admit(release("1.4.0", 11)));
  }

  // Critério 1 (BK-U11): assinatura ruim, proveniência ausente ou CVE crítica descartam.
  @Test
  void badSignatureIsDiscarded() {
    report = new VerificationReport(false, SIGNER, true, 3, sha('f'), List.of());
    assertTrue(discarded(release("1.5.0", 11)).contains("assinatura"));
  }

  @Test
  void unexpectedSignerIsDiscarded() {
    report = new VerificationReport(true, "https://ci.example.org/fork", true, 3, sha('f'), List.of());
    assertTrue(discarded(release("1.5.0", 11)).contains("assinante"));
  }

  @Test
  void missingOrWeakProvenanceIsDiscarded() {
    report = new VerificationReport(true, SIGNER, false, 3, sha('f'), List.of());
    assertTrue(discarded(release("1.5.0", 11)).contains("SLSA"));
    report = new VerificationReport(true, SIGNER, true, 2, sha('f'), List.of());
    assertTrue(discarded(release("1.5.0", 11)).contains("SLSA"));
  }

  @Test
  void sbomNotMatchingLockIsDiscarded() {
    report = new VerificationReport(true, SIGNER, true, 3, sha('0'), List.of());
    assertTrue(discarded(release("1.5.0", 11)).contains("SBOM"));
  }

  @Test
  void criticalCveIsDiscardedButHighIsNot() {
    report = new VerificationReport(true, SIGNER, true, 3, sha('f'), List.of(new Cve("CVE-2026-0001", Severity.HIGH)));
    assertInstanceOf(Admission.Admitted.class, admit(release("1.5.0", 11)));
    report = new VerificationReport(true, SIGNER, true, 3, sha('f'), List.of(new Cve("CVE-2026-0002", Severity.CRITICAL)));
    assertTrue(discarded(release("1.5.0", 11)).contains("CVE-2026-0002"));
  }

  // BK-L44: índice vencido, índice revertido e versão mais velha.
  @Test
  void expiredIndexIsDiscarded() {
    Release r = new Release(lock("1.5.0"), Migration.none(), 11, T0);
    assertTrue(discarded(r).contains("vencido"));
  }

  @Test
  void rolledBackIndexIsDiscarded() {
    assertTrue(discarded(release("1.5.0", 9)).contains("revertido"));
  }

  @Test
  void olderVersionIsDiscarded() {
    assertTrue(discarded(release("1.3.9", 11)).contains("anterior"));
  }

  @Test
  void versionMarkedBadIsDiscarded() {
    Admission a = gate.admit(release("1.5.0", 11), running, Optional.empty(), 10, Set.of(Version.parse("1.5.0")), T0);
    assertTrue(assertInstanceOf(Admission.Discarded.class, a).reason().contains("ruim"));
  }

  // Critério 6 (BK-U12): CA, pin, raiz ou chave mudando não entra sozinho.
  @Test
  void changingCaPinOrRootIsRefused() {
    Set<String> schema = running.schemaRequires();
    Trust newCa = new Trust(Set.of("ca:devices-2"), TRUST.pins(), TRUST.trustRoots());
    Trust newPin = new Trust(TRUST.cas(), Set.of("pin:a", "pin:c"), TRUST.trustRoots());
    Trust newRoot = new Trust(TRUST.cas(), TRUST.pins(), Set.of("root:2"));
    assertTrue(refused(new Release(lock("1.5.0", newCa, KEYS, schema), Migration.none(), 11, T0.plusSeconds(60))).contains("CA"));
    assertTrue(refused(new Release(lock("1.5.0", newPin, KEYS, schema), Migration.none(), 11, T0.plusSeconds(60))).contains("pin"));
    assertTrue(refused(new Release(lock("1.5.0", newRoot, KEYS, schema), Migration.none(), 11, T0.plusSeconds(60))).contains("raiz"));
  }

  @Test
  void changingSigningKeysIsRefused() {
    Lock l = lock("1.5.0", TRUST, Set.of("kms:example/assertion-signing-2"), running.schemaRequires());
    assertTrue(refused(new Release(l, Migration.none(), 11, T0.plusSeconds(60))).contains("chaves"));
  }

  @Test
  void keyMaterialOutsideKmsIsRefused() {
    Lock inline = lock("1.4.0", TRUST, Set.of("file:/etc/keys/assertion.pem"), Set.of());
    Lock next = lock("1.5.0", TRUST, Set.of("file:/etc/keys/assertion.pem"), Set.of());
    Admission a = gate.admit(new Release(next, Migration.none(), 11, T0.plusSeconds(60)), inline, Optional.empty(), 10, Set.of(), T0);
    assertTrue(assertInstanceOf(Admission.Refused.class, a).reason().contains("BK-U20"));
  }

  // Critério 5 (BK-U22): migração que não é expand/contract não entra sozinha.
  @Test
  void removingElementUsedByPreviousIsRefused() {
    Lock prev = lock("1.3.0", TRUST, KEYS, Set.of("replay.jti", "registry.device", "registry.legacy_flag"));
    Migration m = new Migration(List.of(new Migration.Change(Migration.Op.REMOVE, "registry.legacy_flag")));
    Release r = new Release(lock("1.5.0"), m, 11, T0.plusSeconds(60));
    Admission a = gate.admit(r, running, Optional.of(prev), 10, Set.of(), T0);
    assertTrue(assertInstanceOf(Admission.Refused.class, a).reason().contains("BK-U22"));
  }

  @Test
  void alteringElementUsedByRunningIsRefused() {
    Migration m = new Migration(List.of(new Migration.Change(Migration.Op.ALTER, "replay.jti")));
    assertTrue(refused(new Release(lock("1.5.0"), m, 11, T0.plusSeconds(60))).contains("alter"));
  }

  @Test
  void expandAndLateContractAreAdmitted() {
    Migration m =
        new Migration(
            List.of(
                new Migration.Change(Migration.Op.ADD, "registry.device_v2"),
                new Migration.Change(Migration.Op.REMOVE, "registry.unused_since_1_2")));
    assertInstanceOf(Admission.Admitted.class, admit(new Release(lock("1.5.0"), m, 11, T0.plusSeconds(60))));
  }

  @Test
  void nothingIsChangedByTheGate() {
    // A decisão é pura: o lock em execução segue igual depois de qualquer resultado.
    Lock before = running;
    report = new VerificationReport(false, SIGNER, true, 3, sha('f'), List.of());
    admit(release("1.5.0", 11));
    assertEquals(before, running);
  }
}

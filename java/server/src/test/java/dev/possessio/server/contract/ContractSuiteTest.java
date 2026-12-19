// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only
package dev.possessio.server.contract;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import dev.possessio.server.DeviceRecord;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;

class ContractSuiteTest {
  static String cases() throws Exception {
    return Files.readString(Path.of(System.getProperty("possessio.contract")));
  }

  @Test
  void possessioPassesItsOwnContract() throws Exception {
    ContractSuite.Report report = ContractSuite.run(cases(), new PossessioAdapter());
    assertEquals(List.of(), report.failures());
    assertEquals(72, report.cases()); // 4 casos de OWS e controle em volta do proof; 10 de ES384 e da lista de algs (S-0064)
  }

  /** Teste do teste: um validador que aceita tudo precisa reprovar. */
  @Test
  void laxImplementationFails() throws Exception {
    Adapter lax = new Adapter() {
      public ValidatorSession newValidator(ValidatorConfig c) { return r -> Outcome.accepted(null); }
      public Outcome binding(Map<String, Object> cnf, String scheme, String proofJkt, String x5t) { return Outcome.accepted("BEARER"); }
      public Outcome device(DeviceRecord d, String sub, String jkt, String x5t) { return Outcome.accepted(d == null ? null : d.deviceId()); }
    };
    ContractSuite.Report report = ContractSuite.run(cases(), lax);
    assertTrue(report.failures().size() > 30, "esperava muitas falhas, veio " + report.failures().size());
    assertTrue(report.failures().stream().anyMatch(f -> f.startsWith("replay")));
    assertTrue(report.failures().stream().anyMatch(f -> f.startsWith("jkt-as-bearer")));
  }

  @Test
  void wrongReasonIsAFailure() throws Exception {
    Adapter wrongReason = new PossessioAdapter() {
      @Override
      public ValidatorSession newValidator(ValidatorConfig c) {
        ValidatorSession real = super.newValidator(c);
        return r -> {
          Outcome o = real.validate(r);
          return o.ok() || !"HTU".equals(o.reason()) ? o : Outcome.rejected("SIGNATURE");
        };
      }
    };
    List<String> f = ContractSuite.run(cases(), wrongReason).failures();
    // Todo caso que espera HTU vira divergência, e só eles.
    assertTrue(f.size() >= 2, f.toString());
    assertTrue(f.stream().allMatch(s -> s.startsWith("htu")), f.toString());
  }
}

// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only
package dev.possessio.cli;

import dev.possessio.cli.sync.Decision;
import dev.possessio.cli.sync.Floor;
import dev.possessio.cli.sync.State;
import dev.possessio.cli.sync.Verifier;
import dev.possessio.server.Json;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;

/**
 * Checagens do sync do plano de controle no {@code doctor} (control-plane-sync §5, §6): raiz fixada no
 * piso local, bundle que o gate aceitaria, idade do bundle e {@code nextUpdate} próximo. Lê a seção
 * {@code sync} de possessio.yaml ({@code bundle}, {@code floor}, {@code org}); sem ela, pula.
 */
final class SyncChecks {
  private SyncChecks() {}

  static String ago(Duration d) {
    long h = d.toHours();
    return h >= 48 ? d.toDays() + " d" : h >= 1 ? h + " h" : Math.max(0, d.toMinutes()) + " min";
  }

  static List<DoctorChecks.Result> run(DoctorChecks.Ctx c) {
    Map<String, Object> s = c.config().section("sync");
    if (s.isEmpty()) return List.of(DoctorChecks.skip("sync.bundle", "BK-R12", "no sync section in possessio.yaml"));
    List<DoctorChecks.Result> out = new ArrayList<>();
    String org = Config.str(s, "org").orElse("");
    Floor floor;
    try {
      Path fp = c.file(Config.str(s, "floor").orElse("possessio-sync-floor.json"));
      floor = Floor.fromJson(Json.parseObject(Files.readString(fp, StandardCharsets.UTF_8)), org);
      out.add(DoctorChecks.pass("sync.floor", "BK-R14", floor.rootCount() + " pinned root(s), " + floor.secondSignerCount()
          + " local second signer(s), grace cap " + floor.maxGrace().toDays() + " d, org " + org));
    } catch (IOException | RuntimeException e) {
      out.add(DoctorChecks.fail("sync.floor", "BK-R14", "local floor unusable (pinned root, second signers, org): " + e.getMessage()));
      out.add(DoctorChecks.skip("sync.bundle", "BK-R12", "no usable floor"));
      return out;
    }
    Path bp = c.file(Config.str(s, "bundle").orElse("bundle.json"));
    // Âncora do reinício (go/cpsync, anchor.json no mesmo diretório do bundle gravado): o último bundle aplicado com as
    // duas assinaturas. Conferida contra a configuração local com a regra de hoje; se passa e tem assinatura local, é a
    // referência contra a qual o bundle gravado é conferido. Sem âncora válida, a referência é a configuração local.
    Path ap = bp.resolveSibling("anchor.json");
    Decision anchor = null;
    State st;
    try {
      Path gp = c.file(Config.str(c.config().section("gate"), "config").orElse("possessio-gate.json"));
      st = Files.exists(gp) ? State.baseline(Files.readString(gp, StandardCharsets.UTF_8)) : State.baseline("{\"routes\":[]}");
      if (!ap.equals(bp) && Files.exists(ap)) {
        Decision a = Verifier.reload(Files.readString(ap, StandardCharsets.UTF_8).strip(), st, floor, c.now());
        if (a.kind().equals(Decision.APPLY) && hasLocal(a.bundle())) {
          anchor = a;
          st = a.bundle().state();
        } else {
          out.add(DoctorChecks.warn("sync.anchor", "BK-R12", ap.getFileName() + " is not a usable restart anchor ("
              + (a.accepted() ? "no local signature" : a.reason()) + "); the gate checks the stored bundle against its local configuration"));
        }
      }
    } catch (IOException | RuntimeException e) {
      out.add(DoctorChecks.fail("sync.bundle", "BK-R12", "local configuration or " + ap.getFileName() + " unreadable: " + e.getMessage()));
      return out;
    }
    if (!Files.exists(bp)) {
      if (anchor != null) {
        // houve bundle (a âncora prova): o estado se perdeu, e isso não é "nunca houve bundle"
        Verifier.Bundle k = anchor.bundle();
        out.add(DoctorChecks.fail("sync.bundle", "BK-R12", bp.getFileName() + " is missing but " + ap.getFileName() + " holds v" + k.version()
            + " (store.MISSING): the gate does not fall back to its local configuration; it holds on v" + k.version() + " ("
            + k.revoked().size() + " revocation(s)" + (k.paranoia() ? ", paranoia posture" : "") + ") and enforce routes refuse as with"
            + " a stale policy until the control plane sends a bundle that passes against it"));
        return out;
      }
      out.add(DoctorChecks.warn("sync.bundle", "BK-R13", bp.getFileName() + " not found; the gate runs on its local configuration"
          + " (unless its change log has entries, then it holds as store.MISSING)"));
      return out;
    }
    try {
      // O gate confere o bundle gravado no reinício (cpsync.NewRunner) com a regra de hoje, contra a âncora quando há. Recusado,
      // não vale e o gate não volta à configuração local: guarda só as revogações e a postura paranoia, e as rotas em enforce recusam.
      String raw = Files.readString(bp, StandardCharsets.UTF_8).strip();
      Decision d = Verifier.reload(raw, st, floor, c.now());
      if (d.kind().equals(Decision.UNCHANGED) && anchor != null) d = anchor; // o gravado é a própria âncora
      if (!d.kind().equals(Decision.APPLY)) {
        Verifier.Bundle kept = Verifier.salvage(raw, floor, c.now());
        String held = kept == null ? "nothing is kept from it"
            : "kept from v" + kept.version() + ": " + kept.revoked().size() + " revocation(s)" + (kept.paranoia() ? ", paranoia posture" : "");
        String reason = d.reason().isEmpty() ? "bundle.UNCHANGED" : d.reason();
        out.add(DoctorChecks.fail("sync.bundle", "BK-R12", "the gate refuses " + bp.getFileName() + " on restart (" + reason
            + (anchor != null ? ", checked against anchor v" + anchor.bundle().version() : "")
            + ") and does not fall back to its local configuration; " + held + "; enforce routes refuse as with a stale policy"
            + " until the control plane sends a bundle that passes" + (reason.equals("floor.SECOND_SIGNATURE")
                ? " (or re-sign this one with a local signer)" : "")));
        return out;
      }
      Verifier.Bundle b = d.bundle();
      Duration age = Duration.between(b.issued(), c.now());
      Duration left = Duration.between(c.now(), b.deadline());
      Duration window = Duration.between(b.issued(), b.deadline());
      String what = "v" + b.version() + ", issued " + ago(age) + " ago, " + b.signers().size() + " signature(s)";
      if (left.isNegative() || left.isZero()) {
        out.add(DoctorChecks.fail("sync.bundle", "BK-R13", what + "; expired " + ago(left.negated()) + " ago: enforce routes refuse until a new bundle arrives"));
      } else if (left.compareTo(Duration.ofHours(24)) < 0 || left.multipliedBy(4).compareTo(window) < 0) {
        out.add(DoctorChecks.warn("sync.bundle", "BK-R13", what + "; nextUpdate in " + ago(left) + ": check the control plane"));
      } else {
        out.add(DoctorChecks.pass("sync.bundle", "BK-R13", what + "; nextUpdate in " + ago(left)));
      }
    } catch (IOException | RuntimeException e) {
      out.add(DoctorChecks.fail("sync.bundle", "BK-R12", bp.getFileName() + " unreadable: " + e.getMessage()));
    }
    return out;
  }

  private static boolean hasLocal(Verifier.Bundle b) {
    return b != null && b.signers().stream().anyMatch(x -> x.role().equals("local"));
  }
}

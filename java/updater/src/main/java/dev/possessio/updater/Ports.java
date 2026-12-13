// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only
package dev.possessio.updater;

import java.time.Instant;
import java.util.List;
import java.util.Optional;

/**
 * Portas do updater. O núcleo decide; quem executa (Argo Rollouts, Flagger, pesos do Envoy,
 * cosign, SIEM) fica atrás destas interfaces.
 */
public final class Ports {
  private Ports() {}

  /** Canal assinado ou espelho interno; só leitura (BK-U10, BK-U51). */
  public interface Channel {
    Optional<Release> latestStable();
  }

  /** Verificação cosign, SLSA, SBOM e SCA de um componente (BK-U11, BK-L41). */
  public interface ReleaseVerifier {
    VerificationReport verify(Component component);
  }

  /** Qual das pilhas, azul (atual) ou verde (candidata). */
  public enum Stack {
    BLUE,
    GREEN
  }

  /** Controle da pilha verde e do peso de tráfego (BK-U20, BK-U30, BK-U40). */
  public interface Rollout {
    void deployGreen(Lock lock);

    void setGreenWeight(int percent);

    /** Verde vira a pilha ativa; a azul é parada e mantida. */
    void promote();

    /** Tira todo o tráfego do verde e para a pilha verde. */
    void discardGreen();

    /** Volta para uma pilha boa mantida, com 100 % do tráfego. */
    void rollbackTo(Lock target);
  }

  public record CheckResult(boolean ok, String detail) {
    public static CheckResult pass() {
      return new CheckResult(true, "ok");
    }

    public static CheckResult fail(String detail) {
      return new CheckResult(false, detail);
    }
  }

  /** Checagens antes de qualquer tráfego (BK-U21). */
  public interface PreTrafficChecks {
    CheckResult contract(Lock green);

    CheckResult doctorProbe(Lock green);

    CheckResult syntheticDeviceSmoke(Lock green);
  }

  /** Métricas de gate e proxy pelo caminho autenticado (BK-U31, BK-U32). */
  public interface Metrics {
    List<MetricWindow> window(Stack stack, Instant from, Instant to);
  }

  /** Aprovação humana do freio, quando ligado (BK-U33). */
  public interface Approvals {
    boolean approved(String environment, Version candidate, int percent);
  }

  /** Abertura de incidente (BK-U43). */
  public interface Incidents {
    void open(Incident incident);
  }

  /** Trilha de auditoria exportada ao SIEM (BK-U44). */
  public interface Audit {
    void record(AuditEvent event);
  }

  /**
   * Canal de regras de patch virtual: o mesmo canal assinado ou espelho do release, só leitura e só
   * puxado, nunca empurrado de fora (BK-EX52, BK-U51). Devolve os envelopes como chegaram; quem
   * verifica é {@link VirtualPatchAdmission}.
   */
  public interface RulePatchChannel {
    List<byte[]> fetchPatches();
  }

  /** Entrega ao WAF: grava o pacote e o modo, ou retira o patch (BK-EX53, BK-EX58, BK-EX59). */
  public interface RulePatchSink {
    void apply(String patchId, byte[] signedPackage, VirtualPatch.Mode mode);

    void withdraw(String patchId, String reason);
  }

  /**
   * Contagens do patch em monitor, pelo caminho autenticado (BK-U32): pedidos que o gate permitiu e,
   * entre eles, os que o patch teria bloqueado (falsos positivos).
   */
  public record PatchWindow(long gateAllowed, long falsePositives) {
    public PatchWindow {
      if (gateAllowed < 0 || falsePositives < 0 || falsePositives > gateAllowed)
        throw new IllegalArgumentException("contagens inválidas");
    }
  }

  public interface PatchMetrics {
    PatchWindow window(String patchId, Instant from, Instant to);
  }

  /** Chamada a um humano quando o updater não pode decidir sozinho (BK-U42). */
  public interface Pager {
    void page(String environment, String reason);
  }

  /**
   * Resultado da verificação de um bundle do sync do plano de controle (control-plane-sync §5),
   * contra o piso e o estado dos gates. {@code changesTrust}: CA de aparelho ou JWKS diferentes.
   */
  public record BundleVerdict(
      boolean accepted, String reason, long version, String digest, boolean loosening, boolean changesTrust) {
    public BundleVerdict {
      reason = reason == null ? "" : reason;
      digest = digest == null ? "" : digest;
    }
  }

  /** Verificação do bundle (por exemplo, {@code possessio sync verify}). */
  public interface BundleVerifier {
    BundleVerdict verify(String envelope);
  }

  /**
   * Publicação do bundle no endpoint que os gates puxam (BK-R10): {@code percent} é a fração dos gates
   * (por coorte de identidade) que passa a receber esta versão. Os gates puxam; nada empurra para eles.
   */
  public interface BundlePublisher {
    void publish(String envelope, long version, int percent);

    /** Para de estender a versão a novos gates; quem já aplicou fica nela (anti-rollback, BK-R12). */
    void hold(long version);
  }
}

# S-0011 · Hardening de deployment por padrão; runtime shielding opcional

[English](S-0011-deployment-hardening.md) · **Português (Brasil)**

- Status: **aceito** pelo mantenedor em 2026-11-27 · proposto em 2026-11-27
- Contexto: os serviços da suíte são tier-0 (chaves de assertion, escritas no registry, emissão de certificados). O lab executa imagens por tags móveis, como root, com filesystems graváveis. Novos projetos de runtime shielding (Shirudo, eBPF sobre Tetragon) prometem bloquear exploits até que um patch chegue, mas são novos e exigem agentes privilegiados.
- Decisão: aplicar hardening por padrão, e não apenas por documentação, com estas escolhas (todas na variante A, a mais segura que continua prática):
  1. Imagens em bases Chainguard ou Wolfi, sem shell nem gerenciador de pacotes (BK-H10).
  2. Non-root, filesystem raiz somente leitura, sem capabilities, seccomp `RuntimeDefault`, AppArmor ou SELinux (BK-H11).
  3. Hosts imutáveis (Bottlerocket, Flatcar, Talos); RHEL ou Ubuntu em CIS Level 2 como alternativa suportada (BK-H30).
  4. Assinaturas cosign keyless, SBOM, provenance SLSA Build Level 3, admission que bloqueia imagens não assinadas (Kyverno ou policy-controller) (BK-H20..H23).
  5. Chaves da CA e do gate em HSM ou KMS; demais segredos vindos do External Secrets ou do Vault, de vida curta, nunca em variáveis de ambiente nem em imagens (BK-H40, BK-H41).
  6. Detecção em runtime com Tetragon; Falco aceito onde já estiver em uso (BK-H31).
  7. Runtime shielding como o Shirudo, como integração futura opcional, detectada pelo `doctor` (BK-H33).
  8. mTLS em todo hop interno (SPIFFE/SPIRE ou a CA da infraestrutura), network policy default-deny com egress mínimo (BK-H50, BK-H51).
  O wizard instala as últimas versões estáveis, verificadas e fixadas em um lockfile ([cli.md §4](../cli.pt-BR.md)).
- Alternativas rejeitadas: uma distribuição endurecida dedicada à suíte (mais manutenção, não se encaixa em plataformas gerenciadas e não resolve a proveniência das imagens); tornar o Shirudo obrigatório (imaturo, agente privilegiado em cada nó, exclui serviços gerenciados); orientação de hardening apenas na documentação (o que vale é o padrão entregue).
- Alterado pela S-0053: na máquina da borda e do gate a base protegida é obrigatória (Shirudo completa, Tetragon provisória); o item 7 e a alternativa rejeitada "Shirudo obrigatório" deixam de valer ali.
- Alterado pela S-0012 (2026-11-27): atualizações verificadas podem ser aplicadas automaticamente por meio do rollout controlado da S-0012, e não apenas à mão.
- Implementado em 2026-11-29: referência em `deploy/hardening/`, `go/keys`, mTLS do gate e `possessio doctor`; status de cada BK-H em [hardening.pt-BR.md §5](../hardening.pt-BR.md#5-status-da-implementação-2026-11-29).
- Consequências: imagens e charts passam a fazer parte da superfície de segurança e do pipeline de release desde o M1; operadores em plataformas gerenciadas têm as mesmas garantias, exceto agentes de runtime; o lab passa a usar digests.

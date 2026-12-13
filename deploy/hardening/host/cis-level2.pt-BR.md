<!-- Copyright 2026 Under Protection · SPDX-License-Identifier: AGPL-3.0-only -->
# Alternativa de host: RHEL ou Ubuntu em CIS Nível 2 (BK-H30)

[English](cis-level2.md) · **Português (Brasil)**

Quando a plataforma não puder rodar Bottlerocket, Flatcar ou Talos, a alternativa suportada é RHEL 9 ou Ubuntu 24.04
endurecido no CIS Benchmark **Level 2 – Server**. É uma lista para o operador; a suíte não executa nada daqui. Aplique
com a ferramenta do fornecedor e guarde o relatório da varredura junto com as evidências do release:

- RHEL 9: `oscap xccdf eval --profile xccdf_org.ssgproject.content_profile_cis --results cis.xml /usr/share/xml/scap/ssg/content/ssg-rhel9-ds.xml`
- Ubuntu 24.04 (Ubuntu Pro): `usg audit cis_level2_server`, depois `usg fix cis_level2_server`

| # | Controle | Por que importa para a suíte |
|---|---|---|
| 1 | Partições separadas para `/tmp`, `/var`, `/var/log`, `/var/log/audit`, `/home` com `nodev,nosuid` (e `noexec` em `/tmp`) | Nada executa de caminho gravável, a mesma ideia do tmpfs dos contêineres |
| 2 | Sistemas de arquivos e protocolos sem uso desligados (cramfs, squashfs, udf, usb-storage, dccp, sctp, rds, tipc, algif_aead) | Menos superfície do kernel nos nós tier-0 |
| 3 | Secure boot ligado, senha no bootloader, kernel em `lockdown=integrity` | Kernel e bootloader não são trocados por um shell root |
| 4 | SELinux em enforcing (RHEL) ou AppArmor em enforce (Ubuntu), com todos os perfis carregados | O perfil do BK-H11 (`apparmor/possessio-default`) precisa do LSM ligado |
| 5 | `auditd` ligado com regras imutáveis (`-e 2`), auditoria de `execve`, carga de módulo, mudança de hora e de identidade | Rastro do lado do host para os alertas de runtime do BK-H31 |
| 6 | SSH: sem login de root, sem senha, só chave a partir do bastião, `MaxAuthTries 3`, tempo ocioso | Acesso ao host contorna todo controle de contêiner |
| 7 | Sem compiladores, sem cache de pacotes, pacotes mínimos; atualizações de segurança automáticas | Menos ferramentas para quem chegar ao host |
| 8 | sysctl: `kernel.kptr_restrict=2`, `kernel.dmesg_restrict=1`, `kernel.unprivileged_bpf_disabled=1`, `kernel.yama.ptrace_scope=2`, `user.max_user_namespaces` limitado, redirects desligados | Bloqueia primitivas comuns de fuga de contêiner e abuso de eBPF |
| 9 | Sincronização de hora com NTP autenticado (chrony com NTS) | Validade de token, DPoP e certificado depende do relógio |
| 10 | Runtime de contêiner: rootless ou userns-remap, `no-new-privileges` por padrão, live-restore, sem socket TCP do daemon | Os mesmos padrões do BK-H11 do lado do host |
| 11 | Firewall local nega entrada por padrão; só portas do kubelet e do runtime a partir do control plane | Casa com o BK-H51 no nível do nó |
| 12 | Integridade de arquivos (AIDE) em `/etc`, `/usr/bin`, `/usr/sbin`, diária | Detecta adulteração do host entre imagens |

Registre desvios (controle, motivo, controle compensatório, responsável, validade) no registro de riscos da implantação.

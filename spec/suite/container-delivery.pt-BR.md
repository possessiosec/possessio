# Entrega em contêiner da pilha de proteção

[English](container-delivery.md) · **Português (Brasil)**

> Rascunho 0.2.0 · 2026-11-29 · implementação de referência em [`deploy/container/`](../../deploy/container/README.pt-BR.md) (situação no §7). Decisão: [S-0040](adr/S-0040-container-delivery.pt-BR.md). Apoia-se em [hardening.pt-BR.md](hardening.pt-BR.md) (S-0011) e [edge-exploit-hardening.pt-BR.md](edge-exploit-hardening.pt-BR.md) (S-0028). Em caso de divergência, o inglês prevalece.

## 1. Por quê

A pilha de proteção (proxy de borda, WAF, gate, provedor de identidade, Redis, PostgreSQL) roda numa máquina própria na frente do servidor web, como proxy reverso. No servidor legado só entram o `possessio-sensor` e, opcional, o fence; esses já saem como pacotes autocontidos para toda CPU e distribuição (S-0026). A pilha sai como imagens de contêiner assinadas e um instalador que lê o host e o prepara. Appliance virtual (`.ova`) e pacote nativo da pilha ficam fora por enquanto.

O hardening do S-0011 só protege quando o host consegue aplicá-lo: perfil AppArmor num host sem AppArmor, rótulo SELinux num host em permissive ou perfil sob um runtime rootless que o ignora parecem aplicados e não protegem nada. E um contêiner só é tão seguro quanto o kernel e os pacotes embaixo dele. Por isso o instalador faz três coisas, nesta ordem: atualiza o sistema operacional, endurece o sistema e só então instala a pilha, recusando sempre que o host não consegue aplicar o que a pilha precisa.

## 2. Escopo

| Dentro | Fora |
|---|---|
| Imagens da suíte para `linux/amd64` e `linux/arm64`; imagens de terceiros fixadas por digest para as duas | `.ova`, pacote nativo da pilha, hosts 32 bits e `armv7` (o sensor cobre) |
| `host-prepare.sh`: todas as atualizações pendentes, reinício quando preciso e uma linha de base de hardening do SO, só na máquina da proteção | Atualizar ou alterar o servidor legado: lá o sensor só relata o que está pendente (S-0040, variante A) |
| `install.sh`: detecção de distribuição, CPU, runtime de contêiner, Compose, LSM, seccomp, cgroups, eBPF, Tetragon, Falco e Shirudo; preparo do host | Instalar Docker, Podman, kernel ou o próprio LSM |
| Perfil Compose de produção do S-0011, com o LSM escolhido pelo instalador | Kubernetes (já em `deploy/hardening/k8s`) |
| Pacote de release com checksums, assinado na release | Emissão de segredos e certificados (Vault Agent, SPIRE, step-ca, como no S-0011) |

## 3. Requisitos (`BK-CD`)

### Imagens

| ID | Regra |
|---|---|
| BK-CD01 | Toda imagem da suíte (gate, WAF, telemetria, console, coletor, CLI, Keycloak, serviços JVM) é publicada como um índice multiplataforma com `linux/amd64` e `linux/arm64`, construído sem emulação de CPU: Go por compilação cruzada na plataforma de build, estágios JVM na plataforma de build (bytecode não tem CPU), só o `COPY` final na base da plataforma de destino. |
| BK-CD02 | Toda base e imagem de terceiro do `images.lock` é um índice multiplataforma com as duas plataformas; o `build.sh` recusa construir se não for. |
| BK-CD03 | A release grava o digest do índice de cada imagem em `release.env`; o perfil de produção só as pega dali ou do operador, nunca por tag (BK-H21). |
| BK-CD04 | Em rede isolada as imagens podem ser verificadas por uma chave pública fixada em vez de keyless (`key-offline` na política de confiança). O modo é explícito por prefixo de registry, o arquivo da chave tem de existir e nenhum log de transparência é consultado; é para sites isolados e laboratório. |

### Detecção do host (`install.sh check`)

| ID | Regra |
|---|---|
| BK-CD10 | O host tem de ser Linux. A CPU vem de `uname -m`: `x86_64` → `amd64`, `aarch64`/`arm64` → `arm64`. Qualquer outra CPU é recusada, apontando os pacotes do sensor. Emulação de CPU registrada no `binfmt_misc` (QEMU) vira aviso, porque deixa uma imagem de outra plataforma rodar sem aviso. |
| BK-CD11 | Só uma lista fechada de distribuições e versões é aceita na máquina da proteção, cada uma até o fim do suporte público do fornecedor (Ubuntu 22.04, 24.04 e 26.04 LTS; Debian 12 e 13; RHEL, Rocky, AlmaLinux e Oracle Linux 8 a 10; CentOS Stream 9 e 10; Amazon Linux 2023; openSUSE Leap 16.0; SLES 15 SP7 e 16). Qualquer outra, versão listada vencida, versão não LTS, Fedora e Alpine (sem systemd para a linha de base e sem LSM por padrão; continua plataforma do sensor) é recusada sem opção de forçar, e a mensagem diz o motivo e lista o que é aceito hoje. |
| BK-CD12 | O runtime é o Docker Engine ≥ 20.10 em modo root, com Compose v2 ≥ 2.20 (plugin do Docker ou `docker-compose` avulso). `DOCKER_HOST` só pode ser um socket `unix://` local. Runtime rootless é recusado em host AppArmor (os perfis não se aplicam) e aceito com aviso em host SELinux em enforcing. O Podman é detectado e recusado com o motivo e o que instalar (BK-CD67). Sem Docker, o `install.sh prepare` e o assistente instalam o Docker Engine e o plugin Compose do repositório oficial do Docker no Ubuntu 24.04 e no RHEL, Rocky e AlmaLinux 9 (amd64, arm64), confiando na chave do repositório só depois que a impressão digital bate com a fixada (`9DC85822…0EBFCD88` no apt, `060A61C5…621E9F35` no rpm); nenhum script baixado roda. Docker existente só é conferido, nunca atualizado nem trocado: abaixo do mínimo o instalador para e diz o que atualizar. `containerd`, `runc`, `podman` ou `docker.io` da distribuição, que o `containerd.io` do Docker substituiria, param a instalação em vez de serem removidos. `POSSESSIO_DOCKER_INSTALL=no` desliga. |
| BK-CD13 | O LSM é decidido pelo que o runtime diz que aplica (opções de segurança do `docker info` / `podman info`), confirmado pelo kernel: **apparmor** quando o runtime lista AppArmor e o kernel o tem ligado; **selinux** quando o runtime lista SELinux e `/sys/fs/selinux/enforce` vale `1`. SELinux em permissive, ou SELinux no kernel e não no runtime (Docker sem `selinux-enabled`), conta como **nenhum**. **nenhum** é recusado, salvo com `--accept-no-lsm`, gravado no `host.env` com a data. |
| BK-CD14 | O runtime tem de relatar seccomp, e o kernel ter filtros seccomp (`Seccomp:` em `/proc/self/status`); senão, recusa. |
| BK-CD15 | cgroup v2 (`/sys/fs/cgroup/cgroup.controllers`) é o esperado para os limites de memória e `pids`; v1 é aviso. |
| BK-CD16 | eBPF e Tetragon são relatados: versão do kernel, BTF (`/sys/kernel/btf/vmlinux`) e um agente Tetragon (socket, arquivo de export ou diretório de políticas). Falco só como presente ou ausente. A base protegida (Shirudo ou Tetragon) é exigida pelo S-0053 (`BK-PB*`). |
| BK-CD17 | O host tem `cosign` na versão fixada em `tools/ci/versions.env`, porque o start verifica cada imagem (BK-H22). `--install-cosign` baixa essa versão da página de release do projeto e só a instala se o SHA-256 bater com o valor fixado no instalador. |
| BK-CD18 | O instalador relata, como aviso: relógio não sincronizado, menos de 8 GiB de memória (os limites do perfil somam 7,75 GiB), porta 8443 em uso e os segredos, arquivos de configuração e certificados internos que o operador ainda precisa entregar. |
| BK-CD19 | `check` sai 0 quando nada bloqueia, 1 quando algo bloqueia, 2 em erro de uso, e `--json` imprime um objeto com cada achado (`id`, `level` = `ok`/`warn`/`block`/`info`, `detail`). |

### Preparo do host (`install.sh apply`)

| ID | Regra |
|---|---|
| BK-CD20 | `apply` roda o `check` antes e para em qualquer bloqueio, inclusive os de "Sistema operacional" (BK-CD40). É idempotente, e `--dry-run` mostra cada ação sem fazê-la. |
| BK-CD21 | Só escreve dentro de uma lista fixa: `/etc/possessio`, `/srv/possessio`, `/opt/possessio`, `/run/possessio-secrets`, `/etc/tmpfiles.d/possessio.conf`, `/etc/apparmor.d/possessio-*`, `/etc/tetragon/tetragon.tp.d/possessio-*`, `/etc/systemd/system/possessio-stack.service`, `/usr/local/bin/cosign` (só com `--install-cosign`) e contextos SELinux desses diretórios. Nunca desliga nem afrouxa um LSM, nunca muda a configuração do runtime e nunca abre porta no firewall. |
| BK-CD22 | Host AppArmor: os perfis `possessio-default`, `possessio-envoy` e `possessio-waf` vão para `/etc/apparmor.d` e são carregados em enforce (`apparmor_parser -r`); a carga é conferida em `/sys/kernel/security/apparmor/profiles`. Complain só quando o operador pede (`--apparmor-mode complain`), e o `check` passa a relatar a borda como não confinada. |
| BK-CD23 | Host SELinux: os diretórios da pilha ganham o tipo `container_file_t` como contexto persistente (`semanage fcontext` + `restorecon`; `chcon` com aviso quando falta o `semanage`), e todo serviço roda com `label=type:container_t` (separação MCS por contêiner). A borda mantém os próprios perfis seccomp. |
| BK-CD24 | Os perfis seccomp da borda são instalados com dono root, modo 0644, em `/etc/possessio/seccomp`. |
| BK-CD25 | `host.env` (modo 0644, sem segredo) grava as decisões: CPU, LSM e o valor de `security_opt` de cada zona, o comando do Compose, o socket, a política de confiança, a identidade do assinante e o aceite de `--accept-no-lsm`, se houver. O `start.sh` o lê, só chaves conhecidas e sem executá-lo, recusa valor de LSM que não seja da suíte e deixa o ambiente prevalecer. O arquivo Compose é o mesmo em todo host. |
| BK-CD26 | Os diretórios de dados nascem com o dono que a imagem espera (PostgreSQL 70:70, modo 0700); `/run/possessio-secrets` é recriado no boot pelo `tmpfiles.d`, modo 0700. Segredos e certificados ausentes são listados pelo `check`, nunca criados. |
| BK-CD27 | Políticas do Tetragon só com `--tetragon monitor` ou `--tetragon enforce` e só onde um agente foi detectado. Fora do Kubernetes filtram pelo binário do componente (sem rótulo de pod). `enforce` é recusado sem uma rodada anterior em monitor, e substitui as de monitor. |
| BK-CD28 | `--systemd` instala `possessio-stack.service`, que roda o `start.sh` (verificação antes de subir) depois do runtime e da rede, e para a pilha com `start.sh --down`. |

### Sistema operacional (`install.sh prepare`, `host-prepare.sh`)

Valem só para a máquina da proteção. No servidor legado nada é atualizado nem alterado; o sensor relata o que está pendente.

| ID | Regra |
|---|---|
| BK-CD40 | `install.sh check` (e portanto o `apply`) bloqueia enquanto houver atualização de pacote pendente, reinício pendente ou qualquer item da linha de base (BK-CD44..CD52) fora de vigor. Não saber se há atualização (cache de pacotes com mais de 24 h, repositório inacessível) também bloqueia. |
| BK-CD41 | `prepare` atualiza as listas de pacotes e aplica todas as atualizações com a ferramenta da distribuição (`apt-get dist-upgrade`, `dnf upgrade --refresh`, `zypper update`, `apk upgrade`), mantendo os arquivos de configuração que o operador alterou. |
| BK-CD42 | Há reinício pendente quando o gerenciador de pacotes diz (`/var/run/reboot-required`, `needs-restarting -r`) ou quando há um kernel instalado mais novo que o em uso. Aí `prepare` sai com código 3 e ainda não endurece; o operador reinicia e roda de novo. |
| BK-CD43 | Host sem acesso aos repositórios (site isolado com o espelho em manutenção) só é liberado com `--accept-no-updates MOTIVO`, gravado com a data em `/etc/possessio/accept-no-updates` e relatado pelo `check` como aviso, nunca em silêncio. |
| BK-CD44 | sysctl: `kernel.kptr_restrict=2`, `kernel.dmesg_restrict=1`, `kernel.unprivileged_bpf_disabled=1`, `kernel.yama.ptrace_scope=2`, `kernel.randomize_va_space=2`, filtro de caminho reverso ligado, redirecionamentos e roteamento pela origem desligados, pacotes marcianos registrados, SYN cookies ligados, links físicos e simbólicos protegidos, `fs.suid_dumpable=0`. Os valores são conferidos ao vivo, depois que o firewall aplicou os dele. |
| BK-CD45 | SSH: sem login de root, no máximo 3 tentativas, sem encaminhamento de X11 ou de agente, encaminhamento TCP só local (o `ssh -L` do operador até a console; nunca reverso), tempo de inatividade, log detalhado. A senha só é desligada quando alguma conta tem `authorized_keys`; senão continua e o `check` avisa, para o operador nunca ficar trancado do lado de fora. A configuração é validada com `sshd -t` antes de recarregar. |
| BK-CD46 | Sistemas de arquivos e protocolos sem uso não carregam: cramfs, udf, dccp, sctp, rds, tipc, usb-storage. |
| BK-CD47 | `auditd` ligado com regras para arquivos de identidade, sudoers, configuração do SSH, mudança de hora, carga de módulos do kernel, os diretórios da pilha e o socket do runtime. |
| BK-CD48 | Atualização automática de segurança ligada (`unattended-upgrades` com os timers, `dnf-automatic` com `upgrade_type = security`), sem reinício automático. |
| BK-CD49 | Um serviço de sincronização de relógio ativo (chrony ou systemd-timesyncd). |
| BK-CD50 | O LSM em enforce agora e no boot: serviço do AppArmor habilitado, ou SELinux `enforcing` em `/etc/selinux/config` e no kernel em execução. |
| BK-CD51 | Um firewall de host nega entrada por padrão e libera só a porta do SSH, a borda (8443) e as portas que o operador indicar (`ufw` ou `firewalld`). |
| BK-CD52 | Core dump de processos desligado (limites e systemd-coredump). O Docker, se presente, roda com `live-restore`, `no-new-privileges`, sem proxy em espaço de usuário e, em host SELinux, com `selinux-enabled`; um `daemon.json` que a suíte não escreveu nunca é sobrescrito, e um novo é validado com `dockerd --validate` antes de reiniciar. |

### Instalação guiada (`bootstrap.sh`, `wizard.sh`)

| ID | Regra |
|---|---|
| BK-CD60 | A instalação começa num comando de linha, nunca na console: o `bootstrap.sh` baixa o pacote por HTTPS, instala o cosign fixado (BK-CD17), confere a assinatura do pacote (keyless pela identidade do CI, ou chave fixada em rede isolada) e o `SHA256SUMS` interno, e só então extrai e chama o assistente. Nada baixado é executado antes da verificação; caminho com `..` ou absoluto no arquivo é recusado. |
| BK-CD61 | O assistente faz nove etapas numeradas, nesta ordem: host e pacote, todas as atualizações, reinício, linha de base do SO, perguntas, runtime, CA interna e configuração, verificação e subida, resumo. Reinício sai com código 3; o mesmo comando depois continua. |
| BK-CD62 | Com terminal é interativo, com cores, spinner e barras de progresso (a barra das atualizações segue o `dpkg` pelo `APT::Status-Fd`; hardening e subida contam ações e contêineres). Sem terminal, com `NO_COLOR` ou `--plain`, imprime linhas simples com hora. Tudo vai também para `/var/log/possessio-install.log` (0600). |
| BK-CD63 | Perguntas: aplicações (nome público, destino interno, caminho que o gate protege), certificado TLS público (arquivos, ou autoassinado para teste, com aviso), proteção inicial em `monitor` com dono e no máximo 30 dias, onde fica a chave de asserção do gate, e o provedor de login (interno por padrão, Keycloak opcional). As respostas ficam sem segredos em `/var/lib/possessio-install/answers.env`, que o `--answers` repete sem perguntas em outra máquina. O arquivo de respostas é lido por uma lista de chaves conhecidas e nunca executado. |
| BK-CD64 | O assistente escreve a configuração do gate (uma rota por aplicação em `monitor` com dono e prazo), a da borda (um host virtual e um destino por aplicação, dentro de marcadores do modelo de produção) e a confere com `check-edge-tls.sh`. |
| BK-CD65 | Sem PKI ou Vault da empresa, o assistente cria uma CA interna para o mTLS dos serviços e um Vault local só com a chave Transit do gate (`vault-local.sh`), desselado pelo `start.sh` antes do gate. Os dois são para ambiente pequeno e teste; o resumo diz isso. |
| BK-CD66 | O resumo lista cada camada ativa (LSM, seccomp da borda, contêineres, imagens assinadas, mTLS interno, chave do gate, login, modos do WAF e do gate, firewall do host, SO, Tetragon, Shirudo) e termina com o link de uso único para o primeiro administrador cadastrar a passkey na console, aberta por `ssh -L 9440:127.0.0.1:9440` (a linha de base só permite encaminhamento TCP local). |
| BK-CD67 | Só o Docker Engine roda na máquina da proteção. O Podman com Compose v2 não aplica os perfis seccomp da borda (o Compose manda o conteúdo do perfil; o Podman espera o caminho) e recusa a opção `uid` do tmpfs do PostgreSQL; ele volta, com unidades Quadlet, só se um cliente pedir. No RHEL, Rocky, AlmaLinux e Oracle Linux, o Docker Engine vem do repositório oficial do Docker. |
| BK-CD68 | A camada de runtime do L7 do Envoy (`/srv/possessio/envoy-runtime`, BK-L7-22) nasce com o escritor como dono (o gate, 65532), grupo `possessio-l7` (1729), modo 2750 com setgid; o Envoy recebe o grupo por `group_add`. O gate grava o log de decisão em `/srv/possessio/gate-log`, lido pela console. |
| BK-CD69 | As aplicações protegidas ficam num arquivo só, `/etc/possessio/apps.env` (sem segredo, só chaves conhecidas, nunca executado): por aplicação o nome, o endereço público, o servidor interno (`http[s]://host[:porta]`), o caminho protegido e o modo, com dono e prazo para observação e desligado. O assistente escreve o primeiro; o `deploy/container/apps.sh` gera a partir dele a configuração do gate (uma rota por aplicação) e a da borda (um host virtual e um destino por aplicação), para o assistente e para as mudanças seguintes. O `apps.sh apply` (root) confere o arquivo, mostra a diferença, pergunta, guarda os anteriores como `.prev`, confere a borda com o `check-edge-tls` e recria envoy, gate e console pelo `start.sh`. |
| BK-CD70 | O `install.sh check` testa cada destino HTTPS de saída de que a instalação e as imagens precisam (GitHub e os downloads das releases, `ghcr.io` e as camadas, `cgr.dev`, `registry-1.docker.io`, a raiz de confiança e o registro de transparência do Sigstore; `download.docker.com` sem Docker; `quay.io` com Keycloak). Qualquer resposta HTTP vale; falha de DNS, conexão ou TLS bloqueia, com o host, para que serve e a página com a lista completa (`docs/network-egress.md`). `POSSESSIO_NETWORK_CHECK=no` pula, para espelho próprio. |
| BK-CD71 | Portas 8443 (borda) e 9443 (sensores) ocupadas por outro programa bloqueiam e dizem qual; com o `possessio-stack` rodando, são da pilha. |
| BK-CD72 | Com qualquer bloqueio, o relatório em texto termina com "requisitos mínimos não atingidos" e uma linha por bloqueio: o operador vê por que a instalação não seguiu e o que falta. |

### Pacote de release

| ID | Regra |
|---|---|
| BK-CD30 | `bundle.sh` gera um `tar.gz` determinístico (entradas em ordem, dono e data fixos, `gzip -n`) com o perfil Compose, os perfis e scripts do hardening, o instalador, `images.lock`, `versions.env`, `release.env` e `SHA256SUMS`. A release o assina com `cosign sign-blob` (keyless, identidade do CI), e o operador confere a assinatura antes de extrair e rodar qualquer coisa como root. |

## 4. Ordem das operações

1. Conferir a assinatura do pacote e extrair.
2. `install.sh prepare`: atualizações; se sair 3, reiniciar e rodar de novo; depois a linha de base.
3. `install.sh check`: nada bloqueando.
4. `install.sh apply [--install-cosign] [--systemd] [--signer-issuer … --signer-identity …]`.
5. A infraestrutura do operador escreve os segredos (Vault Agent) e os certificados internos (SPIRE ou a CA da empresa).
6. `start.sh` (ou a unidade `possessio-stack`): cada imagem verificada, depois sobe.

## 5. Ameaças

ST-360 a ST-369 em [threat-model.pt-BR.md](threat-model.pt-BR.md#entrega-em-contêiner-s-0040).

## 6. O que isto não faz

- Não torna seguro um host sem confinamento: com `--accept-no-lsm` a borda perde a negação de `exec` que só o AppArmor dá aqui; o seccomp continua.
- Em host SELinux a borda roda como `container_t`, que separa os contêineres entre si e do host, mas não nega `exec` dentro do contêiner como o `possessio-envoy` faz no AppArmor. Um tipo SELinux próprio para a borda fica para depois.
- A linha de base é um subconjunto do CIS Nível 2: partições com `nodev,nosuid,noexec`, secure boot, senha do bootloader, regras de auditoria imutáveis (`-e 2`) e integridade de arquivos (AIDE) ficam com o operador ([host/cis-level2.pt-BR.md](../../deploy/hardening/host/cis-level2.pt-BR.md)).
- Tetragon fora do Kubernetes começa em monitor e casa pelo caminho do binário; não foi carregado num agente real nestes testes.

## 7. Situação da implementação (2026-11-29)

**Homologação** (2026-11-29, uma VM ARM64 na máquina do mantenedor): Ubuntu 22.04 de abril de 2022, kernel 5.15.0-25, nunca atualizado. O `check` bloqueou; o `prepare` aplicou 359 atualizações e parou pedindo reinício (kernel novo); depois do reinício (5.15.0-204) aplicou a linha de base; o `check` liberou o host; o `apply` carregou os três perfis AppArmor em enforce num kernel real pela primeira vez e instalou o cosign com o checksum fixado. As imagens da suíte foram construídas para arm64 na VM, publicadas num registry local, assinadas com uma chave de laboratório e verificadas pelo `start.sh` (`key-offline`); Envoy, WAF e gate subiram com seccomp e AppArmor, mTLS entre eles, a chave de asserção no Vault Transit, Redis e PostgreSQL em mTLS. Uma requisição sem prova foi recusada pelo gate (401) depois que o WAF marcou a injeção de SQL nela. A homologação achou e corrigiu cinco defeitos: o Docker recusa chave desconhecida no `daemon.json`; o ufw zera o `log_martians`; faltavam `statx` e `openat2` no seccomp do WAF, que o runc usa antes do `execve`; o Compose de produção passava `postgres` duas vezes ao PostgreSQL; e a mensagem de LSM sem runtime.

**Homologação, segunda rodada** (2026-11-30, uma VM por vez na máquina do mantenedor): Ubuntu 22.04 nunca atualizado, do zero pelo `bootstrap.sh` (assinatura conferida, 359 atualizações com a barra do dpkg, reinício, linha de base, sete serviços de pé, link de cadastro); Rocky Linux 9.9 com SELinux em enforcing e Docker CE (cada contêiner em `container_t` com categoria MCS própria, seccomp da borda aplicado, nenhuma negação AVC); openSUSE Leap 16 com SELinux e zypper (completo); Alpine 3.22 recusado, como previsto; Rocky 9.9 com Podman até a etapa 7 (BK-CD67); políticas standalone do Tetragon 1.6 num agente real (monitor relata, enforce mata o exec inesperado; exige `kptr_restrict=1`, agora na linha de base quando há Tetragon). Defeitos achados e corrigidos: o arquivo de respostas era ignorado; o pacote não levava a política do Vault e saía com data no futuro em máquina de build fora de UTC; o `sudo` do Enterprise Linux não enxerga `/usr/local/bin`; o buildah ignora a negação com `**` do arquivo de ignorar por Dockerfile; contexto SELinux de `/run` tem de ir por `/var/run`; o Podman recusa nome curto de imagem sem terminal; Docker sem `selinux-enabled` bloqueava antes do hardening que o liga; o openSUSE não tem `/etc/ssh/sshd_config`, o `auditctl` dele recusa vigiar caminho ausente e o pacote do Docker traz um `daemon.json`; o apport do Ubuntu liga `fs.suid_dumpable=2` a cada boot; a linha de base do SSH bloqueava o `ssh -L` que o resumo pede; o Tetragon não carrega com `kptr_restrict=2`. Não rodado: um host amd64 (a máquina de build não tem emulador x86).


| ID | Situação | Onde | O que falta |
|---|---|---|---|
| BK-CD01 | implementado | `deploy/container/build.sh`, `deploy/container/images/go-service.Dockerfile`, `--platform=$BUILDPLATFORM` nos Dockerfiles JVM e Keycloak | Push multiplataforma não rodado (sem registry com as duas plataformas aqui); arm64 construído na homologação, amd64 só pela compilação cruzada do estágio de build |
| BK-CD02 | implementado | `build.sh --check-bases` lê cada índice no registry (as 11 bases têm as duas plataformas) | — |
| BK-CD03 | implementado | `build.sh` escreve o `release.env`; o `start.sh` o lê e recusa tag | — |
| BK-CD04 | implementado | `verify.sh` modo `key-offline`; testes em `deploy/hardening/test/verify.test.sh`; usado na homologação | — |
| BK-CD10..CD19 | implementado | `deploy/container/install.sh check`; `deploy/container/test/install.test.sh` (92 casos, sh e dash) | Podman e SELinux não rodados num host real (só hosts falsos) |
| BK-CD20..CD28 | implementado | `deploy/container/install.sh apply` | Políticas standalone do Tetragon não carregadas num agente real; contextos SELinux não rodados num host real |
| BK-CD40..CD52 | implementado | `deploy/container/host-prepare.sh`; homologado no Ubuntu 22.04 | Caminhos de dnf, zypper e apk só com hosts falsos |
| BK-CD30 | implementado | `deploy/container/bundle.sh` | A assinatura do arquivo só roda na release com identidade OIDC |
| BK-CD60..CD69 | implementado | `deploy/container/bootstrap.sh`, `wizard.sh`, `apps.sh`, `lib/ui.sh`, `vault-local.sh`; `test/installer.test.sh` | Podman (BK-CD67); host amd64 não rodado |

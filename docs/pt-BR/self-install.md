<!-- Copyright 2026 Under Protection · SPDX-License-Identifier: AGPL-3.0-only -->
# Instalação própria

[English](../self-install.md) · **Português (Brasil)**

Este guia serve para quem vai instalar a máquina da proteção **sem acesso do fornecedor**. Ele diz qual VM pedir, o que preparar antes, a ordem dos comandos, como começar em observação e passar a bloqueio, como desfazer e o que fazer quando algo trava. A referência técnica completa está em [deploy/container/README.pt-BR.md](../../deploy/container/README.pt-BR.md).

## 1. A máquina

A proteção roda numa **VM própria, nova, na frente do servidor web**. Nunca instale no próprio servidor da aplicação e nunca reaproveite um servidor que pode estar comprometido.

### Sistema recomendado

| Escolha | Quando |
|---|---|
| **Ubuntu Server 24.04 LTS, amd64** (recomendado) | Padrão. AppArmor já vem ligado, kernel recente com eBPF e BTF. |
| RHEL 9, Rocky Linux 9 ou AlmaLinux 9, amd64 | Quando a equipe já opera a família Red Hat. SELinux precisa estar em `enforcing`. |
| Ubuntu 22.04/26.04, Debian 12/13, RHEL/Rocky/Alma 8 e 10 | Aceitos. A lista é fechada: um sistema fora dela é recusado e não há opção para forçar. |

Use a imagem oficial mínima do provedor de nuvem ou do hipervisor, sem painéis de controle nem agentes extras. CPU `amd64` ou `arm64`; `armv7` e `i386` são recusados.

### Tamanho

| | Mínimo (o instalador recusa abaixo disso) | Adequado para produção |
|---|---|---|
| vCPU | 3 (4 com o engano ativo ligado) | **4** |
| Memória | 8 GB | **16 GB** |
| Disco | 80 GB SSD | **120 GB SSD** |
| Rede | 1 IP público só para a CDN, ou atrás do balanceador | idem, com IPv4 fixo |

Por que o disco é grande: o instalador reserva espaço para quatro versões das imagens (a atual, duas anteriores e a do canário de atualização), cotas para trilha de auditoria (retenção mínima de 400 dias), transações, logs do WAF, capturas, banco e coletor, e uma reserva final para o disco nunca encher. Em memória ele soma os limites de cada serviço, a cópia que sobe durante o canário e 2 GB para o sistema. O Keycloak opcional pede mais 2 GB. O `install.sh check` mostra a conta exata e diz quanto falta.

## 2. O que preparar antes

1. **Docker Engine 20.10 ou mais novo com o plugin Compose 2.20 ou mais novo.** Se a VM não tem Docker, o instalador instala o Docker Engine e o plugin Compose do repositório oficial do Docker (`download.docker.com`) no Ubuntu 24.04 e no RHEL, Rocky e AlmaLinux 9, depois de conferir a chave de assinatura do repositório pela impressão digital fixada; nunca roda script baixado. Nos outros sistemas, instale você mesmo pelo repositório oficial do Docker. Docker existente nunca é atualizado nem trocado: se estiver velho, o instalador para e diz o que atualizar. Depois o instalador endurece o `daemon.json` do Docker. Podman e Docker rootless são recusados. Para desligar a instalação automática (por exemplo, com espelho próprio em rede isolada), use `POSSESSIO_DOCKER_INSTALL=no`.
2. **Base protegida, obrigatória:** Tetragon (base provisória) ou Shirudo (base completa) instalado e rodando antes do Possessio. Sem nenhum dos dois o instalador para e não há opção para pular. No Ubuntu 24.04, o Tetragon entra pelo pacote oficial da release dele (tarball com `install.sh`); rode a primeira instalação com `--tetragon monitor`.
3. **Saída de rede** da VM para: repositórios do sistema, `download.docker.com`, o endereço da release do Possessio, o registro das imagens do Possessio, `cgr.dev` (Redis, PostgreSQL), `registry-1.docker.io` (Envoy), `quay.io` (só com o Keycloak opcional), `github.com` (cosign e Tetragon), e os serviços públicos do Sigstore (`fulcio.sigstore.dev`, `rekor.sigstore.dev`, `tuf-repo-cdn.sigstore.dev`) para conferir as assinaturas. Sem internet, use o pacote para rede isolada (§3, alternativa).
4. **Entrada de rede**: a borda escuta em **8443** (aponte a origem da CDN para a porta 8443; a Cloudflare aceita essa porta) e os sensores dos servidores legados entram por **9443**. O instalador liga o firewall da VM liberando só SSH, 8443 e 9443. Restrinja 8443 às faixas da CDN no firewall da nuvem e SSH à rede de administração.
   **Informe a porta SSH real** quando o assistente perguntar: o firewall nega todo o resto e você perde o acesso se a porta estiver errada.
5. **Relógio sincronizado** (chrony ou systemd-timesyncd).
6. **Do servidor da aplicação**: endereço interno e porta de cada aplicação, e a plataforma (marque `iis-aspnet` para IIS/ASP.NET). Depois de ligar, o servidor da aplicação deve aceitar HTTP **só** vindo da VM da proteção.
7. **DNS e certificado** do nome público, ou a CDN na frente (Cloudflare é o padrão suportado).
8. Um **e-mail de administrador** para o link de uso único da passkey da console.

## 3. Instalação

Rode como root, de um terminal (o assistente é interativo e mostra o progresso de cada etapa).

```bash
# 1. baixar e conferir o comando de entrada ANTES de rodar
curl -fsSLO https://<release>/possessio-install.sh
curl -fsSLO https://<release>/possessio-install.sh.sha256
sha256sum -c possessio-install.sh.sha256

# 2. instalar (confere a assinatura do pacote antes de extrair qualquer coisa)
sudo sh possessio-install.sh --version <versão> --release-url https://<release> \
     --identity '<identidade do CI publicada na página da release>' \
     --issuer https://token.actions.githubusercontent.com
```

O assistente faz, nesta ordem: confere host e pacote → atualiza o sistema → **reinicia se preciso** (saída 3: reinicie e rode o mesmo comando; ele retoma de onde parou) → instala o Docker Engine se faltar → endurece o sistema → pergunta o que proteger → prepara o Docker → gera PKI, segredos e configuração → confere cada imagem e sobe → mostra o resumo e o link da passkey do primeiro administrador.

Nunca rode `curl ... | sh`: assim nada confere o próprio script.

**Alternativa sem internet:** copie para a VM o `possessio-stack-<versão>.tar.gz` e a chave pública da release e rode `sudo sh possessio-install.sh --bundle possessio-stack-<versão>.tar.gz --key release.pub`.

**Sem Vault na empresa:** o assistente oferece o Vault local (`vault-local.sh`). Ele serve para ambiente pequeno: a chave de desselar fica no disco da VM, então quem for root na VM tem a chave de asserção do gate. Em produção grande, use o Vault ou o KMS da empresa.

## 4. Observação e bloqueio

Tudo nasce em **observação**, exceto o que é sempre recusado (pedidos malformados, limites de tráfego, recusas próprias da plataforma IIS/ASP.NET).

| Peça | Passa a bloquear |
|---|---|
| WAF (Coraza com OWASP CRS) | Sozinho, depois de 72 h com pelo menos 10 mil pedidos de 50 origens e até 0,1 % de falso positivo. |
| Regras aprendidas de cada rota | Sozinhas, e só para apertar: depois de 14 dias (mínimo 7), 1.000 amostras de 50 usuários e dois ciclos da aplicação. Voltam sozinhas se os bloqueios dispararem. Afrouxar sempre pede uma pessoa. |
| Qualquer rota em observação | A observação tem dono e validade de até 30 dias. Vencida, vira bloqueio, com aviso 7 dias e 1 dia antes. |
| Assinatura do navegador (cookie preso ao navegador) | Quando o operador decidir, depois de ver os navegadores dos usuários registrando a chave. |

**Em incidente**, antes de ligar o bloqueio da assinatura do navegador, invalide todas as sessões da aplicação e troque os segredos dela (no IIS/ASP.NET, a `machineKey`). Em bloqueio, o primeiro navegador que apresenta um cookie fica dono dele.

## 5. Como desfazer

- **Tirar a proteção do caminho:** volte o DNS ou a origem da CDN para o servidor antigo. Leva o tempo do TTL; na Cloudflare com proxy, segundos.
- **Parar a pilha:** `sudo /opt/possessio/current/deploy/hardening/compose/start.sh --down`.
- **Voltar uma aplicação para observação:** ajuste `/etc/possessio/apps.env` (a console prepara o arquivo) e rode `sudo deploy/container/apps.sh apply` na VM; ele mostra a diferença e guarda a versão anterior.
- Guarde os logs da VM antes de reinstalar.

Não existe comando de desinstalação. Para recomeçar do zero, crie uma VM nova.

## 6. Quando trava

Códigos de saída: `0` ok, `1` algo bloqueia ou uma ação falhou, `2` uso errado, `3` reinicie a máquina.

| Mensagem | O que fazer |
|---|---|
| sistema fora da lista / kernel abaixo de 4.18 | Use um sistema da §1. Não há como forçar. |
| sem Compose v2 / Compose abaixo de 2.20 / Docker Engine abaixo de 20.10 | Atualize o Docker Engine e o `docker-compose-plugin` pelo repositório oficial do Docker; o instalador não troca um Docker existente. |
| impressão digital da chave do Docker não confere | Pare: a chave servida para `download.docker.com` não é a do Docker. Confira o caminho da rede (proxy, DNS) antes de tentar de novo. |
| pacotes da distribuição que o Docker substituiria (`containerd`, `runc`, `podman`, `docker.io`) | Numa máquina só para a proteção, remova-os e rode de novo; o instalador não os remove. |
| runtime rootless / Podman | Use o Docker Engine com o daemon de root. |
| SELinux em permissive / sem LSM | RHEL e derivados: `setenforce 1` e `SELINUX=enforcing` em `/etc/selinux/config`. Ubuntu/Debian: confira se o AppArmor está ativo (`aa-status`). |
| faltam N núcleos / memória / disco | Aumente a VM no valor que a mensagem mostra. Sem folga para o engano ativo, ele fica desligado e a instalação segue. |
| sem base protegida | Instale o Tetragon (pacote oficial) ou o Shirudo e rode de novo, com `--tetragon monitor` na primeira vez. |
| reinício pendente (saída 3) | Reinicie e rode o mesmo comando de novo. |
| sem cosign / cosign diferente do fixado | O assistente instala a versão fixada e confere o SHA-256. Se a saída para `github.com` estiver bloqueada, libere ou use o pacote para rede isolada. |
| assinatura da imagem ou do pacote não confere | **Pare.** Não force. Baixe de novo da página oficial e confira a identidade do CI. Se persistir, abra chamado. |
| relógio não sincronizado | Ligue chrony ou systemd-timesyncd e rode de novo. |

Para pedir ajuda sem dar acesso à máquina, mande a saída de `sudo deploy/container/install.sh check --json`. Ela descreve o host (sistema, kernel, runtime, LSM, capacidade) e não leva segredos; revise antes de enviar.

## 7. Limites conhecidos

- **Ensaio numa VM Ubuntu 24.04 amd64 (4 vCPU, 16 GB):** o `check` reconheceu sistema, kernel, Docker, Compose e memória e mostrou cada bloqueio com o motivo; o disco pedido foi de 73 GiB (por isso o mínimo de 80 GB); o `prepare --dry-run` listou atualização, sysctl, auditd, chrony, ufw e o endurecimento do Docker. Os 132 testes do assistente passaram. O ensaio não reiniciou a máquina, não carregou AppArmor e não subiu as imagens.

- O instalador tem testes automáticos contra hosts simulados (em `sh` e `dash`) e foi homologado numa VM real Ubuntu arm64. Os caminhos de SELinux, `dnf` e hosts amd64 têm só os testes simulados. Faça um ensaio numa VM descartável igual à de produção antes da primeira instalação.
- Login com passkey e DBSC diante da aplicação legada existe como módulo, mas ainda não é montado pelo gate da instalação padrão.

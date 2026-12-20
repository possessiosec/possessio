<!-- Copyright 2026 Under Protection · SPDX-License-Identifier: AGPL-3.0-only -->
# Instalação própria

[English](../self-install.md) · **Português (Brasil)** · [Español](../es/self-install.md) · [简体中文](../zh-Hans/self-install.md)

Este guia serve para quem vai instalar a máquina da proteção **sem acesso do fornecedor**. Ele diz qual VM pedir, o que preparar antes, a ordem dos comandos, como começar em observação e passar a bloqueio, como desfazer e o que fazer quando algo trava. A referência técnica completa está em [deploy/container/README.pt-BR.md](../../deploy/container/README.pt-BR.md).

## 1. A máquina

A proteção roda numa **VM própria, nova, na frente do servidor web**. Nunca instale no próprio servidor da aplicação e nunca reaproveite um servidor que pode estar comprometido.

### Sistema recomendado

| Escolha | Quando |
|---|---|
| **Ubuntu Server 24.04 LTS, amd64** (recomendado) | Padrão. AppArmor já vem ligado, kernel recente com eBPF e BTF. |
| RHEL 9, Rocky Linux 9 ou AlmaLinux 9, amd64 | Quando a equipe já opera a família Red Hat. SELinux precisa estar em `enforcing`. |
| Ubuntu 22.04/26.04, Debian 12/13, RHEL/Rocky/Alma/Oracle 8 a 10, CentOS Stream 9/10, Amazon Linux 2023, openSUSE Leap 16.0, SLES 15 SP7 e 16 | Aceitos enquanto o fornecedor mantém. O Docker é instalado sozinho em todos, menos Amazon Linux, openSUSE e SLES, onde o instalador diz os pacotes da distribuição para instalar antes. Uma derivada (Linux Mint, Pop!_OS, EuroLinux e afins) é tratada como a base quando a base está na lista, com aviso. Qualquer outro sistema é recusado e não há opção para forçar. |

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

1. **Docker Engine 20.10 ou mais novo com o plugin Compose 2.20 ou mais novo.** Se a VM não tem Docker, o instalador instala o Docker Engine e o plugin Compose do repositório oficial do Docker (`download.docker.com`) no Ubuntu 22.04, 24.04 e 26.04, no Debian 12 e 13 e no Enterprise Linux 8, 9 e 10 (RHEL, Rocky, AlmaLinux, Oracle Linux, CentOS Stream e derivadas), depois de conferir a chave de assinatura do repositório pela impressão digital fixada; nunca roda script baixado. No Amazon Linux e no SUSE, instale antes o pacote Docker da distribuição; o instalador diz qual. Docker existente nunca é atualizado nem trocado: se estiver velho, o instalador para e diz o que atualizar; se o serviço estiver parado, o instalador o liga uma vez. Depois o instalador endurece o `daemon.json` do Docker. Podman e Docker rootless são recusados. Para desligar a instalação automática (por exemplo, com espelho próprio em rede isolada), use `POSSESSIO_DOCKER_INSTALL=no`.
2. **Base protegida, obrigatória:** Tetragon (base provisória) ou Shirudo (base completa) instalado e rodando antes do Possessio. Sem nenhum dos dois o instalador para e não há opção para pular. No Ubuntu 24.04, o Tetragon entra pelo pacote oficial da release dele (tarball com `install.sh`). Confira que o agente está rodando (`systemctl is-active tetragon`): um diretório `/etc/tetragon` que sobrou não conta. O instalador começa as políticas da suíte no Tetragon em modo de observação sozinho. A v1.8.0 do Tetragon era a release mais nova quando este guia foi escrito; os SHA-256 abaixo vêm da página dessa release. Este guia ainda não diz como obter o Shirudo.

   ```bash
   V=1.8.0; A=amd64   # ou arm64
   curl -fsSL --proto =https -O https://github.com/cilium/tetragon/releases/download/v$V/tetragon-v$V-$A.tar.gz
   case $A in amd64) S=e88691c5f05a2a61aba58974a080603050b924c7f13ecc06f3d05172feb05f59 ;;
              arm64) S=f894ff7fc0fe1d7c778bee183fd6710b4b70fc3269ce06994e8637c485c1f2af ;; esac
   echo "$S  tetragon-v$V-$A.tar.gz" | sha256sum -c
   tar -xzf tetragon-v$V-$A.tar.gz && (cd tetragon-v$V-$A && sudo ./install.sh)
   systemctl is-active tetragon   # precisa responder active
   ```
3. **Saída de rede** da VM para: repositórios do sistema, `download.docker.com`, o endereço da release do Possessio, o registro das imagens do Possessio, `cgr.dev` (Redis, PostgreSQL), `registry-1.docker.io` (Envoy), `quay.io` (só com o Keycloak opcional), `github.com` (cosign e Tetragon), e os serviços públicos do Sigstore (`fulcio.sigstore.dev`, `rekor.sigstore.dev`, `tuf-repo-cdn.sigstore.dev`) para conferir as assinaturas. A instalação sem internet ainda não é suportada nesta versão.
4. **Entrada de rede**: a borda escuta em **8443** (aponte a origem da CDN para a porta 8443; a Cloudflare aceita essa porta) e os sensores dos servidores legados entram por **9443**. O instalador liga o firewall da VM liberando só SSH, 8443 e 9443. Restrinja 8443 às faixas da CDN no firewall da nuvem e SSH à rede de administração.
   **Informe a porta SSH real** quando o assistente perguntar (ele sugere a porta em que o `sshd` ouve agora): o firewall nega todo o resto e você perde o acesso se a porta estiver errada.
   **Entre com um usuário que tenha sudo e chave SSH**, não como root: o hardening desliga o login SSH como root. Se nenhuma conta com sudo conseguir entrar depois (com chave própria sempre que alguma conta da máquina tiver chave, porque aí o login por senha também é desligado), o assistente para antes de mudar qualquer coisa e avisa.
5. **Relógio sincronizado** (chrony ou systemd-timesyncd).
6. **Do servidor da aplicação**: endereço interno e porta de cada aplicação, e a plataforma (marque `iis-aspnet` para IIS/ASP.NET). Depois de ligar, o servidor da aplicação deve aceitar HTTP **só** vindo da VM da proteção.
7. **DNS e certificado** do nome público, ou a CDN na frente (Cloudflare é o padrão suportado).
8. Um **e-mail de administrador** para o link de uso único da passkey da console.

## 3. Instalação

Rode com sudo, de um terminal (o assistente é interativo e mostra o progresso de cada etapa).

```bash
# 1. baixar o comando de entrada e a assinatura dele, e conferir ANTES de rodar
curl -fsSL --proto =https -O https://<release>/possessio-install.sh -O https://<release>/possessio-install.sh.sigstore.json
# cosign fixado na v2.6.5 e no SHA-256 dele (em arm64: cosign-linux-arm64, 426193b4c5da4d4d643e822f48fe0cc8a476ca1782a272704831f5a0cef716d7)
curl -fsSL --proto =https -o cosign https://github.com/sigstore/cosign/releases/download/v2.6.5/cosign-linux-amd64
echo 'c3b4f5410e608af03a5eb0aaac84a4313d8da131248e08ff1759ac70c79d1644  cosign' | sha256sum -c && chmod +x cosign
./cosign verify-blob --bundle possessio-install.sh.sigstore.json \
  --certificate-identity-regexp '^https://github\.com/possessiosec/possessio/\.github/workflows/release\.yml@refs/tags/v' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com possessio-install.sh
less possessio-install.sh   # curto de propósito: leia antes de rodar como root

# 2. instalar (confere a assinatura do pacote antes de extrair qualquer coisa)
sudo sh possessio-install.sh --version <versão> --release-url https://<release> \
     --identity '<identidade do CI publicada na página da release>' \
     --issuer https://token.actions.githubusercontent.com
```

O assistente faz, nesta ordem: confere host e pacote → atualiza o sistema → **reinicia se preciso** (saída 3: reinicie e rode o mesmo comando; ele retoma de onde parou) → instala o Docker Engine se faltar → endurece o sistema → pergunta o que proteger → prepara o Docker → gera PKI, segredos e configuração → confere cada imagem e sobe → mostra o resumo e o link da passkey do primeiro administrador.

Nunca rode `curl ... | sh`: assim nada confere o próprio script.

**Sem internet:** ainda não é suportada nesta versão. A release ainda não publica a chave pública nem um pacote com as imagens.

**Sem Vault na empresa:** o assistente oferece o Vault local (`vault-local.sh`). Ele serve para ambiente pequeno: a chave de desselar fica no disco da VM, então quem for root na VM tem a chave de asserção do gate. Em produção grande, use o Vault ou o KMS da empresa.

### Arquivo de respostas (instalação sem perguntas)

Sem terminal, ou com `--answers ARQ` (passado ao assistente depois de `--`: `sudo sh possessio-install.sh ... -- --answers answers.env`), o assistente não pergunta nada: cada pergunta usa o valor do arquivo ou, sem a chave, o padrão. O arquivo é lido como dado, nunca executado: um `CHAVE=valor` por linha, sem aspas, sem `export`; linhas vazias e começadas por `#` são ignoradas, e chaves desconhecidas são ignoradas com aviso. Uma variável já definida no ambiente prevalece sobre o arquivo. Depois da etapa 5 o assistente guarda as respostas usadas em `/var/lib/possessio-install/answers.env` (sem o aceite do risco), prontas para outra máquina.

Antes de mexer no host, o assistente confere o arquivo: valor fora das opções de `POSSESSIO_TLS`, `POSSESSIO_KMS`, `POSSESSIO_IDP` ou `POSSESSIO_EDGE_CLIENT_IP` gera aviso, e com o Vault local (o padrão `POSSESSIO_KMS=local`) a instalação para na hora, com saída 2, se faltar `POSSESSIO_ACCEPT_SOFTWARE_KEY=DE_ACORDO` ou `POSSESSIO_RISK_BY` (ou o mesmo aceite já registrado nesta máquina).

| Chave | Valores aceitos | Padrão |
|---|---|---|
| `POSSESSIO_SSH_PORT` | porta em que o `sshd` vai ouvir; o firewall fecha todas as outras | a porta em que o `sshd` ouve agora (`sshd -T`), senão 22 |
| `POSSESSIO_AUTO_REBOOT` | `yes` deixa o assistente reiniciar sozinho quando a atualização pede (igual a `--reboot`) | vazio: para com saída 3 e espera você |
| `POSSESSIO_APPS` | quantas aplicações passam por esta borda, `1` a `9` | `1` |
| `POSSESSIO_APP_<n>_NAME` | nome curto, `[a-z][a-z0-9-]{0,30}` | `app<n>` |
| `POSSESSIO_APP_<n>_HOST` | nome DNS público que os clientes usam | `app<n>.example.com` |
| `POSSESSIO_APP_<n>_UPSTREAM` | destino interno, `http[s]://host[:porta]` | `http://10.0.0.10:80` |
| `POSSESSIO_APP_<n>_PREFIX` | caminho que o gate protege, começando por `/` | `/` |
| `POSSESSIO_EDGE_CLIENT_IP` | `direct` (clientes conectam nesta borda), `cloudflare` (só as faixas da Cloudflare conectam; cliente vem do `X-Forwarded-For`), `proxies` (outro proxy ou balanceador) | `direct` |
| `POSSESSIO_EDGE_PROXY_CIDRS` | com `proxies`: faixas IPv4 do proxy, separadas por vírgula | vazio |
| `POSSESSIO_EDGE_PROXY_HOPS` | com `proxies`: saltos do `X-Forwarded-For` contados da direita, `1` a `3` | `1` |
| `POSSESSIO_TLS` | `files` (sua cadeia e chave PEM) ou `selfsigned` (só teste, os clientes vão alertar) | `selfsigned` |
| `POSSESSIO_TLS_CERT`, `POSSESSIO_TLS_KEY` | com `files`: caminhos absolutos da cadeia e da chave PEM | `/root/edge.crt`, `/root/edge.key` |
| `POSSESSIO_MODE_OWNER` | e-mail do dono do período em monitor | `seguranca@example.com` |
| `POSSESSIO_MODE_DAYS` | dias em monitor antes de exigir decisão, `1` a `30` | `14` |
| `POSSESSIO_KMS` | `cloud` (KMS ou HSM de nuvem, recomendado), `local` (Vault local: KMS virtual, chave em software nesta máquina), `vault` (Vault da empresa; configurado à mão, o assistente para e diz o que fazer) | `local` |
| `POSSESSIO_KMS_REF` | com `cloud`: referência da chave, `awskms:...`, `gcpkms:...`, `azurekv:...` ou `ocikms:...` | nenhum (obrigatório) |
| `POSSESSIO_ACCEPT_SOFTWARE_KEY` | com `local` e sem terminal: exatamente `DE_ACORDO` (o aceite do risco; não vai para as respostas reaproveitáveis) | nenhum (obrigatório) |
| `POSSESSIO_RISK_BY` | com `local` e sem terminal: quem aceita o risco, `[A-Za-z0-9._@+-]{1,128}`; vai para a trilha de auditoria | nenhum (obrigatório) |
| `POSSESSIO_IDP` | `none` (passkey validada pelo gate) ou `keycloak` (cerca de 2 GiB a mais) | `none` |
| `POSSESSIO_DECEIVE_LANGS` | `auto` ou lista separada por vírgula de `en pt es zh fr ru id de ja tr vi it pl` | `auto` |
| `POSSESSIO_SIGNER_ISSUER`, `POSSESSIO_SIGNER_IDENTITY` | emissor OIDC e regex da identidade do CI que assina as imagens; o comando de entrada já os passa | os do comando de entrada |
| `POSSESSIO_TRUST_POLICY` | caminho de uma política própria de confiança nas imagens | o `trust-policy.txt` do pacote |
| `POSSESSIO_ACCEPT_NO_LSM` | qualquer valor não vazio aceita host sem AppArmor nem SELinux aplicado pelo Docker (fica em `host.env`) | vazio: recusa |
| `POSSESSIO_COLLECTOR_URL` | endereço do coletor visto dos servidores legados, `https://...` | o IP desta máquina na porta 9443 |

Exemplo completo, certificado autoassinado e Vault local:

```bash
# answers.env
POSSESSIO_SSH_PORT=22
POSSESSIO_AUTO_REBOOT=yes
POSSESSIO_APPS=1
POSSESSIO_APP_1_NAME=portal
POSSESSIO_APP_1_HOST=portal.example.com
POSSESSIO_APP_1_UPSTREAM=http://10.0.0.10:80
POSSESSIO_APP_1_PREFIX=/
POSSESSIO_EDGE_CLIENT_IP=direct
POSSESSIO_TLS=selfsigned
POSSESSIO_MODE_OWNER=security@example.com
POSSESSIO_MODE_DAYS=14
POSSESSIO_KMS=local
POSSESSIO_ACCEPT_SOFTWARE_KEY=DE_ACORDO
POSSESSIO_RISK_BY=jane.admin
POSSESSIO_IDP=none
POSSESSIO_DECEIVE_LANGS=auto
```

```bash
sudo sh possessio-install.sh --version <version> --release-url https://<release> \
     --identity '<CI identity published on the release page>' \
     --issuer https://token.actions.githubusercontent.com -- --answers answers.env
```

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

### Cópia de segurança

Antes de uma atualização à mão, antes de rodar o assistente de novo e de tempos em tempos, copie o estado da máquina. Pare a pilha antes, para o PostgreSQL ser copiado de forma consistente:

```bash
sudo systemctl stop possessio-stack.service possessio-waf-log.service
sudo test -d /srv/possessio/vault && sudo docker stop possessio-vault   # só com o Vault local
sudo sh -c 'umask 077; set --
  for d in /etc/possessio /srv/possessio /var/lib/possessio /var/lib/possessio-install; do
    [ -e "$d" ] && set -- "$@" "$d"
  done
  exec tar -czf possessio-backup-$(date -u +%Y%m%d).tar.gz "$@"'
sudo test -d /srv/possessio/vault && sudo /opt/possessio/current/deploy/container/vault-local.sh up   # só com o Vault local: sobe e dessela
sudo systemctl start possessio-stack.service possessio-waf-log.service
sudo test -d /srv/possessio/vault && sudo /opt/possessio/current/deploy/container/vault-local.sh connect   # só com o Vault local
```

| Caminho | O que guarda |
|---|---|
| `/etc/possessio` | configuração (`host.env`, `apps.env`, WAF, gate), PKI interna e CA, segredos |
| `/srv/possessio` | dados: PostgreSQL, log de decisões do gate (trilha de auditoria), coletor, console, log do WAF; com o Vault local, os dados dele e a chave de abertura |
| `/var/lib/possessio` | estado de atualização e operação; só existe quando instalado com atualização automática (`--auto-update`) |
| `/var/lib/possessio-install` | respostas salvas do assistente e estado da instalação |

O comando copia só as pastas que existem na máquina.

O arquivo leva os segredos e, com o Vault local, a chave que abre a chave de asserção do gate: guarde-o cifrado e fora da VM. Para restaurar numa VM nova da mesma versão, instale a mesma release, pare a pilha, extraia o arquivo em `/` e suba a pilha. Restaurar entre versões ainda não foi testado.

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
| sem base protegida | Instale o Tetragon (pacote oficial) ou o Shirudo, confira que o agente está rodando e rode o mesmo comando de novo. |
| reinício pendente (saída 3) | Reinicie e rode o mesmo comando de novo. |
| sem cosign / cosign diferente do fixado | O assistente instala a versão fixada e confere o SHA-256. Se a saída para `github.com` estiver bloqueada, libere. |
| assinatura da imagem ou do pacote não confere | **Pare.** Não force. Baixe de novo da página oficial e confira a identidade do CI. Se persistir, abra chamado. |
| relógio não sincronizado | Ligue chrony ou systemd-timesyncd e rode de novo. |

Para pedir ajuda sem dar acesso à máquina, mande a saída de `sudo deploy/container/install.sh check --json`. Ela descreve o host (sistema, kernel, runtime, LSM, capacidade) e não leva segredos; revise antes de enviar.

## 7. Limites conhecidos

- **Ensaio numa VM Ubuntu 24.04 amd64 (4 vCPU, 16 GB):** o `check` reconheceu sistema, kernel, Docker, Compose e memória e mostrou cada bloqueio com o motivo; o disco pedido foi de 73 GiB (por isso o mínimo de 80 GB); o `prepare --dry-run` listou atualização, sysctl, auditd, chrony, ufw e o endurecimento do Docker. Os testes offline do instalador passaram. O ensaio não reiniciou a máquina, não carregou AppArmor e não subiu as imagens.

- O instalador tem testes automáticos contra hosts simulados (em `sh` e `dash`) e foi homologado numa VM real Ubuntu arm64. Os caminhos de SELinux e `dnf` têm só os testes simulados; em amd64, só rodou o ensaio de `check` e `prepare --dry-run` acima. A conferência keyless das imagens da release ainda não rodou num host real. Faça um ensaio numa VM descartável igual à de produção antes da primeira instalação.
- Login com passkey e DBSC diante da aplicação legada existe como módulo, mas ainda não é montado pelo gate da instalação padrão.

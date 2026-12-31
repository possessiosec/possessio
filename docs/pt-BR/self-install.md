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

Por que o disco é grande: o instalador reserva espaço para quatro versões das imagens (a atual, duas anteriores e a do canário de atualização), cotas para trilha de auditoria (retenção mínima de 400 dias), transações, logs do WAF, capturas, banco e coletor, e uma reserva final para o disco nunca encher. Em memória ele soma os limites de cada serviço, a cópia que sobe durante o canário e 2 GB para o sistema. O Keycloak opcional pede mais 4 GiB. O `install.sh check` mostra a conta exata e diz quanto falta.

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
   **Aplicação neste mesmo servidor?** O firewall também descarta o que os contêineres mandam para ela, e a borda responderia 502. O assistente e o `apps.sh apply` acham esse caso e liberam só aquela porta, só a partir da rede dos contêineres, e dizem qual regra aplicaram (`ufw` ou `firewalld`). `POSSESSIO_HOST_FW=off` em `/etc/possessio/host.env` só mostra a regra; `sudo deploy/container/apps.sh host-fw /etc/possessio/apps.env` mostra a qualquer momento. Destino `127.0.0.1` aponta para o próprio contêiner: use o endereço deste servidor na rede dos contêineres.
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

Com `POSSESSIO_ENROLL_DEVICES=on`, roda também o `devices.sh check` nas respostas da matrícula de aparelhos abaixo (emissor e JWKS em https, formato do Team ID, ao menos uma plataforma) e para, com saída 2, antes de mexer no host se alguma for inválida; valor diferente de `on` ou `off` é recusado.

| Chave | Valores aceitos | Padrão |
|---|---|---|
| `POSSESSIO_SSH_PORT` | porta em que o `sshd` vai ouvir; o firewall fecha todas as outras | a porta em que o `sshd` ouve agora (`sshd -T`), senão 22 |
| `POSSESSIO_AUTO_REBOOT` | `yes` deixa o assistente reiniciar sozinho quando a atualização pede (igual a `--reboot`) | vazio: para com saída 3 e espera você |
| `POSSESSIO_APPS` | quantas aplicações passam por esta borda, `1` a `128` | `1` |
| `POSSESSIO_APP_<n>_NAME` | nome curto, `[a-z][a-z0-9-]{0,30}` | `app<n>` |
| `POSSESSIO_APP_<n>_HOST` | nome DNS público que os clientes usam | `app<n>.example.com` |
| `POSSESSIO_APP_<n>_UPSTREAM` | destino interno, `http[s]://host[:porta]` | `http://10.0.0.10:80` |
| `POSSESSIO_APP_<n>_PREFIX` | caminho que o gate protege, começando por `/` | `/` |
| `POSSESSIO_APP_<n>_WEBSOCKET` | `on` se a aplicação usa WebSocket (socket.io, SignalR); o handshake passa pelo WAF e pelo gate, as mensagens depois dele não | `off` |
| `POSSESSIO_APP_<n>_EXTRA_METHODS` | métodos além de `GET`, `HEAD`, `POST` e `OPTIONS` que a aplicação usa: `PUT`, `PATCH`, `DELETE`, separados por vírgula | vazio |
| `POSSESSIO_EDGE_CLIENT_IP` | `direct` (clientes conectam nesta borda), `cloudflare` (só as faixas da Cloudflare conectam; cliente vem do `X-Forwarded-For`), `proxies` (outro proxy ou balanceador) | `direct` |
| `POSSESSIO_EDGE_PROXY_CIDRS` | com `proxies`: faixas IPv4 do proxy, separadas por vírgula | vazio |
| `POSSESSIO_EDGE_PROXY_HOPS` | com `proxies`: saltos do `X-Forwarded-For` contados da direita, `1` a `3` | `1` |
| `POSSESSIO_EDGE_PROVIDER` | com `proxies`: `cloudflare` se a Cloudflare está atrás desses proxies (túnel, balanceador) | vazio |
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
| `POSSESSIO_OPENAI_KEY_FILE` | caminho de um arquivo só com a chave da API da OpenAI, para ligar a conselheira de IA opcional; a chave em si nunca vai no arquivo de respostas (apague o arquivo depois da instalação; o caminho não vai para as respostas reaproveitáveis) | vazio: conselheira desligada |
| `POSSESSIO_ENROLL_DEVICES` | `off` ou `on`: matrícula de aparelhos (app móvel com a chave presa ao aparelho); veja Matrícula de aparelhos abaixo | `off` |
| `POSSESSIO_ENROLL_DEVICES_HOST` | com `on`: nome DNS público da matrícula, diferente de toda aplicação e do subdomínio isca | nenhum (obrigatório) |
| `POSSESSIO_ENROLL_TOKEN_ISSUER` | com `on`: `iss` do token do seu provedor de identidade, `https://...` | nenhum (obrigatório) |
| `POSSESSIO_ENROLL_TOKEN_AUDIENCE` | com `on`: `aud` que o token precisa trazer | nenhum (obrigatório) |
| `POSSESSIO_ENROLL_JWKS_URI` | com `on`: JWKS do seu provedor de identidade, `https://...` | nenhum (obrigatório) |
| `POSSESSIO_ENROLL_APPATTEST_TEAM_ID`, `POSSESSIO_ENROLL_APPATTEST_BUNDLE_ID` | com `on` e app iOS: Team ID da Apple (`[A-Z0-9]{10}`) e bundle id do seu app, os dois ou nenhum | vazio: sem iOS |
| `POSSESSIO_ENROLL_ANDROID_KEY` | com `on`: `true` aceita a Key Attestation do Android | `false` |
| `POSSESSIO_ENROLL_STEP_UP_VALUES` | com `on`: valores do `acr` que contam como passo a mais, separados por vírgula; vazio recusa o primeiro aparelho de cada usuário | vazio |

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

Tudo nasce em **observação**, exceto o que é sempre recusado (pedidos malformados, limites de tráfego, recusas próprias da plataforma IIS/ASP.NET). Limites de tráfego: um endereço de cliente pode mandar 200 pedidos de uma vez e 100 por segundo depois disso; acima, a borda responde 429, também em observação. A tela "Limites de tráfego" da console mostra quantos foram recusados.

| Peça | Passa a bloquear |
|---|---|
| WAF (Coraza com OWASP CRS) | Sozinho, depois de 72 h com pelo menos 10 mil pedidos de 50 origens e até 0,1 % de falso positivo. |
| Regras aprendidas de cada rota | Sozinhas, e só para apertar: depois de 14 dias (mínimo 7), 1.000 amostras de 50 usuários e dois ciclos da aplicação. Voltam sozinhas se os bloqueios dispararem. Afrouxar sempre pede uma pessoa. |
| Qualquer rota em observação | A observação tem dono e validade de até 30 dias. Vencida, vira bloqueio, com aviso 7 dias e 1 dia antes. |
| Assinatura do navegador (cookie preso ao navegador) | Quando o operador decidir, depois de ver os navegadores dos usuários registrando a chave. |

**Bloquear agora.** Não é preciso esperar: `sudo /opt/possessio/current/deploy/container/apps.sh promote <aplicação>` põe uma aplicação em bloqueio e `sudo /opt/possessio/current/deploy/container/waf-promote.sh now` faz o mesmo com o WAF. Os dois mostram antes o que a observação teria recusado, e perguntam. As telas "Aplicações protegidas" e "WAF" têm um botão que prepara os mesmos comandos.

**SIEM.** A telemetria vem ligada desde a primeira subida e não manda nada até você cadastrar um destino na console ([como fazer](telemetry.md)).

**História do aparelho.** A tela "História do aparelho" da console funciona desde a primeira subida: o que cada aparelho fez nas últimas 24 horas, com pseudônimo, numa cadeia assinada que a própria tela confere. Para desligar, acrescente `POSSESSIO_HISTORY=off` ao `/etc/possessio/host.env` e rode `sudo /opt/possessio/current/deploy/hardening/compose/start.sh`. Acima de uns 45 mil pedidos por dia, os mais antigos saem antes; o [device-history.pt-BR.md §8.1](../../spec/suite/device-history.pt-BR.md#81-instalação-padrão) diz como aumentar o limite.

**Política do navegador (CSP).** A tela "Política do navegador (CSP)" começa em observação: a borda acrescenta dois cabeçalhos que só relatam (`Content-Security-Policy-Report-Only` e `Reporting-Endpoints`, com os relatórios do navegador indo para `/__possessio/csp-report` no mesmo host), aprende o que cada aplicação carrega e não bloqueia nada. Depois cada rota passa a bloquear sozinha (`POSSESSIO_CSP_PROMOTE=attack`, o padrão): depois da janela limpa (14 dias de aprendizado, os últimos 7 sem mudança) e, enquanto a borda estiver sob ataque, na hora. Para aprovar à mão, ponha `POSSESSIO_CSP_PROMOTE=off` no `/etc/possessio/host.env`: a rota aparece como "pronta" e espera você revisar e aprovar com o `/opt/possessio/current/deploy/container/csp.sh`, como explica o [csp.pt-BR.md §12](../../spec/suite/csp.pt-BR.md#12-instalação-padrão-bk-cp55-bk-cp57-bk-cp73-bk-cp74); o `csp.sh rollback` desfaz uma versão automática, e essa rota passa a esperar você. `POSSESSIO_CSP=off` desliga tudo. Depois de mudar, rode `sudo /opt/possessio/current/deploy/hardening/compose/start.sh`.

**Contratos por aplicação.** A tela "Contratos (guard)" começa sem contrato. Um contrato lista o que cada rota de uma aplicação aceita; cole um ali e a console confere e dá o comando para rodar neste servidor: `sudo /opt/possessio/current/deploy/container/guard.sh apply ARQUIVO`. Ele é assinado com uma chave criada na instalação (`guard-operator.key`, na pasta de segredos e no backup da configuração), e arquivo mudado sem essa assinatura é recusado. O contrato só registra o que recusaria, até `sudo /opt/possessio/current/deploy/container/guard.sh promote APP`; `demote APP` e `undo` voltam, sem reiniciar. `POSSESSIO_GUARD=off` no `/etc/possessio/host.env` desliga, depois de rodar `sudo /opt/possessio/current/deploy/hardening/compose/start.sh`. Limites: [guard.pt-BR.md §17](../../spec/suite/guard.pt-BR.md#17-gate-instalado-o-arquivo-local-assinado).

**Guarda de saída (opcional).** Vem desligada. Ela lê as respostas das rotas que você escolhe e registra quando uma leva a um cliente os dados de outro. Reconhece registros-isca que você planta nas contas e campos de dono que você declara em respostas JSON; outros dados passam sem registro. A tela "Guarda de saída" mostra um arquivo de exemplo e os passos: `sudo /opt/possessio/current/deploy/container/egress.sh apply APP ARQUIVO`, `canary CLIENTE`, `owners APP ARQUIVO` e `on`. Ela não bloqueia nada até `sudo /opt/possessio/current/deploy/container/egress.sh promote APP`, que mostra o que seria bloqueado e pede 1.000 respostas lidas; `demote APP` volta. Em bloqueio, página coberta acima de 64 KiB é recusada. `sudo /opt/possessio/current/deploy/container/egress.sh off` desliga. Ela soma menos de 1 ms ao pedido mediano das aplicações cobertas e nada às outras. Os achados também vão para os destinos SIEM que você cadastrou. Ela precisa de mais 192 MiB de memória. Limites: [output-content.pt-BR.md §10](../../spec/suite/output-content.pt-BR.md#10-na-instalação).

**Operação.** As telas Início, Armazenamento e Atualizações vêm do `possessio-ops`, que roda no servidor como serviço do systemd e só mede: não apaga nada. Para ligar a atualização automática depois, rode `sudo /opt/possessio/current/deploy/container/units.sh auto-update`. `POSSESSIO_OPS=off` no `/etc/possessio/host.env`, seguido do `start.sh`, para o agente e também a guarda que troca de versão. Detalhes no [operations.pt-BR.md §12](../../spec/suite/operations.pt-BR.md#12-instalação-padrão-bk-op55-a-bk-op59).

**Engano ativo.** Com um nome isca definido em "Bloqueio de atacantes", a procura por `.env`, `.git`, backups e cópias do banco nas suas aplicações também vai para um serviço isolado, que responde devagar com arquivos falsos, inclusive em observação. Só vão nomes que nenhuma página real usa: um `/static/.env.js` ou um `/datasets/data.zip` continuam com a sua aplicação. Ele usa até 512 MiB de memória. A tela "Engano ativo" mostra o que vai para lá e prepara a mudança; `POSSESSIO_EDGE_SECRET_FILES=off` no `apps.env` desliga e `notfound` responde 404 sem o serviço. Uma instalação que já tem nome isca passa a ter isso no próximo `apps.sh apply`. Injeção de SQL e login forçado não são desviados: o WAF e os limites cuidam deles. Detalhes no [edge-secret-files.pt-BR.md](../../spec/suite/edge-secret-files.pt-BR.md).

**Modelo positivo do WAF (desligado por padrão).** Além de recusar o que parece ataque, o WAF pode aprender o que cada rota de cada site aceita e recusar o que nunca viu ([positive-model.pt-BR.md](../../spec/suite/positive-model.pt-BR.md)). Para ligar, acrescente `POSSESSIO_POSITIVE=learn` ao `/etc/possessio/host.env` e rode `sudo /opt/possessio/current/deploy/hardening/compose/start.sh`: uma chave é criada uma vez (ela nunca muda, e chave nova é aprender de novo), o WAF registra a forma de cada pedido, também depois do primeiro modelo, e o timer `possessio-positive-promote` monta um modelo de hora em hora assim que houver 10.000 pedidos permitidos de 50 origens, trocando-o quando o tráfego traz algo novo. Nada é recusado enquanto aprende. Quando o modelo parecer certo, troque para `POSSESSIO_POSITIVE=observe` e rode o `start.sh` de novo: o WAF deixa de registrar as formas, o modelo para de mudar e registra o que recusaria, e passa a bloquear sozinho depois de 72 h desse mesmo modelo com no máximo 0,1 % de recusas hipotéticas entre 10.000 pedidos de 50 origens. Para promover sem esperar o timer: `sudo /opt/possessio/current/deploy/container/positive-promote.sh now --reason "por quê"` mostra os números e pergunta; recusa abaixo desses pisos, `--force` só passa por cima do teto de recusas indevidas, e quem e por quê vão para `/var/lib/possessio-positive-eval/history.log`. Para voltar a observar: `sudo /opt/possessio/current/deploy/container/positive-promote.sh demote --reason "por quê"`, que reinicia o relógio e segura a promoção automática por 7 dias; `positive-promote.sh undo` desfaz o último `now` ou `demote`, se ninguém mudou o estado depois. `POSSESSIO_POSITIVE=off` e o `start.sh` tiram o modelo do WAF.

**Suporte remoto.** A tela "Suporte remoto" da console vem pronta, e nada fica aberto: a ponte roda como root, então só é instalada quando um administrador gera o link na tela e roda o comando ([como fazer](remote-support.md)). `POSSESSIO_REMOTE_SUPPORT=off` no `host.env` tira a tela.

**Em incidente**, antes de ligar o bloqueio da assinatura do navegador, invalide todas as sessões da aplicação e troque os segredos dela (no IIS/ASP.NET, a `machineKey`). Em bloqueio, o primeiro navegador que apresenta um cookie fica dono dele.

## 5. Como desfazer

- **Tirar a proteção do caminho:** volte o DNS ou a origem da CDN para o servidor antigo. Leva o tempo do TTL; na Cloudflare com proxy, segundos.
- **Parar a pilha:** `sudo /opt/possessio/current/deploy/hardening/compose/start.sh --down`.
- **Voltar uma aplicação para observação:** `sudo /opt/possessio/current/deploy/container/apps.sh demote <aplicação>` (14 dias; `--days N`, no máximo 30). Ele mostra a diferença e guarda a versão anterior.
- **Voltar o WAF para observação:** `sudo /opt/possessio/current/deploy/container/waf-promote.sh demote`; a promoção automática espera 7 dias.
- **Desfazer exatamente o último promote ou demote:** `sudo /opt/possessio/current/deploy/container/apps.sh undo` devolve o `apps.env` byte a byte (modo, dono e prazo de cada aplicação), e `sudo /opt/possessio/current/deploy/container/waf-promote.sh undo` faz o mesmo com o modo do WAF e o relógio da observação.
- **Voltar o modelo positivo para observação:** `sudo /opt/possessio/current/deploy/container/positive-promote.sh demote --reason "por quê"`; a promoção automática espera 7 dias. `sudo /opt/possessio/current/deploy/container/positive-promote.sh undo` devolve o estado exato de antes do último `now` ou `demote`, e recusa se o estado mudou depois.
- Guarde os logs da VM antes de reinstalar.

Não existe comando de desinstalação. Para recomeçar do zero, crie uma VM nova.

### Cópia de segurança

A máquina faz backup da configuração, do banco (aparelhos cadastrados), do Vault local, da trilha de auditoria e dos logs: de hora em hora, sem parar nada, grava cópias cifradas em `/srv/possessio/backup` se algo mudou ou se passaram 24 horas. A instalação cria as chaves, e o assistente mostra a chave de recuperação no fim. Se você deixou para depois, tire-a do servidor, porque sem ela nenhuma cópia abre:

```bash
sudo cat /root/possessio-recovery.key                                     # guarde num cofre de senhas, fora daqui
sudo /opt/possessio/current/deploy/container/backup.sh key-saved          # cole a chave: confere e apaga o arquivo
sudo /opt/possessio/current/deploy/container/backup.sh settings COPY_DIR=/mnt/backup   # opcional: segunda pasta, em outro disco
sudo /opt/possessio/current/deploy/container/backup.sh restore ARQUIVO_DA_CHAVE ARQUIVO_DA_COPIA   # mostra o que muda e pergunta
sudo /opt/possessio/current/deploy/container/backup.sh restore ARQUIVO_DA_CHAVE ARQUIVO_DA_COPIA --with-data   # também o banco e o Vault, neste mesmo servidor
sudo /opt/possessio/current/deploy/container/backup.sh logs ARQUIVO_DA_CHAVE /root/audit audit   # junta a trilha de auditoria copiada numa pasta nova
sudo /opt/possessio/current/deploy/container/backup.sh settings LOGS_DAYS=30 LOGS_MAX_MB=2048 AUDIT_DAYS=400   # por quanto tempo ficam logs e trilha (padrões); DATABASE, VAULT, AUDIT e LOGS aceitam on ou off
```

A tela Backup, na console, mostra a situação de cada parte e baixa cópias. Neste mesmo servidor a restauração mantém o banco e o Vault em uso, porque os antigos desfazem cadastros e revogações; num servidor novo eles voltam junto com a configuração. Tenha uma segunda pasta em outro disco ou baixe cópias: um disco perdido leva as cópias que estão nele.

Para guardar também uma imagem de todas as pastas, por exemplo antes de rodar o assistente de novo, copie o estado da máquina. Pare a pilha antes, para o PostgreSQL ser copiado de forma consistente:

```bash
sudo systemctl stop possessio-stack.service possessio-waf-log.service possessio-tetragon-log.service
sudo test -d /srv/possessio/vault && sudo docker stop possessio-vault   # só com o Vault local
sudo sh -c 'umask 077; set --
  for d in /etc/possessio /srv/possessio /var/lib/possessio /var/lib/possessio-install; do
    [ -e "$d" ] && set -- "$@" "$d"
  done
  exec tar -czf possessio-backup-$(date -u +%Y%m%d).tar.gz "$@"'
sudo test -d /srv/possessio/vault && sudo /opt/possessio/current/deploy/container/vault-local.sh up   # só com o Vault local: sobe e dessela
sudo systemctl start possessio-stack.service possessio-waf-log.service possessio-tetragon-log.service
sudo test -d /srv/possessio/vault && sudo /opt/possessio/current/deploy/container/vault-local.sh connect   # só com o Vault local
```

| Caminho | O que guarda |
|---|---|
| `/etc/possessio` | configuração (`host.env`, `apps.env`, WAF, gate), PKI interna e CA, segredos |
| `/srv/possessio` | dados: PostgreSQL, log de decisões do gate (trilha de auditoria), coletor, console, log do WAF, história do aparelho, telemetria (trilha de auditoria assinada e destinos SIEM); com o Vault local, os dados dele e a chave de abertura |
| `/var/lib/possessio` | estado de atualização e operação |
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

### Matrícula de aparelhos (opcional)

Desligada por padrão. Com `POSSESSIO_ENROLL_DEVICES=on` (etapa 5 do assistente, arquivo de respostas, ou depois `sudo /opt/possessio/current/deploy/container/devices.sh setup --host ... --issuer https://... --audience ... --jwks https://... [--team-id ... --bundle-id ...] [--android yes]`), a pilha sobe também o `possessio-enroll`, único escritor do cadastro de aparelhos: ele confere o token do seu provedor de identidade, a prova DPoP e a atestação da plataforma, e emite o certificado do aparelho que a borda passa a exigir. Nada do seu provedor de identidade nem dos seus apps tem valor padrão: o assistente pergunta, o `devices.sh check` confere.

- **CA de aparelhos em arquivo:** uma CA P-384 desta máquina em `/etc/possessio/ca/devices/`; a chave chega ao serviço só como segredo 0400, e o serviço a recusa se for link, legível pelo grupo ou por outros, ou se não casar com o certificado. Vale 5 anos e é estendida com a mesma chave na subida quando faltam menos de 30 dias. A borda deixa de aceitar a CA interna como CA de aparelhos e passa a confiar nesta; uma CA de aparelhos sua já em `/etc/possessio/pki/envoy/device-ca.crt` fica como está, com aviso.
- **Rede:** os clientes chegam só pela borda, em `https://<POSSESSIO_ENROLL_DEVICES_HOST>/v1/`, com o WAF e os limites de taxa, sem o gate. A borda apaga o `X-Possessio-Device-Cert` que o cliente mandar e escreve o certificado que ela mesma validou; o serviço só aceita esse cabeçalho do certificado interno da borda. O listener do operador (revogação) fica no loopback dentro do contêiner e nunca é publicado. O serviço fala com o PostgreSQL por mTLS numa rede interna em que a borda não está, como o papel `possessio_enroll`, cuja senha vai ao `psql` pela entrada padrão, nunca na linha de comando.
- **Certificado público:** com `POSSESSIO_TLS=files`, o seu certificado precisa cobrir também o nome da matrícula.
- **Ainda não:** sem lista de revogação (CRL) dos certificados de aparelho; um aparelho revogado é recusado porque o gate lê o cadastro, não pelo certificado. step-ca como CA de aparelhos é a próxima fase.

`devices.sh status` mostra o estado; `devices.sh off` desliga (depois `apps.sh apply` para tirar a rota).

Para agir em um aparelho, copie o id dele na tela Aparelhos e rode, no servidor, `sudo devices.sh suspend ID` (recusado até o `resume ID`) ou `sudo devices.sh revoke ID` (definitivo, pergunta antes). Cada mudança fica na trilha do cadastro com o seu usuário do servidor; repetir o comando não muda nada. O gate lê o estado do aparelho a cada pedido, então, a partir do pedido seguinte, aparelho suspenso ou revogado é recusado nas rotas que exigem aparelho. O revoke não encerra as sessões do usuário no provedor de identidade nem o acesso a rotas que não exigem aparelho: isso só acontece com o Shared Signals configurado (`POSSESSIO_SSF_CONFIG`, que envia `session-revoked`); sem ele, encerre as sessões no provedor de identidade.

### Certificados internos

Os serviços da pilha conversam com certificados de uma CA interna, criada pelo assistente. Todo dia às 04:00 e a cada subida, os que têm menos de 30 dias são renovados por 365 dias com a mesma chave, e por isso os sensores continuam reconhecendo o coletor. O PostgreSQL e o Vault local recarregam; o Redis, o coletor, o Keycloak, o gate e a borda reiniciam, a borda por último. Acontece cerca de uma vez por ano e tira a aplicação do ar por alguns segundos; o reinício do Redis encerra as sessões de aplicação abertas.

A CA de uma instalação nova vale 10 anos. A partir de 90 dias do fim, a console e o `install.sh check` avisam. Abaixo de 30 dias ela é estendida sozinha, com a mesma chave, para a pilha não parar.

```sh
sudo /opt/possessio/current/deploy/container/certs.sh check                   # até quando cada um vale
sudo /opt/possessio/current/deploy/container/certs.sh renew                   # renova e aplica agora
sudo /opt/possessio/current/deploy/container/certs.sh rotate-ca --yes         # CA nova, com chave nova, e todos os certificados reemitidos
```

Rode o `rotate-ca` numa janela de manutenção: todos os serviços reiniciam. Se algum não voltar, a CA anterior volta sozinha; ela fica em `/etc/possessio/ca/old-<data>`. Sensores matriculados pela console não precisam de nada. Se a chave da CA vazou, use `rotate-ca --yes --drop-old`: o coletor passa a recusar também os sensores com certificado emitido à mão pela CA antiga. Certificados do SPIRE ou da CA da sua empresa não são tocados.

## 7. Limites conhecidos

- **Ensaio numa VM Ubuntu 24.04 amd64 (4 vCPU, 16 GB):** o `check` reconheceu sistema, kernel, Docker, Compose e memória e mostrou cada bloqueio com o motivo; o disco pedido foi de 73 GiB (por isso o mínimo de 80 GB); o `prepare --dry-run` listou atualização, sysctl, auditd, chrony, ufw e o endurecimento do Docker. Os testes offline do instalador passaram. O ensaio não reiniciou a máquina, não carregou AppArmor e não subiu as imagens.

- O instalador tem testes automáticos contra hosts simulados (em `sh` e `dash`) e foi homologado numa VM real Ubuntu arm64. Os caminhos de SELinux e `dnf` têm só os testes simulados; em amd64, só rodou o ensaio de `check` e `prepare --dry-run` acima. A conferência keyless das imagens da release ainda não rodou num host real. Faça um ensaio numa VM descartável igual à de produção antes da primeira instalação.
- Login com passkey e DBSC diante da aplicação legada existe como módulo, mas ainda não é montado pelo gate da instalação padrão.

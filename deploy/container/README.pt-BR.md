<!-- Copyright 2026 Under Protection · SPDX-License-Identifier: AGPL-3.0-only -->
# Entrega em contêiner da pilha de proteção (S-0040)

[English](README.md) · **Português (Brasil)**

Implementação de referência de [spec/suite/container-delivery.pt-BR.md](../../spec/suite/container-delivery.pt-BR.md)
(`BK-CD*`). A pilha (Envoy, WAF, gate, Redis, PostgreSQL) roda numa máquina própria na frente do servidor
web. O Keycloak é opcional: `install.sh apply --idp keycloak` grava `POSSESSIO_IDP=keycloak` e o `start.sh` passa a
somar o `compose.keycloak.yaml` (+4 GiB de memória; o `install.sh check` mostra o total). No padrão, o gate verifica a passkey e o
token vem do IdP do cliente. No servidor legado entra só o `possessio-sensor` (e, opcional, o fence), pelos pacotes de `go/sensor`.

| Caminho | O que é |
|---|---|
| `bootstrap.sh`, `wizard.sh`, `lib/ui.sh` | Comando de entrada (confere a assinatura antes) e o assistente de nove etapas com barras de progresso; `vault-local.sh` para quem não tem Vault |
| `apps.sh` | Aplicações protegidas a partir do `/etc/possessio/apps.env`: `check`, `render` (configuração do gate e da borda) e `apply` (mostra a diferença, guarda os anteriores, recria envoy, gate e console). A console prepara o arquivo; um admin roda o `apply` no servidor (BK-CD69) |
| `install.sh` | Instalador em POSIX sh. `prepare`: atualizações, reinício quando preciso, Docker Engine quando falta (pelo `docker-install.sh`), linha de base de hardening (pelo `host-prepare.sh`). `check`: o que este host consegue aplicar (`--json` para máquinas). `apply`: prepara o host para o perfil de produção do S-0011 |
| `host-prepare.sh` | `status`, `update`, `harden`, só para a máquina da proteção (BK-CD40..CD52) |
| `docker-install.sh` | `can-install`, `ensure`: sem Docker, instala o Docker Engine e o plugin Compose do repositório oficial do Docker com a impressão digital da chave conferida (Ubuntu 24.04, RHEL/Rocky/AlmaLinux 9); Docker existente só é conferido (BK-CD12) |
| `images/go-service.Dockerfile` | Serviços Go para `linux/amd64` e `linux/arm64` por compilação cruzada; alvos `gate`, `waf`, `telemetry`, `console`, `collector` |
| `build.sh` | `--check-bases` (toda base com as duas CPUs), build e push multiplataforma, `release.env` com digests |
| `enroll.sh` | Cadastro de servidores pela console: `setup` cria a CA mínima de matrícula (chave só no segredo do coletor), o diretório dividido entre coletor e console e o endereço do coletor no `host.env`; o `start.sh` então soma o `compose.enroll.yaml`. `status` mostra o endereço e o pin que a console exibe. O wizard roda o `setup`. |
| `telemetry-setup.sh` | Telemetria da instalação padrão (BK-T83, BK-T84): `ensure` (chamado pelo `start.sh` depois de verificar as imagens) cria uma vez os certificados, a chave de pseudônimo, a chave da trilha (com a própria imagem) e o `telemetry.json`; se não consegue, a pilha sobe sem telemetria e diz o motivo. |
| `certs.sh` | Certificados internos (BK-CR01 a BK-CR07): `renew` (timer diário, e a cada subida pelo `start.sh`) assina de novo os que têm menos de 30 dias, com a mesma chave, e recarrega ou reinicia só os serviços que precisam; `check` mostra a validade; `rotate-ca --yes` troca a CA interna e volta sozinho se um serviço não retornar |
| `devices.sh` | Matrícula de aparelhos, compose-enroll fase A (BK-CD75 a BK-CD79), desligada por padrão: `setup` confere as entradas do cliente (emissor, audiência e JWKS do provedor de identidade em https, Team ID e bundle id da Apple, Key Attestation do Android), grava no `host.env` com `POSSESSIO_ENROLL_DEVICES=on` e roda o `ensure`; `ensure` (chamado pelo `start.sh` com a matrícula ligada) cria uma vez a CA de aparelhos em arquivo, os segredos 0400, o certificado do `possessio-enroll` e a senha do `possessio_enroll`; `check`, `status`, `off`. O `start.sh` então soma o `compose.devices.yaml`, e o `apps.sh render` põe a rota da borda. Sem CRL; o step-ca é a fase B. |
| `units.sh` | Unidades do systemd que precisam chegar também a quem só atualiza: cópia do Tetragon, renovação diária e agente de operação. Chamado pelo `install.sh` e pelo `start.sh` (BK-CR05, BK-OP55). `units.sh auto-update` liga a atualização automática |
| `service-setup.sh` | Serviços da instalação padrão que alimentam telas da console: `ensure history` (chamado pelo `start.sh`) cria uma vez as chaves, o `history.json` e as pastas da história do aparelho (BK-DH21); `placeholders history` só deixa a pilha subir sem ela. `ensure csp` emite o certificado do serviço da política do navegador e acrescenta cada aplicação do `apps.env` em observação (BK-CP55) |
| `csp.sh` | Política do navegador na instalação em contêiner (BK-CP57): `status`, `draft`, `approve ARQUIVO QUEM MOTIVO`, `rollback QUEM MOTIVO` e `edge` (põe a borda no modo que a versão em vigor pede, BK-CP73; approve e rollback também), num contêiner descartável da imagem verificada |
| `guard.sh` | Contratos por aplicação (BK-CD83): `status`, `apply ARQUIVO`, `promote APP`, `demote APP`, `remove APP`, `undo` e `sign`. Monta e confere num contêiner descartável da imagem do gate; assina no host, com a chave do operador. |
| `egress.sh` | Guarda de saída (BK-CD84), opcional: `on`, `off`, `status`, `apply APP ARQUIVO`, `owners APP ARQUIVO`, `canary CLIENTE`, `promote APP`, `demote APP`, `remove APP` e `undo APP`. Registra respostas que levam dados de outro cliente; só bloqueia depois do `promote`. |
| `tetragon-log.sh` | Unidade `possessio-tetragon-log`: copia para a telemetria só os eventos da suíte do export do Tetragon do servidor (BK-T86) |
| `update.sh` | Atualização automática: `fetch` busca a release mais nova, confere a assinatura e oferece à guarda do `possessio-ops`; `exec` executa as trocas pedidas pela guarda (in-place, com volta); `status`. Timer e path do systemd com `install.sh apply --auto-update` ou, depois, `units.sh auto-update` |
| `bundle.sh` | Pacote determinístico do operador a partir de um commit, com `SHA256SUMS`; assinado com `cosign sign-blob` na release |
| `test/` | `run.sh`: casos contra hosts falsos (raiz num diretório, stubs), em `sh` e `dash`, mais shellcheck |

## Instalação guiada (um comando)

A instalação é feita no terminal, não na console. O comando de entrada confere a assinatura do pacote antes de
rodar qualquer coisa; o assistente atualiza o sistema, reinicia quando precisa, endurece, pergunta o que proteger,
instala, verifica cada imagem e termina com o link de uso único para a passkey do primeiro administrador.

```bash
# baixe possessio-install.sh e possessio-install.sh.sigstore.json e confira com cosign verify-blob
#   (os comandos exatos estão na seção Instalação do README raiz)
sudo sh possessio-install.sh --version <v> --release-url https://<release> \
     --identity '<regex da identidade do CI>' --issuer https://token.actions.githubusercontent.com
# rede isolada: ainda não suportada nesta versão (a release não publica chave pública nem pacote com imagens)
# automação:     ... -- --answers respostas.env      (o assistente salva um em /var/lib/possessio-install)
```

Cada chave do arquivo de respostas, os valores aceitos, os padrões e um exemplo completo estão em
[Arquivo de respostas](../../docs/pt-BR/self-install.md#arquivo-de-respostas-instalação-sem-perguntas).

Com terminal é interativo, com barras de progresso por etapa; sem terminal (pipe, CI) imprime linhas simples. Os
sistemas aceitos são uma lista fechada (spec BK-CD11); fora dela, recusa sem opção de forçar. Só Docker
Engine: o Podman com Compose não aplica os perfis seccomp da borda (BK-CD67).
Sem Docker, o `install.sh prepare` e o assistente instalam o Docker Engine e o plugin Compose do repositório oficial
do Docker (`docker-install.sh`: Ubuntu 24.04 e RHEL, Rocky e AlmaLinux 9, amd64 e arm64; chave do repositório conferida
pela impressão digital fixada antes de valer; nenhum script baixado é executado). Docker existente só é conferido,
nunca atualizado nem trocado; abaixo do Engine 20.10 ou do Compose 2.20 o instalador para e diz o que atualizar.
`POSSESSIO_DOCKER_INSTALL=no` desliga a instalação automática.

## Fluxo do operador

```bash
cosign verify-blob --bundle possessio-stack-<v>.tar.gz.sigstore.json \
  --certificate-identity-regexp '<identidade do CI>' --certificate-oidc-issuer '<emissor>' possessio-stack-<v>.tar.gz
tar -xzf possessio-stack-<v>.tar.gz && cd possessio-stack-<v>
sudo deploy/container/install.sh prepare          # saída 3 = reinicie e rode de novo
sudo deploy/container/install.sh check
sudo deploy/container/install.sh apply --install-cosign --systemd \
  --signer-issuer https://token.actions.githubusercontent.com --signer-identity '<identidade do CI>'
# segredos (Vault Agent) e certificados internos (SPIRE ou a CA da empresa), como em deploy/hardening
sudo /opt/possessio/current/deploy/hardening/compose/start.sh
```

O que o instalador decide por host:

| Host | LSM usado | Borda |
|---|---|---|
| Ubuntu, Debian, SUSE com AppArmor | `apparmor=possessio-default`, `possessio-envoy`, `possessio-waf` em enforce | seccomp + AppArmor (sem `exec`) |
| RHEL, Rocky, Alma, Oracle, Fedora, Amazon Linux 2023 com SELinux em enforcing | `label=type:container_t`, contextos `container_file_t` | seccomp + SELinux MCS (sem tipo próprio ainda) |
| SELinux em permissive, Docker sem `selinux-enabled`, sem LSM | recusado (`--accept-no-lsm` registra o risco) | só seccomp |
| Runtime rootless | recusado com AppArmor; aviso com SELinux | — |
| `armv7`, `i386`, outras CPUs | recusado (use os pacotes do sensor) | — |

## Pacote de suporte (S-0068)

Na console, **Pacote de suporte** baixa um `.zip` (`AAAA-MM-DD_HH-MM_Possessio_vN.N.zip`) com os principais logs da aplicação e do Possessio, sem segredos e com dados pessoais em pseudônimos, um `resumo.json` com as recusas agrupadas por rota e motivo e um `LEIA-ME.md` com pergunta pronta para uma IA. A saída dos contêineres chega à console pelo `support-spool.sh` (timer `possessio-support-spool.timer`, a cada 5 minutos, ligado pelo `apply --systemd`; sem systemd, `sudo deploy/container/support-spool.sh enable` ou agende `run`). Para incluir contêineres da aplicação, ponha os nomes em `POSSESSIO_SUPPORT_CONTAINERS` no `/etc/possessio/host.env`; para arquivos de log da aplicação, monte-os só para leitura na console e passe `-support-log nome=/caminho`.

A configuração, o banco, o Vault local, a trilha e os logs têm backup pelo `backup.sh` ([config-backup.pt-BR.md](../../spec/suite/config-backup.pt-BR.md)): o `apply` cria as chaves e o `apply --systemd` também liga o `possessio-backup.timer`, que confere de hora em hora e grava cópias cifradas em `/srv/possessio/backup`. Tire a chave de recuperação do servidor com `sudo deploy/container/backup.sh key-saved`; restaure com `backup.sh restore CHAVE CÓPIA`. No mesmo servidor o banco e o Vault só voltam com `--with-data`.

## Homologação (2026-11-29)

Uma VM ARM64 com Ubuntu 22.04 de abril de 2022, nunca atualizado, e o Docker da distribuição: o `prepare` aplicou 359
atualizações, parou pedindo o reinício (kernel 5.15.0-25 → 5.15.0-204) e depois aplicou a linha de base; o `check`
liberou o host; o `apply` carregou os perfis AppArmor em enforce (primeira vez num kernel real) e instalou o cosign com
o checksum fixado. As imagens foram construídas para arm64 na VM, assinadas com uma chave de laboratório e verificadas
pelo `start.sh` (`key-offline`); Envoy, WAF e gate subiram em mTLS com a chave de asserção no Vault Transit, Redis e
PostgreSQL em mTLS; uma requisição sem prova foi recusada pelo gate depois que o WAF marcou a injeção de SQL nela. Um
servidor legado Ubuntu 16.04 com DVWA recebeu o sensor pelo `.deb`, e o coletor aceitou os lotes assinados. Os cinco
defeitos achados ali estão corrigidos nesta branch (ver o §7 da spec).

**Não rodado aqui:** Podman, SELinux e os caminhos de dnf, zypper e apk em hosts reais (só hosts falsos); um host
amd64; políticas standalone do Tetragon num agente real; a imagem Keycloak da suíte na VM (a imagem oficial por digest
ocupou a referência do Compose).

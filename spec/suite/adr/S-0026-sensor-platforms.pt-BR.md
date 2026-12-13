# S-0026 · Sensor e fence em mais CPUs e distribuições, autocontidos, com pacotes nativos

[English](S-0026-sensor-platforms.md) · **Português (Brasil)**

- Status: **aceito** em 2026-11-29 (pedido do mantenedor; as escolhas abaixo são da implementação e podem ser revistas) · estende S-0016 e S-0017
- Contexto: o mantenedor pediu que o `possessio-sensor` suporte arm, i386 e amd64 e as distribuições populares (Oracle Linux, Amazon Linux, Ubuntu, Debian, RHEL, CentOS e outras), e que seja **autocontido**: não pode depender de outro pacote no host, como um runtime Python. O S-0016 já fazia do sensor um binário Go estático; faltavam a lista de CPUs, os pacotes que cada distribuição instala nativamente e um teste que prove as duas coisas em sistemas limpos.
- Decisão:
  1. **CPUs** (BK-N15): `modern` para linux/amd64, linux/386, linux/arm64 e linux/arm v7 (hard float); `legacy-linux` só para amd64 e 386 (host de kernel 2.6.32 em arm não é alvo); Windows amd64 nas duas camadas de Windows. A toolchain do `modern` é o piso da CI, Go 1.27.4; as camadas legadas mantêm a sua (S-0015 §4, BK-N13).
  2. **Autocontido** (BK-N16): um ELF estático por CPU, `CGO_ENABLED=0`, sem interpretador e sem biblioteca exigida; roda num sistema de arquivos vazio. O sensor nunca inicia outro programa. O fence inicia só a ferramenta de firewall do próprio host (`nft`, `iptables`, `netsh`), que é o próprio firewall; um host sem ela é recusado no início. Os scripts de instalação usam só `/bin/sh` e o `useradd` do sistema base ou o `adduser` do BusyBox. Nenhum pacote declara dependência.
  3. **Pacotes** (BK-N17): `deb`, `rpm`, `apk` e `tar.gz` para toda CPU `modern`; para `legacy-linux`, um `rpm` `el6` e um `tar.gz`. Gerados pelo `possessio-pkg`, parte do módulo, só com a biblioteca padrão, determinísticos a partir do `SOURCE_DATE_EPOCH`. Nada é iniciado na instalação; a remoção do fence apaga as regras dele.
  4. **Matriz** (BK-N18): a cada versão, os dois pacotes são instalados com a ferramenta da própria distribuição em contêineres limpos das distribuições e CPUs listadas (arm por emulação QEMU de usuário), rodam um ciclo como usuário sem privilégio até um coletor, são removidos, e os dois binários rodam num sistema de arquivos vazio.
- Alternativas rejeitadas:
  - nFPM ou outro empacotador de terceiros: mais uma cadeia de suprimentos na liberação por algumas centenas de linhas de código de formato; o download de ferramenta de build também foi recusado no ambiente de desenvolvimento.
  - `rpmbuild`, `dpkg-deb` e `abuild` das próprias distribuições em contêineres: um build que depende de imagens mutáveis.
  - Build com ligação dinâmica, ou um runtime de script: contradiz o requisito.
  - Um `deb` legado para o Debian 6: hosts Debian com kernel 2.6.32 usam o `tar.gz`.
- Consequências: os pacotes não são assinados; a liberação assina o `SHA256SUMS` e cada arquivo com cosign (S-0012), e um repositório assinado fica para depois (ST-200). Os contêineres compartilham o kernel do host: a matriz prova o espaço de usuário, não o piso de kernel, que continua com o NT-20. Ameaças novas ST-200 a ST-205.

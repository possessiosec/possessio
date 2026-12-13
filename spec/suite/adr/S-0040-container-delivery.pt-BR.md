# S-0040 · Entrega da pilha de proteção em contêiner, com um instalador que atualiza e endurece o host antes

[English](S-0040-container-delivery.md) · **Português (Brasil)**

- Status: **aceita** pelo mantenedor em 2026-11-29 quanto à forma de entrega (contêineres assinados e um instalador para várias distribuições e CPUs; `.ova` e pacote nativo adiados), à trava do sistema operacional (atualizar, reiniciar, endurecer, só então instalar) e à variante A do servidor legado (cartões de decisão); as demais escolhas abaixo são propostas e reversíveis.
- Contexto: a pilha de proteção roda numa máquina própria na frente do servidor web; só o sensor e o fence opcional entram no host legado, e já saem como pacotes para toda CPU e distribuição (S-0026). O perfil do S-0011 supõe um host que aplica AppArmor ou SELinux e seccomp, e um sistema operacional em dia; nada conferia nenhum dos dois.
- Decisão: [container-delivery.pt-BR.md](../container-delivery.pt-BR.md), `BK-CD01..CD52`. (1) Toda imagem da suíte para `linux/amd64` e `linux/arm64`, construída sem emulação de CPU. (2) O `install.sh` decide o LSM pelo que o runtime aplica, recusa host sem LSM salvo aceite escrito do operador, e grava as decisões em `host.env`, lido pelo `start.sh`; o arquivo Compose é o mesmo em todo host. (3) O `prepare` aplica todas as atualizações pendentes, para pedindo reinício quando o kernel mudou, aplica uma linha de base de hardening, e o `apply` recusa até tudo isso estar em vigor. (4) Um modo de confiança `key-offline` para rede isolada.
- Variante 1, Podman (decidida pelo mantenedor em 2026-11-30: só Docker):
  - **Só Docker na máquina da proteção**; o Podman é recusado com o motivo. A homologação mostrou que o Podman com Compose v2 não aplica os perfis seccomp da borda e recusa a opção `uid` do tmpfs do PostgreSQL.
  - Depois, só se um cliente pedir: Podman por unidades Quadlet, que recebem os perfis seccomp pelo caminho.
  - Recusadas: `podman-compose` (suporte parcial a condições de saúde e segredos) e Podman com o seccomp padrão dele na borda (a borda perde o perfil próprio).
- Variante 2, host sem LSM ativo:
  - **A (na spec)**: recusado salvo `--accept-no-lsm`, gravado com a data.
  - B: só aviso. Parece protegido e não está.
- Variante 3, servidor legado (decidida pelo mantenedor: A):
  - **A**: o sensor só relata atualizações pendentes e versões que não recebem mais correção; nada é alterado nesse host.
  - B: a mesma trava da máquina da proteção. Recusada: forçar atualização pode quebrar a aplicação legada.
- Alternativas rejeitadas: appliance virtual como única entrega (mais um sistema operacional para o projeto corrigir, não serve a plataformas gerenciadas); instalar Docker ou Podman pelo instalador (imagens base e contratos de suporte são do operador); depender de documentação para a linha de base do host (o padrão é o que é entregue).
- Consequências: regras `BK-CD*`; ameaças ST-360..ST-369; o `start.sh` lê `host.env` e `release.env`; o Compose de produção pega o LSM por zona de variáveis cujo padrão é AppArmor; uma homologação num Ubuntu 22.04 nunca atualizado achou e corrigiu cinco defeitos, dois deles no perfil do S-0011, que nunca tinha subido inteiro.
- Risco residual: em host SELinux a borda não tem a negação de `exec` do perfil AppArmor (ST-364); o `key-offline` não tem log de transparência (ST-366); a linha de base é um subconjunto do CIS Nível 2.

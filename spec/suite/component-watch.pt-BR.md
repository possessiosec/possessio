# Vigia de componentes e troca provada

[English](component-watch.md) · **Português (Brasil)**

> Rascunho 0.1.0 · implementado em `go/advisory`, `go/cmd/possessio-advisory` e `deploy/hardening/component-swap.sh`; agendado por `.github/workflows/advisory-components.yml`, rodado localmente com `deploy/hardening/component-watch.sh`. Estende [envoy-advisory-watch.pt-BR.md](envoy-advisory-watch.pt-BR.md) (fontes, decisão e prazos, `BK-EX61..EX66`) a tudo o que a suíte fixa. Onde as duas línguas diferirem, vale o inglês.

## 1. Por quê

A atualização automática do cliente traz as imagens da release da suíte e nada mais. Um componente de terceiros só anda quando uma release da suíte fixa um mais novo. Por isso o vigia fica aqui: percebe que um componente fixado tem aviso ou versão nova, escreve a troca e a prova com as imagens de verdade antes de pedir revisão a alguém.

## 2. O que é vigiado

Toda linha de `deploy/hardening/images.lock` pertence a exatamente um componente da tabela em `go/advisory/components.go`; uma linha sem dono faz a rodada falhar. Tetragon (`deploy/container/base-install.sh`) e cosign (`tools/ci/versions.env`) são fixados fora do lockfile e também estão na tabela.

| Componente | Sinal de segurança | Sinal de rotina |
|---|---|---|
| Envoy, Tetragon, Keycloak, Vault, SPIRE, spiffe-helper, step-ca | avisos do repositório do projeto, base de avisos do GitHub para os pacotes dele, e notas de release | release mais nova da linha fixada, ou a mesma tag refeita |
| cosign | os mesmos | só relatado, nunca trocado (§4) |
| Redis, PostgreSQL, imagens de base | nenhum próprio: a imagem é refeita sob a mesma tag | o digest para onde a tag aponta agora |

A biblioteca padrão e os módulos do Go são cobertos por `govulncheck` e OSV-Scanner na CI, não aqui.

## 3. Rodadas

De 6 em 6 h o vigia lê só avisos. Uma vez por semana lê também a rotina. A rotina nunca muda de linha (`MAJOR.MINOR`). A correção de segurança dentro da linha fixada é proposta primeiro, mesmo quando outro aviso só foi corrigido numa linha mais nova; o relatório diz então o que continua aberto. Quando a correção da linha não tem imagem pública, é proposta a versão que resolve tudo, e a mudança de linha é dita.

As saídas são as do BK-EX63, mais a 13: só rotina a propor. Uma fonte que não abre marca o componente como `NÃO CONFERIDO` e a rodada segue; a saída é 1, a não ser que outro componente tenha aviso pendente ou vencido, que vem antes.

## 4. A troca

O plano guarda, por componente, a tag e o digest antigos e novos. O `apply` o transforma em diff sem ler a rede: a linha do lock, toda cópia `imagem:tag@digest` e, no Tetragon, a versão e os dois SHA-256 (do digest que o GitHub calcula para cada pacote da release). Uma cópia do digest antigo em qualquer outra forma é erro, porque meia troca roda duas versões. `CHANGELOG.md`, resultados gravados e dados de teste ficam como estão.

O cosign é relatado e nunca trocado. Um `update.sh` já instalado exige a versão exata do cosign com que saiu; um pin novo sem o binário novo no servidor pararia a atualização automática desse cliente.

## 5. A prova

Cada troca é aplicada sozinha e provada sozinha, pelo `component-swap.sh`, com as imagens de verdade:

- toda imagem: a nova existe para amd64 e arm64 se a antiga existia, abre sem root, rede, escrita nem capacidade, e diz a versão da tag;
- Envoy e Redis: a prova em TLS mútuo com o gate de verdade (`test/mtls.test.sh`), incluído o Envoy validando a configuração de produção;
- PostgreSQL: a mesma prova, mais o caso do cliente instalado: a imagem nova abre e lê os dados gravados pela antiga, a versão da ordenação de texto não mudou, e a antiga abre os dados de novo depois de a nova gravar. Versão maior nova reprova aqui: pede migração, não troca;
- Tetragon: os pacotes conferem com o SHA-256 novo e têm só os caminhos que o `base-install.sh` aceita. Carregar as políticas num kernel de verdade não faz parte desta prova.

Depois rodam os testes do hardening, do instalador e do Go na árvore trocada. Só os componentes que passaram entram no patch; os que falharam são nomeados na issue.

O job que abre as imagens novas não tem permissão de escrita nem segredo. O que escreve a issue não abre imagem e só aproveita do outro o nome dos componentes que passaram; ele refaz o patch a partir do plano, com cada campo conferido. Só quem revisa faz commit, e o pin novo chega ao cliente por uma release assinada da suíte, com canário e volta (S-0012).

## 6. Requisitos (`BK-EX67..EX72`)

| ID | Requisito |
|---|---|
| BK-EX67 | Toda linha do lockfile pertence a exatamente um componente vigiado; a que não pertence faz a rodada falhar. |
| BK-EX68 | Os avisos vêm do repositório do projeto e da base de avisos, só para os pacotes do próprio projeto; fonte que falha é dita por componente e nunca esconde o alarme de outro. |
| BK-EX69 | A rotina (versão nova da linha, imagem refeita) é lida uma vez por semana, nunca muda de linha e tem saída própria. |
| BK-EX70 | O Tetragon anda com os dois SHA-256 ou não anda; o cosign é só relatado. |
| BK-EX71 | A troca move a linha do lock e toda cópia juntas, não toca no histórico e recusa uma cópia que não consegue reescrever. |
| BK-EX72 | A troca só é proposta depois que o `component-swap.sh` passa com as imagens de verdade; o PostgreSQL tem de abrir os dados antigos e voltar. |

## 7. Ameaças

| ID | Ameaça | Tratamento | Regras | Nível |
|---|---|---|---|---|
| ST-1220 | Uma falha num componente fixado que não é o Envoy passa despercebida: componente que ninguém vigia, projeto que publica fora do repositório, ou fonte fora do ar enquanto a rodada diz "nada pendente" | A tabela tem de cobrir o lockfile; duas fontes de aviso mais as notas de release; fonte não lida é dita e sai 1. Resíduo: Redis, PostgreSQL e imagens de base não têm aviso próprio aqui, então a correção neles espera até uma semana pela rodada de rotina; falha sem aviso não é vista | BK-EX67..EX69 | Médio |
| ST-1221 | O próprio vigia vira a entrada: imagem envenenada roda no job que escreve, plano adulterado escreve outra coisa no repositório, ou a troca quebra os dados de quem já instalou | O job que abre imagens não escreve e não tem segredo; o plano é lido em formas fechadas e o patch é refeito dele; sem commit e sem push; PostgreSQL provado sobre dados antigos, com a volta; o token do GitHub nunca vai a um registry. Resíduo: imagem envenenada publicada pelo próprio projeto, com a tag certa, passa; quem revisa vê o digest e a fonte | BK-EX70..EX72 | Médio |

## 8. Testes

`go test ./advisory ./cmd/possessio-advisory` (sem rede) cobre BK-EX67..EX71 e a leitura do plano; a árvore de verdade é usada para conferir que nenhum digest antigo sobra. O `component-swap.sh` precisa de Docker e roda no job agendado; foi exercitado com imagens públicas: PostgreSQL 17.5 para 17.6 passa, 16.9 para 17.5 é recusado com o motivo, e Vault, step-ca e a imagem de eco passam.

O workflow `advisory-components.yml` passa no actionlint, mas ainda não rodou no GitHub Actions: o primeiro run agendado ou manual é o teste dele (limites da API, a matriz com imagens de verdade, a issue que ele escreve). O job que roda as imagens novas não restaura nem salva cache do Go, para uma imagem não deixar cache de módulos envenenado para a CI da main.

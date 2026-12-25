# Vigia de avisos do Envoy

[English](envoy-advisory-watch.md) · **Português (Brasil)**

> Rascunho 0.1.0 · implementado em `go/advisory` e `go/cmd/possessio-advisory`; agendado por `.github/workflows/advisory-components.yml` ([component-watch.pt-BR.md](component-watch.pt-BR.md)), rodado localmente com `deploy/hardening/component-watch.sh`. Parte de [edge-vulnerability-response.pt-BR.md](edge-vulnerability-response.pt-BR.md) (prazos `BK-EX50`, `BK-EX51`) e do lockfile de imagens de [hardening.pt-BR.md](hardening.pt-BR.md) (`BK-H21`, `BK-H24`). Onde as duas línguas diferirem, vale o inglês.

## 1. Por quê

A borda roda o Envoy fixado em `deploy/hardening/images.lock`. Os prazos do BK-EX50 só ajudam se alguém perceber o aviso. Até aqui uma pessoa tinha de ler a página de segurança do Envoy, comparar com o pin à mão e escrever a troca. O vigia faz a leitura e a comparação e escreve a troca para revisão. Nunca a aplica: a imagem continua pela release assinada e pelo canário do S-0012.

## 2. Fontes

- Os avisos de segurança publicados no GitHub de `envoyproxy/envoy` (API REST, todas as páginas, paginação por cursor). Por aviso: id, CVE, severidade, CVSS, publicação, retirada, e cada `vulnerable_version_range` com seus `patched_versions`.
- As 100 releases mais recentes de `envoyproxy/envoy` no GitHub: tag, publicação e notas (marca de segurança: uma linha "security fixes" ou um id de CVE).
- Com `-resolve`, o registry do Docker Hub, só para o digest das tags novas (token anônimo de leitura, HEAD no manifesto).

Os endereços são constantes. O `Link` da paginação é reduzido ao cursor e a próxima URL é remontada a partir da constante, então uma resposta não consegue apontar o vigia para outro host. Nenhum redirecionamento é seguido; cada página tem teto de 8 MiB e passa pelo parser JSON estrito. Um membro que o vigia usa com tipo errado recusa a fonte inteira. Fonte vazia é erro, nunca "nada pendente".

## 3. Decisão por aviso

Para cada versão do Envoy fixada (no lockfile e em todo arquivo que o copia):

1. Uma versão corrigida na mesma linha (`MAJOR.MINOR`) decide sozinha: abaixo dela é afetada, com essa versão como correção mínima; nela ou acima não é afetada. As faixas do GitHub muitas vezes ignoram backports (`<1.40.0` com `1.36.12` corrigida), então a faixa só decide quando a linha não tem versão corrigida.
2. Uma linha mais nova que toda versão corrigida conta como corrigida (foi cortada depois da correção).
3. Senão decide a faixa (termos separados por vírgula ou espaço, todos têm de valer). Um pin dentro da faixa sem correção na linha é afetado sem correção na linha.
4. Sem versão corrigida e sem faixa legível, o aviso fica indeciso e vai para triagem. `deploy/hardening/advisories-triaged.txt` lista avisos que uma pessoa já julgou (`<id GHSA> <motivo>`); ele só cala aviso indeciso, nunca um que os dados mostram afetando o pin.

Das notas de release:

- uma release mais nova da linha fixada com marca de segurança fica pendente, severidade desconhecida;
- uma linha fixada fora das 4 linhas mais novas está fora de suporte (triagem);
- releases de segurança em linhas mais novas mais de 72 h depois da última release da linha fixada são uma correção que pode nunca chegar a ela (triagem).

O alvo é a menor versão corrigida acima do pin que resolve todo aviso pendente e toda release de segurança, tirada das versões que eles citam.

## 4. Prazos e saída

O relógio começa na publicação. Crítica 72 h (o vigia não sabe se a falha é explorada ou alcançável pela borda, então usa a faixa mais estrita do BK-EX50 e deixa o rebaixamento para uma pessoa), alta e desconhecida 7 d, média 30 d, baixa sem prazo.

| Saída | Significado | Job |
|---|---|---|
| 0 | nada pendente | verde |
| 10 | pendente dentro do prazo | issue com o relatório e o patch |
| 11 | algum prazo venceu | issue, e o job falha (alarme) |
| 12 | triagem | issue com o relatório |
| 1 | uma fonte ou arquivo não pôde ser lido | job falha |

## 5. O patch

Com `-patch ARQ` o vigia escreve um diff unificado que troca as linhas do Envoy no lockfile (tag e digest) e toda cópia `envoyproxy/envoy:<tag>@<digest>` nos arquivos de pin do `envoy-pin.test.sh`, e nada mais. Sem digest resolvido, o lockfile recebe `-` e as cópias perdem o `@digest`: o portão de formato de `pin-digests.sh --verify-format` e os testes de digest recusam isso até alguém resolver. O workflow tem só `contents: read` e `issues: write`; não consegue fazer push nem abrir pull request.

## 6. Requisitos (`BK-EX61..EX66`)

| ID | Requisito |
|---|---|
| BK-EX61 | O vigia lê só os endereços públicos fixos (avisos, releases e, com `-resolve`, o registry), segue só o cursor da paginação, não segue redirecionamento, limita cada página, usa o parser estrito e trata fonte ilegível ou vazia como erro. |
| BK-EX62 | Por aviso e versão fixada: versão corrigida na mesma linha decide antes da faixa; linha mais nova que toda correção está corrigida; senão a faixa; sem dado fica indeciso. Prazo a partir da publicação: crítica 72 h, alta e desconhecida 7 d, média 30 d. |
| BK-EX63 | Saída 10 pendente, 11 prazo vencido, 12 triagem, 0 nada, 1 erro; o job agendado abre ou atualiza uma issue por tipo e falha no 11. |
| BK-EX64 | As notas de release contam: release de segurança na linha fixada fica pendente; linha fora das 4 mais novas está fora de suporte; releases de segurança em linhas mais novas mais de 72 h depois da última da linha são sinalizadas. |
| BK-EX65 | O patch troca tag e digest juntos, só nas linhas do Envoy do lockfile e nas cópias; digest não resolvido fica visível e reprova no portão de formato; o vigia não aplica, não faz commit e não faz push. |
| BK-EX66 | O arquivo de triagem só cala aviso indeciso, cada um com motivo; linha malformada faz a rodada falhar. |

## 7. Ameaça

| ID | Ameaça | Tratamento | Regras | Nível |
|---|---|---|---|---|
| ST-770 | Um aviso do Envoy que afeta a versão fixada passa despercebido além do prazo do BK-EX50, ou o vigia é levado a não dizer nada (API alterada, página vazia, redirecionamento para outro host, entrada de triagem que cala um aviso real) | Leitura agendada de 6 em 6 h; parser estrito com recusa em tipo errado; fonte vazia é erro; paginação só por cursor e sem redirecionamento; triagem só para aviso indeciso, com motivo, sob revisão; prazo vencido derruba o job. Resíduo: falha corrigida sem aviso e sem marca de segurança nas notas não é vista; o prazo começa na publicação, não no aviso privado ao mantenedor; a severidade vem do GitHub, não da exposição da suíte | BK-EX61..EX66 | Médio |

## 8. Testes

`go test ./advisory ./cmd/possessio-advisory`, com fixtures tiradas dos dados públicos do Envoy e sem rede:

1. O pin de hoje (1.36.13): nenhum aviso o afeta; a linha está fora de suporte e linhas mais novas tiveram releases de segurança depois da última dela; saída 12 (BK-EX61, BK-EX64).
2. Rodado como se fosse 2026-10-12, a 1.36.11 tem um aviso alto e um médio dentro do prazo e uma release de segurança da própria linha; alvo 1.36.12; saída 10 (BK-EX62, BK-EX63).
3. Rodado como se fosse 2026-10-24, o alto passou do prazo; saída 11; o crítico recebe 72 h a partir da publicação (BK-EX63).
4. A tabela de decisão: backport antes da faixa, linha mais nova, faixa aberta, faixa separada por espaço, faixa de commits indecisa (BK-EX62).
5. O parser estrito recusa tipo errado, id e data malformados, membro duplicado (BK-EX61); a paginação ignora host estranho no `Link`; redirecionamento, resposta diferente de 200 e cursor malformado são erro.
6. O patch: diff exato com digest resolvido; `-` e sem `@digest` quando não resolvido; digest malformado recusado; repositório intacto (BK-EX65). O diff aplica com `git apply` numa cópia dos arquivos de pin reais.
7. O arquivo de triagem cala um aviso indeciso e não um que afeta; linha sem motivo falha (BK-EX66).

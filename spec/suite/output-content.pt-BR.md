# Guarda de saída, conteúdo por conta (`BK-QC`)

[English](output-content.md) · **Português (Brasil)**

> Rascunho 0.1.0 · 2026-11-29 · decisão [S-0038](adr/S-0038-output-content.pt-BR.md) (**proposta**). Implementação em `go/egress` e `go/cmd/possessio-egress`.
>
> **Uma guarda de saída, duas metades.** [output-ceilings.pt-BR.md](output-ceilings.pt-BR.md) (S-0034, aceita) é a metade de volume: quanto cada rota e cada aparelho recebe (`BK-Q`). Esta spec é a metade de conteúdo: de quem é o dado numa resposta (`BK-QC`). As duas dividem o sujeito (BK-Q34: aparelho validado, depois sessão vinculada; esta metade nunca usa o endereço do cliente, porque conteúdo precisa de uma conta), os modos `monitor` e `enforce` e a trilha de eventos (S-0019). O vínculo de sessão do BK-QC12 é a "sessão vinculada" do BK-Q34. O `possessio-egress` é o processo no caminho da resposta; a medida A do BK-Q30 (bytes de uma resposta) também fica nele e é o próximo passo depois desta metade (§8). Método adaptado do teste metamórfico de autorização (não-interferência entre contas, necessidade de credencial, solidez de um lado só); aqui ele roda no tráfego real em vez de em execuções de teste pareadas.

## 1. Por quê

Todo o resto da suíte olha o que **entra**. Um atacante que já tem uma sessão válida, ou um agente de IA usando uma sessão roubada, não precisa mandar nada que um contrato ou uma assinatura recuse: ele pede `GET /accounts/1001`, depois `1002`, depois `1003`. O backend legado tem a checagem de autorização quebrada (IDOR, autorização ausente), então toda resposta é um `200` bem formado. O estrago está na **resposta**: o dado de outro cliente sai do servidor.

O `possessio-egress` confere a resposta contra a identidade que o gate já verificou. Ele não conhece a política de acesso da aplicação e nunca tenta aprendê-la. Confere relações que **toda política correta** satisfaz, seja ela qual for:

| Relação | Vale quando | O que uma violação quer dizer |
|---|---|---|
| `cross_account` | A resposta para a conta A não traz marcador de outra conta | O backend entregou para A o registro de outra conta |
| `credential_necessity` | A resposta a um pedido sem identidade não traz marcador de conta | Dado de conta sai sem login |
| `owner_field` | Numa resposta JSON, o campo de dono declarado é A (ou um apelido de A) | O registro é de outra pessoa |

Um marcador é um **canário**: um valor aleatório que o operador planta no registro de uma conta (um campo de contato a mais, uma coluna oculta, uma linha isca) e cadastra como daquela conta. Só a Possessio e o operador o conhecem. O backend o serve como dado comum.

**A solidez é de um lado só, por construção.** Um canário de B numa resposta para A prova que o dado de B chegou a A, sem falso positivo desde que o canário seja único e esteja cadastrado para o dono certo (o carregador recusa valor repetido ou curto, BK-QC21). Uma resposta que passa não prova nada: só quer dizer que nenhum marcador plantado apareceu. Não existe veredito de "seguro".

## 2. Quem faz o quê

| Camada | Decide sobre | Vê |
|---|---|---|
| `possessio-waf` | Assinaturas de ataque no pedido | Pedido |
| Gate e guard | Identidade, posse, contrato do pedido | Pedido |
| **`possessio-egress`** | **De quem é o dado na resposta** | **Resposta, mais a identidade verificada do pedido** |
| Backend | Autorização e regras de negócio | Pedido |

O `possessio-egress` nunca muda um pedido além de tirar o `accept-encoding` nas rotas cobertas (BK-QC14) e nunca edita o corpo de uma resposta: deixa passar ou troca por uma recusa.

## 3. Posição e identidade (`BK-QC1x`)

```mermaid
flowchart LR
    c["Cliente"] --> e["Envoy"]
    e -- "ext_proc" --> w["possessio-waf"]
    e -- "ext_authz" --> g["gate + guard<br/>assina possessio-context"]
    e -- "ext_proc: cabeçalhos do pedido,<br/>cabeçalhos + corpo da resposta" --> o["possessio-egress"]
    e --> b[("Backend legado")]
    o -. "eventos, sem valores" .-> t["telemetria"]
```

| ID | Regra |
|---|---|
| BK-QC10 | O `possessio-egress` é um processo separado, um servidor `ext_proc` do Envoy cujo filtro vem **depois** do `ext_authz`, para que a fase de pedido veja os cabeçalhos que o gate acrescentou. |
| BK-QC11 | A identidade vem da asserção `possessio-context` assinada pelo gate (sujeito `sub`, aparelho `device_id`), verificada com o JWKS do gate, emissor, audiência, vida e um cache de repetição próprio (o verificador de `go/pcontext`). Cabeçalhos `x-possessio-*` em texto nunca valem; um pedido cujo contexto não verifica fica sem identidade. |
| BK-QC12 | Em aplicação web legada com login próprio (sem token, sem contexto), a identidade pode vir de um **vínculo de sessão**: o operador declara a rota de login, o campo do formulário com o nome do usuário, o nome do cookie de sessão e o redirecionamento que quer dizer sucesso. Quando um pedido de login recebe essa resposta de sucesso, o `possessio-egress` liga o cookie de sessão (guardado só como HMAC com chave do processo) ao nome do usuário, por no máximo a vida de sessão configurada (padrão 8 h, teto 24 h). Login que falha não liga nada; um novo login bem-sucedido troca o vínculo. Havendo os dois, o contexto vale sobre o vínculo de sessão. |
| BK-QC13 | O Envoy manda os cabeçalhos do pedido e da resposta (`SEND`). O `possessio-egress` pede o corpo da resposta em buffer só nas rotas cobertas e o corpo do pedido em buffer só na rota de login, com `mode_override` (`allow_mode_override: true`, `allowed_override_modes` limitado a esses dois). As outras rotas pagam só as idas e voltas de cabeçalho. |
| BK-QC14 | Nas rotas cobertas o `possessio-egress` tira o `accept-encoding` do pedido (a única mutação permitida: `mutation_rules` com `allow_expression: "^accept-encoding$"`, `disallow_system: true`), para que o backend responda sem compressão. Uma resposta coberta que ainda venha codificada (`content-encoding` diferente de `identity`) é **ininspecionável**: recusada em `enforce`, registrada como bloqueio hipotético em `monitor`. |
| BK-QC15 | O corpo da resposta nas rotas cobertas é inspecionado até 1 MiB (aceita de 64 KiB a 16 MiB). Maior que isso é ininspecionável (BK-QC14). Falha fechada: `failure_mode_allow: false`; um stream que ele não consegue ler (sem `:path`, corpo parcial) é recusado em qualquer modo. |

## 4. Canários e donos (`BK-QC2x`)

| ID | Regra |
|---|---|
| BK-QC20 | O arquivo de donos (`owners.json`) lista canários `{ "value", "owners": [...] }`, `aliases` opcionais por sujeito (ids de dono do registro que querem dizer a mesma conta, como um id numérico de usuário) e sujeitos `privileged`. É arquivo do próprio servidor, relido a cada 10 s; nenhuma entrada de pedido o muda. Arquivo ilegível ou inválido mantém o conjunto em vigor e levanta alarme. |
| BK-QC21 | Um canário tem de 16 a 64 caracteres só de `[A-Za-z0-9]`, para que escape de HTML, JSON e URL nunca o mude. O carregador recusa o arquivo inteiro se um valor aparece duas vezes, se uma entrada não tem dono ou se um valor tem menos de 16 caracteres. Um canário compartilhado por várias contas (registro que elas dividem de verdade) lista todas em `owners`. |
| BK-QC22 | A comparação é por palavra inteira: o corpo é cortado em todo caractere fora de `[A-Za-z0-9]` e cada pedaço é procurado num conjunto hash. O custo é linear no tamanho do corpo e não depende do número de canários. |
| BK-QC23 | `possessio-egress canary -owner <sujeito>` imprime um valor novo: o prefixo `pc` e 26 caracteres base32 aleatórios (130 bits), e a linha para pôr no `owners.json`. |
| BK-QC24 | Sujeitos `privileged` (um papel de operação ou suporte que lê outras contas de forma legítima) ficam isentos de `cross_account` e `owner_field` nas rotas que têm `privileged_ok`; nunca de `credential_necessity`. Rota sem `privileged_ok` não isenta ninguém. |
| BK-QC25 | O `owner_field` lê caminhos JSON simples declarados por rota (`$.account_id`, `$.items[*].owner`) só quando o `content-type` da resposta é JSON. Caminho ausente não é violação; valor que não é texto nem inteiro é comparado pelo seu texto JSON. |

## 5. Decisão, contenção e modos (`BK-QC3x`)

| ID | Regra |
|---|---|
| BK-QC30 | Uma rota coberta lista as relações que confere. Uma resposta viola quando qualquer relação dispara. Em `enforce` a resposta é trocada por `403` com corpo fixo e sem detalhe; em `monitor` ela passa e um bloqueio hipotético é registrado. |
| BK-QC31 | As relações de canário (`cross_account`, `credential_necessity` sobre canários) começam em `enforce`: não têm falso positivo por construção (BK-QC21). O `owner_field` começa em `monitor` porque o caminho declarado pode estar errado, e passa a `enforce` pelo arquivo de modo depois de 72 h sem nenhum bloqueio hipotético (cada um reinicia o relógio e pede que uma pessoa olhe). O avaliador que escreve o arquivo de modo é o próximo passo (§8); o modo vem só do arquivo do próprio servidor, relido a cada 10 s, nunca de um pedido. |
| BK-QC32 | **Contenção.** Uma resposta bloqueada por `cross_account` ou `owner_field` põe quem a pediu em quarentena: o aparelho quando o contexto o nomeia; num vínculo de sessão legado, a sessão e a conta, para que um novo login com a mesma senha roubada não escape. Por 15 minutos (de 1 minuto a 24 h) todo pedido dele em qualquer rota é recusado já na fase de cabeçalhos com `403`, sem chegar ao backend. Isso transforma uma enumeração em uma tentativa vazada. Bloqueio hipotético em `monitor` não põe ninguém em quarentena. |
| BK-QC33 | A quarentena é por processo e limitada (100 000 portadores, o mais antigo sai primeiro). Armazenamento compartilhado e o desvio para a zona de engano (S-0027) são o próximo passo (§8). |
| BK-QC34 | Cada violação é uma linha de log: `possessio-egress relation=<r> outcome=<blocked|would_block|uninspectable> tx="<x-request-id>" route="<id da rota>" holder="<hmac>" owner="<hmac>"`. Nunca o canário, o sujeito em claro, o registro ou qualquer byte do corpo. |

## 6. Configuração

Mesmos exemplos de [output-content.md §6](output-content.md#6-configuration).

## 7. Ameaças

| ID | Ameaça | Mitigação | Regras | Residual |
|---|---|---|---|---|
| ST-340 | Um atacante autenticado ou um agente de IA enumera ids de registro e lê outras contas por uma checagem de autorização quebrada no backend | Canário ou campo de dono na resposta bloqueia; quem pediu vai para a quarentena depois do primeiro vazamento | BK-QC30..EG32 | Médio: registros sem canário nem campo de dono declarado não estão cobertos |
| ST-341 | O atacante pede uma representação que muda o canário (compressão, exportação em base64, imagem, campo parcial) | `accept-encoding` removido e respostas codificadas recusadas; canários alfanuméricos sobrevivem a escape; valor transformado não casa | BK-QC14, BK-QC21 | Médio: exportação que codifica campos não está coberta |
| ST-342 | Respostas enormes ou em streaming para passar sem inspeção | Limite de corpo; acima dele é recusado em `enforce`; falha fechada | BK-QC15 | Baixo |
| ST-343 | Um `x-possessio-user` ou cookie de sessão forjado faz a guarda achar que a resposta é da vítima | Só valem o contexto assinado ou a sessão vinculada; o vínculo só nasce de uma resposta de login bem-sucedido | BK-QC11, BK-QC12 | Baixo |
| ST-344 | Um canário errado (cadastrado para o dono errado, compartilhado mas listado para um só) bloqueia um usuário legítimo | Carregador recusa repetidos; registro compartilhado lista todos os donos; `monitor` por rota à disposição do operador | BK-QC21, BK-QC31 | Médio |
| ST-345 | Os valores dos canários vazam por log ou telemetria e o atacante aprende a evitá-los | Logs levam só HMAC; os valores nunca saem do arquivo de donos | BK-QC34 | Baixo |
| ST-346 | Esgotamento de memória com muitas sessões ou portadores em quarentena | Tabelas limitadas com descarte | BK-QC12, BK-QC33 | Baixo |
| ST-347 | O atacante espalha a enumeração por muitas contas ou aparelhos | Cada portador vai para a quarentena no primeiro vazamento; custa uma conta por registro vazado | BK-QC32 | Médio |
| ST-348 | Uma conta privilegiada é tomada e usada para ler tudo | `privileged` só é isento nas rotas que dizem isso; nunca em `credential_necessity`; cotas por aparelho da S-0034 | BK-QC24 | Alto até existirem as cotas por aparelho da S-0034 |

## 8. Fora do escopo e próximos passos

- Volume por rota e por aparelho é a [output-ceilings.pt-BR.md](output-ceilings.pt-BR.md) (S-0034); ela cobre a ST-348 e rotas sem canário. A medida A (bytes de uma resposta) entra no `possessio-egress` em seguida.
- Quarentena compartilhada entre instâncias e envio do portador em quarentena para a zona de engano (S-0027) em vez de recusar.
- Ingestão da linha de log pela telemetria (`go/telemetry/ingest`) e o avaliador de prontidão do BK-QC31 rodado pelo atualizador.
- Geração e plantio de canários a partir da visão que o sensor tem do esquema do banco.
- Respostas em streaming (server-sent events, downloads em pedaços) não estão cobertas.

## 9. Testes

- `go test ./egress ./cmd/possessio-egress` em `go/`: validação do arquivo de donos, comparação por palavra, cada relação, isenção de privilegiado, campos de dono, vínculo de sessão (sucesso, falha, troca, vencimento), verificação do contexto, quarentena, modos, corpos ininspecionáveis, linhas de log sem valores e o stream `ext_proc` por gRPC.
- Lab `lab-dvwa`, etapa 9: uma página com checagem de autorização quebrada (`/vulnerabilities/conta/?id=N`), a enumeração rodada por um usuário logado antes e depois do `possessio-egress`, e o registro do próprio usuário ainda servido.

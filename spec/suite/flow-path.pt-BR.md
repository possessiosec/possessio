# Sinal de caminho aprendido (`go/flow`)

[English](flow-path.md) · **Português (Brasil)**

> Rascunho 0.1.0 · 2026-11-29 · decisão [S-0030](adr/S-0030-learned-path-signal.pt-BR.md) (**aceita** em 2026-11-29). Implementado em `go/flow` e `go/cmd/possessio-flow` (aprendizado e avaliação, fora do caminho do pedido) e ligado ao gate em `monitor` (§7.1). As respostas graduadas ainda não existem (§8). Em caso de divergência, vale o inglês.

## 1. Por quê

Um WAF vê um pedido de cada vez. Um ataque à regra de negócio é um pedido bem formado que chega sem o caminho que uma pessoa teria feito: a troca de senha chamada sem o formulário, a transferência enviada por um script que nunca abriu a página. Os fluxos declarados do guard (BK-F10..F14) dependem de a aplicação declará-los. Uma aplicação legada não declara nada, então este módulo aprende o caminho habitual a partir do tráfego permitido e avisa quando um pedido chega sem ele.

O resultado é um **sinal de risco**. Ele nunca recusa um pedido. Um caminho é barato de imitar, então o sinal aumenta o custo do ataque e alimenta os componentes que já decidem (prova fresca, paranoia do WAF, deceive); ele não os substitui.

## 2. Conceitos

| Termo | Significado |
|---|---|
| Passo | Método, caminho com identificadores apagados e os **nomes**, em ordem, dos parâmetros de query e de corpo. `POST /conta/#/transferir ?destino,valor`. Valores nunca são lidos. |
| Ação | Passo com parâmetros, ou com método diferente de `GET`/`HEAD`. Só ações ganham regra. |
| Recurso | Arquivo estático de página (por `Sec-Fetch-Dest` ou extensão). Recursos ficam fora do grafo. |
| Classe de cliente | `browser` (manda `Sec-Fetch-*`) ou `other`. Um grafo por classe. |
| Histórico | Passos vistos por uma sessão, e por uma origem dentro de uma classe, dentro da janela. |
| Regra | "Antes desta ação o histórico tem pelo menos um destes passos." |

## 3. Requisitos

| ID | Requisito |
|---|---|
| BK-F30 | O sinal de caminho é consultivo. Devolve um nível (`none`, `low`, `medium`, `high`) e um motivo estável, e nunca muda sozinho a decisão de um pedido. |
| BK-F31 | O passo é montado com o método, o caminho com sequências de dígitos e segmentos hexadecimais longos apagados, e os nomes dos parâmetros. Valores de parâmetros, corpos e valores de cabeçalho nunca são lidos nem guardados. |
| BK-F32 | Cada classe de cliente tem o próprio grafo. A classe não prova nada (os cabeçalhos podem ser forjados); só impede que clientes de naturezas diferentes ensinem uns aos outros. |
| BK-F33 | Só pedido aceito ensina (status abaixo de 400). Uma origem com algum pedido recusado ou apontado pelo WAF ou pelo gate, ou com 10 ou mais respostas `404` na janela, não ensina nada na janela inteira, inclusive o que fez antes de ser apontada. |
| BK-F34 | Um passo só entra no modelo quando visto em pelo menos `min_sessions` sessões de pelo menos `min_origins` origens distintas (padrões 20 e 10; nunca menos que 2). |
| BK-F35 | A regra de uma ação é o conjunto de predecessores que explica pelo menos `coverage` das sessões (padrão 0,98, nunca abaixo de 0,9), com no máximo `max_any_of` passos (padrão 2). Tem preferência o predecessor no mesmo caminho da ação; depois, o mais específico. Se nenhum conjunto alcança a cobertura, a ação é ponto de entrada e fica sem regra. |
| BK-F36 | Modelo aprendido é rascunho. Só vale depois que uma pessoa aprova, com assinaturas de pessoas no mesmo esquema de um contrato do guard (BK-G60..G66), como descrito no BK-F50. A revisão mostra os passos da classe `other` à parte, porque é a classe mais fácil de envenenar. |
| BK-F37 | O histórico fica por sessão e por origem dentro da classe, pela janela (padrão 30 minutos), em memória limitada: um máximo de chaves (a mais antiga sai) e 256 passos por chave. O identificador de sessão chega ao módulo já em hash. |
| BK-F38 | Sinais: `flow.missing_prerequisite` (médio), `flow.class_mismatch` (médio: ação conhecida só em outra classe), `flow.cross_site_action` (médio: ação que chega de outro site e nunca chegou assim no aprendizado), `flow.unknown_action` (baixo). Três passos distintos com sinal médio no mesmo histórico elevam o nível a alto. Rota de leitura desconhecida não gera sinal: é assunto do contrato do guard. |
| BK-F39 | Resposta graduada, aplicada pelo gate e nunca por este módulo: `low` só alimenta a telemetria e a pontuação de risco; `medium` pode pedir prova fresca nas rotas que a suportam e sobe o nível de paranoia do WAF para aquela sessão; `high` torna a sessão elegível ao desvio apenas junto com outro sinal de alta confiança (BK-V10). Bloqueio fica reservado aos fluxos declarados (BK-F10). |
| BK-F40 | O sinal segue os modos da suíte: `off`, `monitor` (só registra) e `enforce` (valem as respostas do BK-F39). Todo modelo novo começa em `monitor`. |
| BK-F41 | Se o módulo falha ou o histórico está indisponível, não há sinal e o pedido segue. O sinal só aperta; a falta dele nunca afrouxa outro controle. |
| BK-F42 | Um modelo vencido, ou aprendido antes de uma versão que mudou as rotas, tem os sinais rebaixados a `low` até ser aprendido de novo. |
| BK-F43 | O aprendizado também monta o grafo de quem segue quem de cada classe: para cada passo do modelo, os passos que vieram logo depois dele na mesma sessão dentro da janela, com a contagem. Só sessões montam o grafo, nunca origens. Transição vista em uma sessão só fica fora do modelo, para o modelo nunca guardar o caminho de uma pessoa. Transição vista em pelo menos `min_sessions` sessões ganha também `fast_ms`, o 1º percentil do intervalo entre os dois passos. Passo visto em pelo menos `min_sessions` sessões ganha `max_repeat`, o 99º percentil de quantas vezes uma sessão o repete numa janela. Os percentis usam o posto mais próximo, sem interpolação: os mesmos eventos e parâmetros dão o mesmo modelo em qualquer máquina. |
| BK-F44 | `flow.rare_transition` (baixo): a probabilidade suavizada (aditiva, 0,5) de o passo vir logo depois do anterior fica abaixo de 0,01. Só é julgada quando o passo anterior tem no modelo pelo menos `min_support` saídas e saídas bastantes para uma transição nunca vista ficar abaixo de 0,01 (na prática, umas 50). Com menos, a transição é desconhecida e não dá sinal. |
| BK-F45 | Abas paralelas e botão voltar: quando o passo não segue o último, mas segue um dos dois anteriores, o sinal fica marcado como incerto e `flow.rare_transition` não sai. O avaliador nunca inventa uma transação sem evidência. |
| BK-F46 | `flow.too_fast` (baixo): o intervalo desde o passo anterior é menor que metade do `fast_ms` aprendido daquela transição. |
| BK-F47 | `flow.excessive_repeat` (médio): a sessão repetiu o passo mais de 2 × `max_repeat` + 3 vezes na janela corrente. Conta para o agravamento do BK-F38 como qualquer sinal médio. |
| BK-F48 | Os sinais do grafo (BK-F44..F47) usam só o histórico da sessão. Pedido sem sessão não recebe nenhum deles: atrás de um NAT a origem mistura pessoas. Mais de um motivo no mesmo pedido vai em `also`, e o nível é o maior deles. |
| BK-F49 | O histórico fica dividido em 32 faixas, cada uma com o próprio cadeado, quando `maxKeys` é pelo menos 2048 (abaixo disso, uma faixa só, para o teto ficar exato). O teto total do BK-F37 se mantém. Orçamento: o avaliador pode acrescentar no máximo 50 µs no p99 a um pedido; medido no §5.1. |
| BK-F50 | Aprovação: ao lado do modelo fica `<modelo>.approval` (`possessio-flow-approval/1`) com o SHA-256 dos bytes do modelo, o SHA-256 do modelo aprovado antes dele e assinaturas ES256 de pessoas, no mesmo esquema de assinatura do guard (P-256, P1363, papel `human`). O identificador da chave são os 16 primeiros dígitos hexadecimais do SHA-256 da chave pública. A cadeia de `previous_sha256` é o histórico de versões; voltar atrás é instalar um modelo anterior com a aprovação dele. Com `flow.approvers` configurado, o gate só sobe com pelo menos `flow.minApprovers` (1 a 5, padrão 1) assinaturas válidas de pessoas distintas sobre exatamente aqueles bytes. Sem ele, o gate sobe como antes e registra o resumo como não aprovado. |
| BK-F51 | Deriva: `possessio-flow diff` lista o que mudou entre o modelo aprovado e um novo (passo novo ou removido, regra mudada ou removida, transição nova ou removida, repetição mudada), em ordem estável, para quem aprova ver antes de assinar. Alargar e apertar aparecem do mesmo jeito: quem decide é a pessoa. |
| BK-F52 | O modelo tem versão 2. A versão 1 continua aceita e só não tem os sinais do grafo. |

## 4. Testes

| ID | Cenário | Esperado | Regras |
|---|---|---|---|
| FT-01 | Dois pedidos que só diferem em identificadores e valores de parâmetros | Mesmo passo | BK-F31 |
| FT-02 | Arquivos estáticos, um `.php` num diretório de upload, um `.js` com parâmetros | Só os primeiros são recursos | BK-F31 |
| FT-03 | Ação enviada sem o predecessor aprendido | `medium`, `flow.missing_prerequisite`, com o que faltou | BK-F35, BK-F38 |
| FT-04 | Sessão nova fazendo o caminho aprendido | Sem sinal | BK-F35 |
| FT-05 | Uma origem repete um atalho em 200 sessões | O passo não entra no modelo | BK-F34 |
| FT-06 | Pedidos recusados de 30 origens | Não ensinam nada | BK-F33 |
| FT-07 | Origens apontadas pelo WAF e origens em varredura também fazem um atalho | O atalho não entra no modelo; as origens limpas continuam ensinando | BK-F33 |
| FT-08 | Um quarto das sessões abre um favorito já com o resultado | A regra recua para um predecessor mais fraco em vez de apontá-las | BK-F35 |
| FT-09 | Ponto de entrada sem predecessor | Passo conhecido, sem regra | BK-F35 |
| FT-10 | Integrador no próprio caminho; depois o mesmo cliente envia uma ação só de navegador | Silêncio; depois `medium`, `flow.class_mismatch` | BK-F32, BK-F38 |
| FT-11 | Ação desconhecida; leitura desconhecida | `low`; nada | BK-F38 |
| FT-12 | Ação com o caminho feito, chegando de outro site | `medium`, `flow.cross_site_action` | BK-F38 |
| FT-13 | Três passos distintos fora do caminho; o mesmo passo repetido | `high` no terceiro passo distinto; repetição não agrava | BK-F38 |
| FT-14 | Predecessor visto há 61 minutos com janela de 30 | Sinal de novo | BK-F37 |
| FT-15 | O identificador de sessão muda no meio do fluxo | Silêncio com o histórico da origem; `medium` sem ele | BK-F37 |
| FT-16 | 1 000 sessões com limite de 10 chaves; 1 000 passos numa chave | 10 chaves guardadas; no máximo 256 passos | BK-F37 |
| FT-17 | Parâmetros de aprendizado inválidos | Recusados | BK-F34, BK-F35 |

| FT-18 | Arquivo de modelo com chave repetida, tipo errado, versão desconhecida ou regra vazia | O arquivo inteiro é recusado | BK-F36 |
| FT-19 | Configuração do gate: sem bloco `flow`; `monitor` sem modelo; `enforce`; janela de 5 segundos | `off`; os três últimos são recusados | BK-F40 |
| FT-20 | Gate em `monitor`, ação enviada sem o caminho | A decisão é idêntica à do gate sem o sinal; o sinal vai junto como `medium` | BK-F30, BK-F40 |
| FT-21 | O gate recusa o pedido do predecessor; depois chega a ação | O pedido recusado não conta como caminho feito | BK-F37 |
| FT-22 | Pedido com cookie de sessão e com chave do aparelho | O módulo recebe só hashes e nomes de parâmetros; a origem é o último salto escrito pela borda | BK-F31, BK-F37 |
| FT-23 | Log de decisão com e sem sinal | A linha sem sinal não muda; a linha com sinal leva nível e motivo, nunca o caminho | BK-F30 |
| FT-24 | Gate em `monitor` sem o modelo | Não sobe | BK-F36 |
| FT-25 | Configuração recarregada de `monitor` para `off` | Sem sinal a partir do pedido seguinte | BK-F40 |
| FT-26 | Pedido desafiado com 429 e, depois, o mesmo pedido com o desafio resolvido | Não é avaliado nem entra no histórico; é avaliado na passagem | BK-F37 |
| FT-27 | Aprendizado sobre o corpus de referência, duas vezes | Transições com contagem e `fast_ms`, `max_repeat`, `min_support`; os dois modelos idênticos byte a byte | BK-F43 |
| FT-28 | Transição percorrida por uma sessão só | Fora do modelo | BK-F43, ST-706 |
| FT-29 | Sessão no caminho aprendido; depois `home` seguido de um passo que nunca veio depois dele | Silêncio; depois `low`, `flow.rare_transition` | BK-F44 |
| FT-30 | Passo que segue o penúltimo, não o último | Incerto, sem `flow.rare_transition` | BK-F45, ST-701 |
| FT-31 | 400 ms e 600 ms entre dois passos com `fast_ms` 1000 | `low`, `flow.too_fast`; depois silêncio | BK-F46, ST-700 |
| FT-32 | A mesma ação seis vezes com `max_repeat` 1 | `medium`, `flow.excessive_repeat`, só na sexta; nunca `high` sozinha | BK-F47 |
| FT-33 | Pedidos sem sessão, mais rápidos que `fast_ms` | Nenhum sinal do grafo | BK-F48 |
| FT-34 | Modelo aprendido de 30 sessões, transição nunca vista | Sem sinal (amostra pequena) | BK-F44 |
| FT-35 | Modelo da versão 2 relido; modelo da versão 1; transições com contagem 0, negativa ou acima de 32 bits | Mesmo modelo; aceito; arquivo inteiro recusado | BK-F52 |
| FT-36 | Aprovação: outros bytes, chave não confiável, a mesma pessoa duas vezes, duas pessoas, outro modelo anterior | Recusada; recusada; conta como uma; aceita com 2; recusada | BK-F50, ST-703, ST-704, ST-705 |
| FT-37 | Diferença entre o modelo aprovado e um com um fluxo novo | Passos e transição novos listados em ordem estável; vazia para o mesmo modelo | BK-F51, ST-702 |
| FT-38 | Oito goroutines avaliando ao mesmo tempo (`-race`) com teto de 4096 chaves | Sem corrida; no máximo 4096 chaves | BK-F49, ST-707 |
| FT-39 | Gate com `flow.approvers`: sem arquivo de aprovação, aprovação de chave desconhecida, aprovação válida, duas exigidas, modelo alterado depois da aprovação | Não sobe; não sobe; sobe; não sobe; não sobe. Sem `flow.approvers` sobe e informa o resumo | BK-F50, ST-703 |
| FT-40 | `flow.minApprovers` 0 e 6 | Configuração recusada | BK-F50 |

FT-01..FT-18 e FT-27..FT-38 são os testes de `go/flow`; FT-19..FT-26, FT-39 e FT-40 ficam em `go/gate`. BK-F39 e BK-F42 ainda não têm código; do BK-F40, `off` e `monitor`.

## 5. Medição (laboratório, 2026-11-29)

Alvo: DVWA 1.9 em Ubuntu 14.04, atrás de um proxy gravador com Coraza 3.8.1 e CRS 4.25.0 (paranoia 1) em observação. Quatro janelas de tráfego misto, cada uma aprendida e avaliada contra outra.

- **Tráfego legítimo**: um Chromium real guiado por cliques, em oito perfis de uso escolhidos para provocar falso positivo (navegação comum, favorito aberto com sessão viva, link direto sem sessão, várias abas, sessão que expira no meio do formulário, troca de senha, upload, recarregar/voltar impaciente), mais um integrador que não é navegador e um monitor de disponibilidade. 172 clientes por janela (141 na última, cortada pelo limite da execução); cerca de 15 500 pedidos no total.
- **Tráfego de ataque**: a bateria roteirizada que o laboratório já tinha, rodada sem alteração e ao mesmo tempo: 12 clientes que entram e chamam direto os pontos vulneráveis (SQLi, XSS, injeção de comando, envio e uso de web shell) e 6 varreduras de diretório, por janela.

| Medida | Resultado |
|---|---|
| Clientes legítimos com sinal `medium` ou `high` (padrões) | **1 de 657** (um favorito com o resultado; 2 pedidos). Nenhum chegou a `high` |
| Clientes do roteiro de ataque com sinal | **48 de 48**, todos `high` |
| Varreduras de diretório com sinal | 0 de 24, por desenho (rota de leitura desconhecida é do guard e do deceive) |
| Os mesmos atacantes quando origens apontadas podem ensinar (BK-F33 desligado) | **0 de 12**: o modelo aprende o ataque como normal |
| Cobertura 0,90 em vez de 0,98 | 14 de 657 clientes legítimos com sinal |
| Só histórico da sessão, sem o da origem | 6 de 657 com cobertura 0,98; 41 de 657 com 0,90 |
| Clientes legítimos que o WAF sozinho recusaria (paranoia 1, última janela) | 9 de 141 (`phpinfo.php`); o sinal de caminho não apontou nenhum deles |

Por pedido, na última janela: a injeção de comando (`ip=…;id`), que o CRS em paranoia 1 deixa passar, recebeu sinal `medium` ou `high` em 24 de 24 pedidos; XSS e upload foram pegos pelos dois; o SQLi direto só foi pego pelo WAF, porque o integrador legítimo faz o mesmo caminho; o web shell enviado e chamado com `?cmd` recebeu só `low`; o web shell plantado e comandado por cabeçalho não recebeu nada.

O que isto **não** mostra: os perfis são sintéticos e o tempo entre cliques foi comprimido (60 a 450 ms); o DVWA tem poucas rotas; o lado atacante é uma só família de clientes roteirizados; um atacante que imita o caminho não foi medido e, por construção, não gera sinal (ST-391); `min_sessions` e `min_origins` foram baixados a 5 pelo tamanho do laboratório.

### 5.1 Custo do avaliador

`go test ./flow -bench Observe` (`flow/bench_test.go`), 20 000 sessões, Xeon de 4 vCPU a 2,3 GHz, Go 1.27, antes e depois dos sinais do grafo e das faixas:

| Medida | Antes | Depois |
|---|---|---|
| Um pedido, uma goroutine | 0,61 µs | 1,04 µs |
| Quatro goroutines ao mesmo tempo, por pedido (agregado) | 0,68 µs | 0,51 µs |
| Alocações por pedido | 9 (176 B) | 9 (187 B) |

O grafo acrescenta cerca de 0,4 µs por pedido num núcleo, e as faixas mais que pagam isso sob concorrência. As duas medidas ficam duas ordens de grandeza abaixo do orçamento de 50 µs do BK-F49 e não mexem no p99 de cerca de 2 ms do gate. A memória por sessão cresce com os três últimos passos e um contador pequeno de repetição, dentro do teto de chaves do BK-F37.

## 6. Ameaças

ST-390 a ST-397 e ST-700 a ST-707, listadas no [threat-model.pt-BR.md](threat-model.pt-BR.md) com o risco residual, fora da contagem antes da mitigação.

| ID | Ameaça | Tratamento | Regras | Nível |
|---|---|---|---|---|
| ST-390 | Envenenamento: durante o aprendizado, muitas origens fazem o atalho até ele virar normal. Medido: sem a exclusão, a detecção cai de 12 em 12 para 0 | Origem apontada não ensina; mínimo de sessões e de origens; o modelo é rascunho que uma pessoa aprova | BK-F33, BK-F34, BK-F36 | Alto |
| ST-391 | Imitação: o atacante pede o predecessor e depois ataca | Aceita. O sinal não é um controle; o WAF, o guard e os fluxos declarados continuam valendo. Imitar custa mais pedidos e expõe o tempo entre eles | BK-F30, BK-F39 | Médio |
| ST-392 | Plantar histórico: o predecessor conta como visto mesmo quando foi recusado ou redirecionado, porque o histórico é escrito antes de a resposta existir | Em aberto. Escrever o histórico pelo lado da resposta (access log ou a fase de resposta do `ext_proc`) | BK-F37 | Médio |
| ST-393 | Origem compartilhada: atrás do mesmo NAT, o histórico de outros usuários cobre o atacante | Aceita para o sinal; `class_mismatch` e os outros controles não dependem disso. O histórico da origem pode ser desligado, ao custo medido no §5 | BK-F37 | Baixo |
| ST-394 | `Sec-Fetch-*` forjado para escolher a classe | A classe não prova nada; as duas classes têm regras, e a classe forjada continua sem o histórico | BK-F32 | Baixo |
| ST-395 | Pressão de memória: muitas sessões expulsam o histórico de usuários reais, que passam a gerar sinal | Memória limitada; o pior resultado é um pedido de prova fresca; alarme pela taxa de expulsão | BK-F37, BK-F39 | Baixo |
| ST-396 | O histórico é dado de comportamento de uma pessoa | Só passos, nunca valores; identificador de sessão em hash; janela curta; o avaliador não persiste nada | BK-F31, BK-F37 | Médio |
| ST-397 | Modelo envelhecido depois de uma versão: caminhos novos parecem ataque | Rascunho e `monitor` a cada modelo novo; validade | BK-F36, BK-F40, BK-F42 | Médio |
| ST-700 | Imitação em ritmo humano: o atacante faz o caminho e espera entre os passos | Aceita. `flow.too_fast` só pega cliente mais rápido que as pessoas mais rápidas; os outros controles continuam valendo | BK-F46 | Médio |
| ST-701 | Ruído: abas, botão voltar e favoritos fazem saltos legítimos parecerem transição rara | Transição rara é só `low`; passo que segue um dos anteriores fica incerto; sem amostra não há julgamento | BK-F44, BK-F45 | Baixo |
| ST-702 | Envenenamento de ritmo e repetição: no aprendizado, clientes repetem ou correm para subir `max_repeat` ou baixar `fast_ms` | Origem apontada não ensina; percentis sobre pelo menos `min_sessions` sessões; o `diff` mostra a mudança para quem aprova | BK-F33, BK-F43, BK-F51 | Médio |
| ST-703 | O arquivo do modelo é trocado no disco | Com `flow.approvers` o gate recusa modelo cujos bytes não foram aprovados; o resumo vai para o log de partida de qualquer forma | BK-F50 | Médio |
| ST-704 | A chave privada de quem aprova vaza | `flow.minApprovers` 2 exige duas pessoas; as chaves de aprovação nunca ficam no gate | BK-F50 | Médio |
| ST-705 | Volta a um modelo antigo aprovado, de antes de uma correção | Aceita: aprovação antiga continua válida. A cadeia de modelos anteriores e o resumo no log de partida mostram qual versão roda | BK-F50 | Baixo |
| ST-706 | O grafo vira impressão digital de comportamento de uma pessoa | A sequência fica só na memória, pela janela; o modelo guarda só agregados (transição precisa de duas sessões, intervalo precisa de `min_sessions`); o log de decisão guarda só nível e motivo | BK-F43, BK-F48 | Médio |
| ST-707 | Pressão de CPU: o custo da avaliação cresce com o tráfego e atrasa todo pedido | Faixas com cadeado próprio; orçamento de 50 µs no p99, medido | BK-F49 | Baixo |

## 7. Comando

```bash
possessio-flow learn -in access.jsonl -model flow.json
possessio-flow score -in access.jsonl -model flow.json
possessio-flow diff -model aprovado.json -new flow.json          # o que mudou (deriva), antes de aprovar
possessio-flow approve -model flow.json -key eu.key -previous aprovado.json   # grava flow.json.approval
possessio-flow verify -model flow.json -approvers aprovadores.pem -min 1
```

A entrada é um objeto JSON por linha: `ts` (milissegundos), `origin`, `sid` (em hash), `method`, `path`, `query` e `body` (nomes dos parâmetros), `status`, `dest`, `site`, `waf` (apontado por outro componente). O `score` imprime um sinal por linha, com `also` (outros motivos) e `uncertain` (BK-F45). O `approve` acrescenta a assinatura de quem tem a chave em `<modelo>.approval`; uma segunda pessoa roda de novo sobre o mesmo arquivo.

### 7.1 No gate

```json
"flow": { "mode": "monitor", "model": "/etc/possessio/flow.json", "sessionCookie": "SESSION", "windowSeconds": 1800,
          "approvers": "/etc/possessio/flow-approvers.pem", "minApprovers": 1 }
```

Com `approvers`, o gate lê `/etc/possessio/flow.json.approval` e não sobe se a aprovação não cobrir exatamente os bytes do modelo (BK-F50).

Sem o bloco, o sinal fica em `off`. Em `monitor` o gate avalia cada pedido que já decidiu encaminhar, anexa o sinal à decisão e, quando o nível não é `none`, acrescenta `flow_level` e `flow_reason` à linha daquele pedido no log de decisão (BK-X31). O passo nunca vai para o log, porque o log de decisão não leva caminho (BK-S4). O sinal não faz parte do veredito do adaptador: em `monitor` a borda não tem o que fazer com ele. O pedido é avaliado uma vez, na passagem final: depois do núcleo, do desafio anti-robô e das extensões. Pedido recusado, desafiado (429) ou respondido pelo próprio gate não é avaliado e não entra no histórico. O caminho do modelo precisa ser absoluto e limpo, e o arquivo é lido pela raiz do diretório dele, de modo que um link simbólico no nome não leva para fora. Um gate configurado em `monitor` não sobe sem o modelo, e uma recarga da configuração para `off` desliga o sinal na hora. A decisão, o status e os cabeçalhos são os mesmos de quando não há sinal. `enforce` é recusado pela configuração até as respostas graduadas existirem. A sessão é o hash da chave do aparelho quando há prova de posse; senão, o hash do cookie configurado. O gate não vê o corpo do pedido no `ext_authz`, então um modelo para o gate precisa ser aprendido de um log com a mesma visão (só nomes de parâmetros da query).

## 8. O que ainda falta

1. As três respostas do BK-F39 (prova fresca, paranoia do WAF por sessão, elegibilidade ao desvio) e o modo `enforce`.
2. O histórico no cache compartilhado (BK-E44): hoje ele fica na memória de cada processo do gate.
3. Validade do modelo (BK-F42). Aprovação e assinatura existem (BK-F50); ligar `flow.approvers` por padrão fica para quando `enforce` existir.
4. Histórico escrito pelo lado da resposta (ST-392). O gate já deixa de fora o que ele mesmo recusa; uma recusa do backend ainda conta.
5. Uma segunda medição com um atacante que imita o caminho e com tráfego real, sem compressão de tempo, agora também para os sinais do grafo (BK-F44..F47) e os falsos positivos deles.
6. Os sinais do grafo alimentam a pontuação de risco só quando as respostas graduadas existirem: o caminho é avaliado depois da decisão, então alimentar a pontuação mudaria o pedido seguinte, o que já é `enforce`.
7. Correlação com o registro de ações do navegador, quando ele estiver na main.

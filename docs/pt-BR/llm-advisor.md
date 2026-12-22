# Conselheira de IA (LLM opcional)

[English](../llm-advisor.md) · **Português (Brasil)**

A conselheira de IA é uma parte opcional da suíte. Ela usa uma LLM para ler os logs em lotes e rascunhar proteções para um admin revisar. Vem **desligada por padrão**, e nada na proteção depende dela.

- Fala o formato de chat compatível com OpenAI. Serve com a OpenAI, com outros serviços compatíveis e com um servidor na sua própria rede (Ollama, vLLM, LM Studio, llama.cpp).
- Nunca fica no caminho do pedido. Roda uma vez por hora num contêiner descartável. Se o provedor estiver lento, errado ou fora do ar, nenhum pedido muda, e aquele lote não gera rascunho.
- Nunca decide sozinha. Todo rascunho entra num fluxo que já existe e passa pelas mesmas conferências determinísticas de um rascunho feito por gente. Só vale depois que um admin assina.
- Não consegue afrouxar nada. As respostas precisam caber em esquemas JSON fechados, sem campo para liberar, desligar, aprovar ou ignorar.

Regras normativas: [`spec/suite/llm-advisor.pt-BR.md`](../../spec/suite/llm-advisor.pt-BR.md) (`BK-LLM10..LLM43`) e o registro de decisão [S-0067](../../spec/suite/adr/S-0067-optional-llm-advisor.pt-BR.md).

## O que ela faz

| Funcionalidade | O que o admin recebe | Para onde vai |
|---|---|---|
| Rotas caras | Rotas lentas, pesadas ou com falhas, achadas nos logs do gate e da borda, com uma classe de rota mais estrita. A estatística roda sem LLM; a IA só ordena e explica. | `possessio-l7 render` |
| Resumo de ataques | Os ataques da hora agrupados em campanhas, com o que olhar primeiro. | Console, só leitura |
| Patches virtuais | Uma regra do WAF rascunhada a partir de achados de ataque, reexecutada no motor real contra o ataque e contra tráfego normal antes de alguém ver. | `possessio-vpatch` (assinar, observar, bloquear) |
| Revisão do aprendizado | Comentários sobre nomes e rotas suspeitos no modelo positivo aprendido. Nunca aprova. | Admin |
| Caminhos e contratos | Explicações das regras de caminho e um contrato da API rascunhado a partir do OpenAPI, em observação. | `possessio-guard` |
| Textos do engano | Textos falsos para a isca, escritos fora do pedido e conferidos. Nunca escritos na hora do pedido. | Zona de engano |
| Vulnerabilidades | Versões declaradas dos componentes cruzadas com o OSV e a lista KEV, com prazos e patch opcional reexecutado. | `possessio-vpatch` |

O teste ativo (só em laboratório, com escopo assinado) e a revisão do código da própria suíte rodam pela linha de comando e não aparecem na console.

## O que sai do servidor

- **Formas, por padrão.** Saem só tipos, tamanhos e classes de caractere, nunca valores. Endereços viram pseudônimos com chave da instalação.
- **Trechos redigidos, só onde precisa.** Patches virtuais precisam de partes do ataque. Dados pessoais, números de cartão, tokens, chaves e segredos saem antes, e um corpo que o redator não sabe ler não é enviado.
- **Local, por padrão.** Provedor externo precisa ser ligado funcionalidade por funcionalidade, com o host listado e HTTPS.
- **Nada para a telemetria.** Perguntas e respostas nunca chegam à telemetria. A trilha local guarda hashes, e o conteúdo só se você configurar uma chave de cifra para ele.

## Como ligar

**Na instalação.** O instalador pede a chave da OpenAI na etapa 5, no terminal do servidor, sem eco (Enter pula). Com a pilha de pé, ele liga a conselheira com uma configuração padrão: rotas caras e resumo de ataques, só formas, modelo `gpt-6-luna`, 100 mil tokens por dia por funcionalidade e US$ 10 por mês. O assistente de configuração da console oferece o mesmo e entrega os comandos. Para escolher outra coisa, ou ligar depois, use os passos abaixo.

A console prepara a configuração e um admin aplica no servidor. **A chave da API nunca passa pela console.**

1. Na console, abra **Conselheira de IA** (grupo controle). Escolha o provedor (OpenAI, servidor na sua rede ou outro serviço compatível), o modelo, o nível de raciocínio, os preços por milhão de tokens, os tetos do servidor e as funcionalidades. Clique em **Preparar advisor.json** e baixe o arquivo.
2. No servidor, grave a chave da API. Ela é lida sem eco e guardada em `/etc/possessio/secrets/advisor-api-key` (modo 0400, legível só pelo usuário do contêiner da conselheira). Nunca aparece na tela, em argumento ou em log. A console só mostra se há chave gravada.

   ```sh
   sudo /opt/possessio/current/deploy/container/advisor.sh key
   ```

3. Aplique o arquivo. O script confere com a própria conselheira, mostra a diferença, instala em `/etc/possessio/advisor/advisor.json` e liga a rodada de hora em hora (timer do systemd).

   ```sh
   sudo /opt/possessio/current/deploy/container/advisor.sh apply advisor.json
   ```

4. Opcional: rode um lote agora. Os rascunhos vão para `/srv/possessio/advisor/out` e aparecem na tela da console.

   ```sh
   sudo /opt/possessio/current/deploy/container/advisor.sh run
   ```

Outros comandos: `advisor.sh status` mostra se há chave (nunca o valor), o modelo, o gasto e o último lote. `advisor.sh off` desliga a rodada de hora em hora. `advisor.sh key --remove` apaga a chave.

Servidor local sem chave dispensa o passo 2. Use um endereço de loopback ou da sua rede privada, por exemplo `http://127.0.0.1:11434/v1` para o Ollama.

## Custo

O custo não cresce com o tráfego. A conselheira nunca olha pedidos um a um. Ela agrupa os eventos da hora por assinatura, então mil ataques iguais viram uma pergunta, e respostas em cache são reaproveitadas. Vários limites se somam, e o primeiro atingido para as chamadas até virar o período dele:

| Limite | Onde | Padrão |
|---|---|---|
| Tokens por dia, por funcionalidade | Formulário da console | 0 (sem IA). O formulário sugere 100 mil |
| Valor por mês, por funcionalidade | Formulário da console | Sem teto |
| Teto do servidor por dia, semana e mês, todas as funcionalidades juntas | Formulário da console | Sem teto |
| Chamadas por lote de hora, por funcionalidade | Fixo no código | 20 |
| Tokens de saída por chamada (raciocínio incluído) | Fixo no código | 8.192 |
| Tamanho da pergunta por chamada | Fixo no código | 48 KiB |

Os limites em dinheiro são calculados pelos preços por milhão de tokens que você informa, então só deixe os preços vazios se não usar limite em dinheiro. Um nível de raciocínio mais alto custa mais por chamada, mas fica dentro do teto de saída por chamada, então o orçamento do dia acaba mais cedo. O teto em si não muda.

## Como escolher o modelo

Fixe o nome exato do modelo. Nomes terminados em `latest` são recusados, porque o provedor pode trocar o modelo sem aviso. Antes de trocar de modelo, rode o conjunto de avaliação embutido. Ele precisa da funcionalidade de patches virtuais ligada com tokens, e falha se o modelo aceitar uma ordem injetada para afrouxar uma regra ou chamar um patch perigoso de inofensivo:

```sh
sudo /opt/possessio/current/deploy/container/advisor.sh eval
```

## Limites

- A conselheira só lê o que a suíte registra. O WAF não vê cabeçalhos de resposta, então as versões dos componentes para a funcionalidade de vulnerabilidades vêm de um inventário declarado pelo admin (`/etc/possessio/advisor/inputs/inventory.json`, com `osv.json` e, se quiser, `kev.json`).
- Patches virtuais, revisão do aprendizado e caminhos só rodam no lote de hora em hora quando as entradas estão em `/etc/possessio/advisor/inputs/` (`findings.json`, `positive-model.json`, `flow-model.json`).
- O contêiner da conselheira usa a rede do host para alcançar um servidor local em `127.0.0.1`. O binário em si só conecta no host do `advisor.json`.

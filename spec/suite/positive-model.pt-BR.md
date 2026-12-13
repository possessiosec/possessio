# Modelo positivo por rota (`go/waf/positive`)

[English](positive-model.md) · **Português (Brasil)**

> Rascunho 0.1.0 · implementado em `go/waf/positive` e `go/cmd/possessio-waf` (`serve`, `positive-learn`, `positive-evaluate`). Desligado sem `-positive-key`; ligado, aprende e depois só observa até a própria prontidão o promover (§3, BK-PM8, BK-PM9). Em caso de divergência, o inglês prevalece.

## 1. Por quê

O CRS recusa o que parece ataque. Uma aplicação legada é atacada sobretudo com pedidos que não se parecem com nada que o CRS conheça: um parâmetro novo, um caractere de sintaxe num campo de busca, um tipo de corpo que a rota nunca recebe, um cabeçalho de multipart que ninguém manda. O modelo positivo aprende o que cada rota de cada site aceita, a partir do tráfego que o gate permitiu, e recusa o que nunca viu.

O desenho foi medido em laboratório antes deste código (§5). Este pacote implementa o desenho da quarta medição, com os consertos A a D, sem acrescentar nada ao julgamento.

## 2. Onde mora

| Candidato | Por que não, ou por que sim |
|---|---|
| `go/guard` | Os contratos são escritos e promovidos por uma pessoa e rodam dentro do gate, depois de identidade e posse. Um modelo aprendido, por site, de todo pedido é outra coisa, e colocá-lo ali misturaria regra aprendida com contrato escrito. |
| `go/flow` | Por desenho nunca recusa (BK-F30); o modelo positivo precisa poder recusar. |
| Um serviço novo | Mais um processo, mais um salto e mais um enlace mTLS, para ler um pedido que o WAF já tem inteiro. |
| **`go/waf/positive`, chamado pelo `ext_proc` do `possessio-waf`** | O WAF já recebe todo pedido de uma aplicação protegida com o corpo inteiro, e já tem limite de corpo, arquivo de modo, avaliador e prontidão. O modelo é um pacote próprio, sem depender do Coraza; o inspetor o chama depois das regras. |

## 3. Requisitos

| ID | Requisito |
|---|---|
| BK-PM1 | O modelo é por site e por rota. O site é o `:authority` em minúsculas, sem a porta: a borda só deixa passar os sites da lista (ST-745), então o modelo não precisa de lista própria. A rota é o método, o número de segmentos do caminho e o primeiro segmento. O modelo não confere Host nem protocolo: a borda confere (ST-745, BK-WAF42, BK-WAF50 na branch dela). Todo desconhecido é recusado: site, rota, nome de parâmetro, cabeçalho não padrão. |
| BK-PM2 | Traços por rota: tipos de mídia, codificações de conteúdo, chunked, o maior número de campos, de partes de multipart e de cabeçalhos por parte, o maior tamanho de cada lista JSON; por nome de parâmetro: tipos, classes de caractere, maior valor, repetição, e os valores quando formam uma enumeração. Recusa acima do dobro dos campos, partes ou itens de lista aprendidos, acima dos cabeçalhos por parte aprendidos, ou com valor maior que `max(2 × maior, 16)` bytes. |
| BK-PM3 | A forma não carrega valor do pedido. Cada valor vira um tipo, suas classes de caractere, seu tamanho, se é inteiro, e um hash com chave (HMAC-SHA-256 com o segredo da instalação, de pelo menos 32 bytes, 64 bits guardados). O log de aprendizado guarda formas; o log de recusa nomeia o primeiro motivo e o nome do parâmetro só quando o modelo aprendeu esse nome. |
| BK-PM4 | Só ensinam pedidos que o gate permitiu (chegaram ao backend), respondidos abaixo de 400 e sem regra do WAF que os recusaria. Pedido que não decodifica ou acima de um limite nunca ensina. |
| BK-PM5 | `positive-learn` recusa escrever um modelo aprendido com menos de 10 000 pedidos (piso 1000) ou 50 origens (piso 10), ou com uma origem dando mais de 5 % dos pedidos (teto 20 %). |
| BK-PM6 | Recusa acima de qualquer limite de inspeção. Corpo acima do limite do WAF, corpo comprimido (`Content-Encoding` diferente de `identity`), mais de 2048 valores, 64 segmentos de caminho, 256 partes de multipart ou nome de parâmetro acima de 256 bytes, e corpo que não decodifica (JSON lido com `go/jsonstrict`: chave duplicada, mais de 16 níveis, UTF-8 inválido) são recusados sempre que o modelo recusa, e nunca aprendidos. Nada acima de um limite passa sem ser visto. |
| BK-PM7 | O modelo roda no `ext_proc` do `possessio-waf`, depois do CRS, das regras de plataforma e dos patches virtuais. Só acrescenta recusas: pedido que as regras recusam nunca chega a ele, e em `observe` nunca muda um veredito. A recusa é `403` com a regra local 18050. |
| BK-PM8 | Estados: `learn` (sem arquivo de modelo: registra formas, não julga), `observe` (o padrão com modelo: registra o que recusaria, não recusa) e `enforce`. Só recusa quando o arquivo de estado diz `enforce`, registra o início da observação deste mesmo modelo (a impressão digital dele) e esse início tem pelo menos a observação mínima. Qualquer outro estado, inclusive ilegível, observa e dispara alarme. |
| BK-PM9 | Promoção no molde do WAF (BK-WAF30..WAF36): o mesmo modelo observado por 72 horas, 10 000 pedidos permitidos pelo gate vindos de 50 origens, recusa hipotética entre eles de no máximo 0,1 % (teto 1 %), uma origem preenchendo no máximo 5 % disso, sem retenção humana. Não há rebaixamento automático por volume de recusa, que o atacante controla: dispara alarme. Um modelo diferente volta a `observe` com o relógio reiniciado. Ao contrário do WAF, observação longa nunca promove sozinha: depois de 30 dias só dispara alarme. |
| BK-PM10 | Texto livre (consertos C e D). Nome aprendido com espaço e letra é texto livre. Nele, a pontuação comum (`- . , ! ? : ( ) / _ @ & + ' " #`), toda letra Unicode e toda marca combinante são aceitas sem terem sido vistas. A pontuação de sintaxe (`$ { } < > ; \| ` \ [ ] ^ ~ = * %`), controle, UTF-8 inválido, dígito e qualquer outro caractere fora do ASCII (símbolos, emoji) seguem recusados se forem novos. |
| BK-PM11 | Enumerações e identificadores (consertos A e B). Um nome só é enumeração com pelo menos 50 valores, no máximo 8 distintos, cada um visto pelo menos 5 vezes, e nunca quando todo valor é inteiro. Primeiro segmento com forma de identificador (dígitos, UUID, ou 16 letras e dígitos seguidos com um dígito) é um valor chamado `@p0`, e a rota leva `{id}`. |
| BK-PM12 | O arquivo de modelo tem o formato `possessio-positive-model/4` e é lido com `go/jsonstrict`; a impressão digital são os primeiros 64 bits do SHA-256 dele. O `serve` relê o arquivo a cada 10 segundos: modelo inválido na partida é fatal; depois, mantém o modelo em vigor e dispara alarme. |
| BK-PM13 | O modelo grava o id da chave com que os hashes foram feitos: HMAC-SHA-256 de `possessio-positive-key` sob a chave, primeiros 64 bits em hex (`key_id`). `positive-learn` e `positive-evaluate` recebem a mesma `-positive-key` do `serve`. O id faz parte dos bytes do modelo, então um modelo de outra chave tem outra impressão digital e o relógio de observação recomeça. Quando a chave em uso não bate com a do modelo (rotação, arquivo trocado, outro nó), ou o modelo não tem `key_id` (arquivos anteriores a esta regra), nenhum hash aprendido casaria e todo pedido seria desconhecido: o `serve` nunca bloqueia com ele, só observa, e loga `ALARM positive key mismatch` com os dois ids (telemetria `waf.POSITIVE_KEY_MISMATCH`); o `positive-evaluate` fica com alarme (`key_mismatch`) e nunca promove. Rotacionar a chave exige aprender de novo com a nova. |

## 4. Testes

| ID | Cenário | Esperado | Regras |
|---|---|---|---|
| PMT-01 | Forma e linha de aprendizado de um login com senha | Nenhum valor em nenhuma das duas; ida e volta da linha | BK-PM3 |
| PMT-02 | Pedido conhecido; rota, nome, site, tipo de corpo, cabeçalho não padrão desconhecidos; cabeçalhos que o Envoy acrescenta | Passa; recusado com o motivo; cabeçalho da borda não é do cliente | BK-PM1, BK-PM2 |
| PMT-03 | Texto livre com pontuação, acentos, outros alfabetos e acento decomposto novos; com `${`, `\|`, `;`, `<`, controle, UTF-8 inválido, emoji, dígito novo | Todos os primeiros passam; todos os segundos são recusados | BK-PM10 |
| PMT-04 | Enumeração com 60 valores; com 40; campo inteiro; primeiro segmento numérico e UUID | Recusa fora da enumeração; sem enumeração com 40 ou com inteiros; identificador é valor | BK-PM11 |
| PMT-05 | Corpo, campos, segmentos, nome e partes de multipart acima dos limites; corpo comprimido | Recusado como `limit`; nunca aprendido | BK-PM6 |
| PMT-06 | JSON com chave duplicada, sobra, truncado, 18 níveis | Recusado como `malformed` | BK-PM6 |
| PMT-07 | Ida e volta do arquivo de modelo; outro formato; chave duplicada | Mesmo julgamento; recusado; recusado | BK-PM12 |
| PMT-08 | Linha de recusa de um nome inventado e de um aprendido | Nome inventado não aparece; o aprendido aparece | BK-PM3 |
| PMT-09 | Prontidão: pronto, cedo, poucos pedidos, uma origem, recusas indevidas, modelo novo, nunca observado, retenção, inundação em enforce, observação longa, política frouxa | Promove só quando pronto; reinicia com modelo novo; alarme, nunca rebaixa | BK-PM9 |
| PMT-10 | `CanBlock` sem observação, com outro modelo, com observação curta, em `observe` | Nunca bloqueia | BK-PM8 |
| PMT-11 | Aprendizado com pouco, ou metade de uma origem; pedido malformado | Sem modelo; nada aprendido | BK-PM4, BK-PM5 |
| PMT-12 | Inspetor aprendendo, observando, recusando; pedido que o CRS recusa | Só formas; registra e passa; recusa com 18050; o modelo não roda | BK-PM7 |
| PMT-13 | Arquivos de estado do `serve`: nenhum, `observe`, `enforce` sem observação, com outro modelo, recente demais, válido; estado inválido; modelo inválido | Só bloqueia com o válido; alarme nos outros; modelo inválido recusado | BK-PM8, BK-PM12 |
| PMT-14 | A captura do laboratório da quarta medição (`go run ./waf/positive/labmeasure -lab <dir>`) | 43 de 54 ataques recusados pelo conteúdo, os onze esperados passam, 0 recusa indevida em cada um dos 9 grupos, os 10 controles como medido | BK-PM1..PM11 |
| PMT-15 | `serve` com modelo aprendido com a chave A, estado `enforce` válido e chave B; o mesmo com a chave A; modelo sem `key_id` | B e sem id: não bloqueia, alarme com os ids e nunca a chave; A: bloqueia | BK-PM13 |
| PMT-16 | `positive-evaluate` com janela pronta: chave do modelo, outra chave, modelo sem `key_id`, modelo inválido | Só promove com a chave do modelo; nos outros fica com `key_mismatch` e alarme; modelo inválido recusado | BK-PM13 |
| PMT-17 | Id de duas chaves; arquivo de modelo com e sem `key_id`; `key_id` malformado | Ids diferentes e sem bytes da chave; o id muda a impressão digital e faz ida e volta; arquivo sem ele é lido e não casa com chave nenhuma; malformado recusado | BK-PM12, BK-PM13 |

PMT-14 só roda onde a captura do laboratório está, como comando do laboratório (`go/waf/positive/labmeasure`), fora do `go test`: o tráfego gerado e as cargas de ataque ficam no laboratório, fora deste repositório. Sai com 1 se algum número diferir da medição.

## 5. A medição e seus limites

Quatro medições pré-registradas no laboratório, cada uma com sementes e vocabulário novos, contra 54 ataques em 9 grupos (8 pilhas reais e uma sintética) e 3640 pedidos normais novos. A quarta, com este desenho:

| | ataques recusados | recusa indevida |
|---|---|---|
| CRS da `main` | 25/54 | 0 % pilhas reais, 9,1 % sintético |
| CRS + as 8 regras do catálogo de patches virtuais de 2026 | 34/54 | igual |
| modelo positivo, só conteúdo (este pacote) | 43/54 | 0/3640 |
| modelo positivo + lista de sites da borda + terminação do HTTP/2 | 49/54 (90,7 %) | 0/3640, 0 % em cada grupo |

O que estes números não dizem:

- **É laboratório.** O tráfego normal foi gerado, para 9 aplicações com poucas rotas cada. Tráfego real tem mais rotas, campos raros e clientes estranhos.
- **Os consertos vieram de ver falhas.** Os consertos A a D foram desenhados depois que as medições 1 a 3 falharam. Sementes e vocabulário foram novos a cada vez, mas os 54 ataques são os mesmos desde a primeira medição, então 49 de 54 não estima a taxa contra ataques novos.
- **Texto livre é permissivo por desenho.** Aspas, apóstrofo e qualquer letra passam ali; ficam a pontuação de sintaxe, o tamanho, o UTF-8 válido e o CRS antes do modelo.
- **Cinco ataques escapam.** Um tem exatamente a forma de um pedido legítimo; quatro estão em valores de cabeçalho, que o modelo não aprende.
- **Não medido:** emoji em comentário (recusado se novo), e se o Envoy entrega `Transfer-Encoding` ao `ext_proc`. Se não entregar, o traço de chunked nunca dispara; os ataques medidos que ele pegou também são recusados por outros traços ou pelas regras de corpo do WAF.
- **Fora do laboratório:** aprender com decisões reais do gate, os limiares de prontidão em produção e o custo por pedido sob carga.

## 6. Ameaças

ST-760 a ST-768, listadas em [threat-model.pt-BR.md](threat-model.pt-BR.md) com o risco residual, fora da contagem antes da mitigação.

| ID | Ameaça | Tratamento | Regras | Nível |
|---|---|---|---|---|
| ST-760 | Envenenamento no aprendizado: pedidos que o gate permite carregam formas de ataque (um `$` num campo, um nome novo) até virarem normais | Só pedidos permitidos pelo gate, abaixo de 400, sem regra do WAF; mínimo de pedidos e origens; teto por origem; todo modelo é observado antes de bloquear. Aberto: mínimo de origens por nome e por classe aprendidos | BK-PM4, BK-PM5, BK-PM8 | Alto |
| ST-761 | Evasão com a forma de um pedido legítimo, ou em valor de cabeçalho | Aceita; CRS, regras de plataforma e patches virtuais rodam antes do modelo | BK-PM7 | Médio |
| ST-762 | Texto livre deixa passar letras, aspas e pontuação comum | Por desenho (consertos C, D). Pontuação de sintaxe, tamanho e CRS continuam valendo | BK-PM10 | Médio |
| ST-763 | Uma versão nova da aplicação acrescenta rotas ou campos: em `enforce`, usuários reais são recusados | Modelo novo sempre observa primeiro; retenção humana; recusas registradas com motivo. Aberto: nada detecta a versão nova; volte o estado a `observe` antes de implantar | BK-PM8, BK-PM9 | Médio |
| ST-764 | Os logs de aprendizado e de recusa dizem demais | Valores nunca registrados, só hashes com chave; linha de recusa só nomeia nome aprendido. Residual: nomes de parâmetro e o primeiro segmento do caminho são registrados no aprendizado, e o cliente pode pôr um valor num nome | BK-PM3 | Médio |
| ST-765 | A chave do hash vaza e valores curtos de enumeração são adivinhados pelo hash | Chave só no host do WAF, com pelo menos 32 bytes; enumerações são valores de baixa cardinalidade vistos com frequência | BK-PM3 | Baixo |
| ST-766 | Pedido acima de um limite de inspeção passa sem ser visto | Recusado acima de todo limite, nunca aprendido | BK-PM6 | Médio |
| ST-767 | O arquivo de estado diz `enforce` sem observação, ou outro modelo é instalado em `enforce`, ou a chave em uso não é a do aprendizado do modelo (rotação, arquivo de chave trocado, outro nó): todo pedido seria desconhecido e recusado | `CanBlock` exige a observação da mesma impressão digital, com idade suficiente; o id da chave faz parte do modelo e precisa bater com a chave em uso; senão observa com alarme, e o `positive-evaluate` não promove. Residual: quem consegue trocar o arquivo de chave no host do WAF transforma bloqueio em observação até alguém atender o alarme | BK-PM8, BK-PM13 | Baixo |
| ST-768 | O modelo custa caro por pedido, ou o arquivo de modelo é enorme | Corpo, campos, partes e aninhamento limitados; o modelo só cresce com rotas aprendidas | BK-PM6, BK-PM12 | Baixo |

## 7. Comandos

```bash
possessio-waf serve ... -positive-key /etc/possessio/positive.key \
  -positive-model /etc/possessio/positive-model.json -positive-state /etc/possessio/positive-state.json
possessio-waf positive-learn -waf-log waf.log -access-log access.log -model positive-model.json \
  -positive-key /etc/possessio/positive.key
possessio-waf positive-evaluate -state positive-state.json -model positive-model.json \
  -waf-log waf.log -access-log access.log -positive-key /etc/possessio/positive.key    # saída 10: promove, 11: reinicia o relógio
```

O plano de controle aplica a decisão: promover escreve `"mode":"enforce"` mantendo `model` e `observe_since`; reiniciar escreve `"mode":"observe"`, a impressão digital do modelo em vigor e `observe_since` agora.

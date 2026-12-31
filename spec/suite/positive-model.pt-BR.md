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
| BK-PM4 | Só ensinam pedidos que o gate permitiu (chegaram ao backend), respondidos abaixo de 400 e sem regra do WAF que os recusaria. Pedido que não decodifica ou acima de um limite nunca ensina. A única exceção à condição do WAF é o arquivo exato (BK-PM50), que só ensina o próprio caminho. |
| BK-PM5 | `positive-learn` recusa escrever um modelo aprendido com menos de 10 000 pedidos (piso 1000) ou 50 origens (piso 10), ou com uma origem dando mais de 5 % dos pedidos (teto 20 %). |
| BK-PM6 | Recusa acima de qualquer limite de inspeção. Corpo acima do limite do WAF, corpo comprimido (`Content-Encoding` diferente de `identity`), mais de 2048 valores, 64 segmentos de caminho, 256 partes de multipart ou nome de parâmetro acima de 256 bytes, e corpo que não decodifica (JSON lido com `go/jsonstrict`: chave duplicada, mais de 16 níveis, UTF-8 inválido) são recusados sempre que o modelo recusa, e nunca aprendidos. Nada acima de um limite passa sem ser visto. |
| BK-PM7 | O modelo roda no `ext_proc` do `possessio-waf`, depois do CRS, das regras de plataforma e dos patches virtuais. Só acrescenta recusas: pedido que as regras recusam nunca chega a ele, e em `observe` nunca muda um veredito. A recusa é `403` com a regra local 18050. A única exceção é o arquivo exato que o modelo aprendeu (BK-WAF74). |
| BK-PM8 | Estados: `learn` (sem arquivo de modelo: registra formas, não julga), `observe` (o padrão com modelo: registra o que recusaria, não recusa) e `enforce`. Só recusa quando o arquivo de estado diz `enforce`, registra o início da observação deste mesmo modelo (a impressão digital dele) e esse início tem pelo menos a observação mínima. Qualquer outro estado, inclusive ilegível, observa e dispara alarme. |
| BK-PM9 | Promoção no molde do WAF (BK-WAF30..WAF36): o mesmo modelo observado por 72 horas, 10 000 pedidos permitidos pelo gate vindos de 50 origens, recusa hipotética entre eles de no máximo 0,1 % (teto 1 %), uma origem preenchendo no máximo 5 % disso, sem retenção humana. Não há rebaixamento automático por volume de recusa, que o atacante controla: dispara alarme. Um modelo diferente volta a `observe` com o relógio reiniciado. Ao contrário do WAF, observação longa nunca promove sozinha: depois de 30 dias só dispara alarme. |
| BK-PM10 | Texto livre (consertos C e D). Nome aprendido com espaço e letra é texto livre. Nele, a pontuação comum (`- . , ! ? : ( ) / _ @ & + ' " #`), toda letra Unicode e toda marca combinante são aceitas sem terem sido vistas. A pontuação de sintaxe (`$ { } < > ; \| ` \ [ ] ^ ~ = * %`), controle, UTF-8 inválido, dígito e qualquer outro caractere fora do ASCII (símbolos, emoji) seguem recusados se forem novos. |
| BK-PM11 | Enumerações e identificadores (consertos A e B). Um nome só é enumeração com pelo menos 50 valores, no máximo 8 distintos, cada um visto pelo menos 5 vezes, e nunca quando todo valor é inteiro. Primeiro segmento com forma de identificador (dígitos, UUID, ou 16 letras e dígitos seguidos com um dígito) é um valor chamado `@p0`, e a rota leva `{id}`. |
| BK-PM12 | O arquivo de modelo tem o formato `possessio-positive-model/4` e é lido com `go/jsonstrict`; a impressão digital são os primeiros 64 bits do SHA-256 dele. O `serve` relê o arquivo a cada 10 segundos: modelo inválido na partida é fatal; depois, mantém o modelo em vigor e dispara alarme. |
| BK-PM13 | O modelo grava o id da chave com que os hashes foram feitos: HMAC-SHA-256 de `possessio-positive-key` sob a chave, primeiros 64 bits em hex (`key_id`). `positive-learn` e `positive-evaluate` recebem a mesma `-positive-key` do `serve`. O id faz parte dos bytes do modelo, então um modelo de outra chave tem outra impressão digital e o relógio de observação recomeça. Quando a chave em uso não bate com a do modelo (rotação, arquivo trocado, outro nó), ou o modelo não tem `key_id` (arquivos anteriores a esta regra), nenhum hash aprendido casaria e todo pedido seria desconhecido: o `serve` nunca bloqueia com ele, só observa, e loga `ALARM positive key mismatch` com os dois ids (telemetria `waf.POSITIVE_KEY_MISMATCH`); o `positive-evaluate` fica com alarme (`key_mismatch`) e nunca promove. Rotacionar a chave exige aprender de novo com a nova. |
| BK-PM35 | Em exatamente `/socket.io/`, os parâmetros de conexão do Engine.IO são julgados pela forma que o protocolo lhes dá, e não pelos valores aprendidos: `sid` e `t` têm de 1 a 64 caracteres de `[A-Za-z0-9_-]` (`t` aceita também `.`), `transport` tem de 1 a 16 letras minúsculas. Um valor novo dessa forma passa; qualquer outro é `class`. Os nomes ainda precisam ter sido aprendidos na rota, e uma repetição nunca aprendida segue `repeated_name`. Vale para o polling e para o handshake WebSocket. Em qualquer outro caminho os mesmos nomes são comuns. |
| BK-PM39 | Atrás da Cloudflare, os cabeçalhos que ela acrescenta são do fornecedor, e não do cliente: uma lista fechada (`cdn-loop`, `true-client-ip` e os nomes `cf-*` documentados) não é julgada nem aprendida. A borda declara isso no metadado gRPC `x-possessio-provider: cloudflare`, que nenhum cabeçalho do cliente alcança, em duas montagens: `POSSESSIO_EDGE_CLIENT_IP=cloudflare`, e `proxies` com `POSSESSIO_EDGE_PROVIDER=cloudflare`, a palavra do operador de que a Cloudflare está atrás desses proxies. Nas duas, a borda fecha qualquer conexão cujo par direto não está na lista (BK-BAN14), então um cabeçalho forjado de outro lugar nem chega. Sem a declaração, ou com clientes conectando direto (onde o `apps.sh` recusa a chave), os nomes são comuns e desconhecidos. Um nome `cf-` fora da lista é sempre comum. As regras do CRS leem esses cabeçalhos como antes. |

Um modelo aprendido antes de o WAF decodificar o Engine.IO (BK-WAF70) não tem a rota `POST` de `/socket.io/`: as regras marcavam toda mensagem de polling, e pedido marcado não ensina (BK-PM4). A atualização não acrescenta a rota, e nada a abre sem aprendizado: até o modelo ser aprendido de novo, cada mensagem de polling é `unknown_route`, registrada em `observe` e recusada em `enforce`. Antes de promover um modelo assim, ou se ele já recusa, aprenda de novo com `POSSESSIO_POSITIVE=learn` na versão atualizada, com tráfego de polling de pelo menos 3 fontes. O modelo novo observa as próprias 72 horas.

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
| PMT-30 | Pedido Engine.IO com tokens novos e transporte nunca aprendido; tokens com aspas, `<`, acento, vazios ou longos demais; os mesmos nomes em outro caminho ou nunca aprendidos | Passam; `class`; julgamento comum ou `unknown_name` | BK-PM35 |
| PMT-34 | Cabeçalhos da Cloudflare com e sem a declaração; nome `cf-` fora da lista; a declaração como cabeçalho do cliente ou em dobro; `direct`, `cloudflare`, `proxies` com e sem o fornecedor | Passam só com uma declaração da borda; os outros são `unknown_header`; declarada só onde apenas pares da lista conectam | BK-PM39 |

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
| ST-1361 | Um cliente socket.io é recusado em `enforce` porque o id de sessão ou o anticache tem um caractere, um tamanho ou um valor que a janela de aprendizado não viu; ou a exceção para eles deixa um ataque passar | Forma fixa no único caminho do protocolo, para três nomes, sem caractere de sintaxe; o resto segue como aprendido. Residual: um token bem formado que não é uma sessão de verdade passa pelo modelo e é recusado pelo backend | BK-PM35 | Low |
| ST-1366 | Um modelo aprendido antes de a Cloudflare ir para a frente recusa todo pedido pelos cabeçalhos que ela acrescenta; ou um cliente forja esses cabeçalhos para passar pelo fornecedor | Tomados como do fornecedor só com a declaração da borda, numa borda que só pares da lista alcançam. Residual: com `proxies`, um cliente que chega aos proxies da lista sem passar pela Cloudflare pode mandar esses nomes; o modelo não os julga, e o CRS ainda os lê; a aplicação não deve confiar neles | BK-PM39 | Low |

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

## 8. Aprendizado corroborado, retirada e versão da aplicação

Decisão: [S-0071](adr/S-0071-corroborated-learning.pt-BR.md). Código: `go/waf/positive/corroborate.go`. Modelo: `formal/PossessioFormal/Suite/Corroborate.lean`. Esta seção responde ao item em aberto das ameaças ST-760 e ST-763.

O aprendizado da §3 faz a união de todas as formas: um pedido permitido de uma única fonte acrescenta um nome, uma classe ou um limite maior, para sempre, e nada registra quem ensinou. Aqui cada fonte ensina um modelo próprio e o modelo em vigor é montado a partir deles.

| ID | Requisito |
|---|---|
| BK-PM20 | `positive-learn -item-sources k`: um site, uma rota, um cabeçalho, um tipo de mídia, uma codificação, um nome de parâmetro, um tipo ou uma classe de caractere só entra em vigor quando pelo menos `k` fontes distintas o mostraram. Um limite (maior valor, campos, partes, cabeçalhos por parte, tamanho de lista) é o `k`-ésimo maior entre as fontes. `k = 1` é a união da §3 e é o padrão; `k` não passa do mínimo de fontes do BK-PM5. |
| BK-PM21 | Menos de `k` fontes agindo juntas não põem em vigor nada que nenhuma outra fonte mostrou, nem levam um limite acima do maior valor que outra fonte mostrou. |
| BK-PM22 | Um valor de enumeração só conta quando `k` fontes o mostraram. Um nome só vira de valor livre quando `k` fontes mostraram, cada uma, um valor não corroborado. Menos de `k` fontes não acrescentam valor a uma enumeração nem a transformam em valor livre. |
| BK-PM23 | `positive-learn -retract arquivo` deixa de fora as fontes listadas, uma por linha. O resultado é o modelo aprendido sem elas, e as regras de volume do BK-PM5 valem para o que sobra: uma retirada que deixa pouco recusa o modelo. |
| BK-PM24 | A retirada nunca alarga o modelo: tudo o que está em vigor depois dela já estava antes, e nenhum limite fica maior. |
| BK-PM25 | O arquivo do modelo registra a procedência: `corroboration` (k), `app_version`, `retracted` (quantas fontes ficaram de fora) e `retraction_id` (primeiros 64 bits do SHA-256 da lista ordenada). Não registra fonte alguma. O texto do formato não muda: um modelo sem `provenance` é um modelo da §3. Uma retirada muda a impressão digital, então o modelo volta a observar antes de recusar (BK-PM8). |
| BK-PM26 | `-app-version` é o SHA-256 do manifesto de versão da aplicação (o que o sensor verifica). O `positive-learn` o grava no modelo; o `positive-evaluate`, recebendo a versão instalada, manda de volta para `observe`, a cada avaliação, o modelo que cita outra versão ou nenhuma (`app_changed`, saída 11), com alarme quando ele estava recusando. Só volta a recusar com um modelo aprendido na versão instalada. |
| BK-PM27 | `positive-learn -source device` usa como fonte a impressão SHA-256 do certificado de cliente que a borda verificou (`peer_cert` no log de acesso) no lugar do endereço de origem; um pedido sem certificado não ensina. O modelo registra com qual tipo de fonte foi aprendido. Com isso, `k` fontes custam `k` aparelhos registrados. |
| BK-PM28 | `possessio-waf positive-app-version -root dir [-skip a,b]` imprime a versão da aplicação pelos arquivos: o SHA-256 da lista ordenada de caminho e hash do conteúdo de cada arquivo regular sob a raiz (um link simbólico é registrado, não seguido). Modos, donos e datas não contam; as pastas de `-skip` (envios, caches, logs) ficam de fora. Qualquer outro jeito de nomear uma versão serve, desde que sejam 64 dígitos hexadecimais. |

| ID | Cenário | Esperado | Regras |
|---|---|---|---|
| CT-01 | As mesmas formas com `k = 1` e com o aprendizado simples | O mesmo modelo | BK-PM20 |
| CT-02 | Um nome que duas fontes mostraram, uma classe que uma fonte mostrou, limites de 10 a 14 e um de 900, com `k = 3` | Nenhum dos dois entra em vigor; o limite é o terceiro maior | BK-PM20 |
| CT-03 | 300 rodadas com semente: fontes honestas e `k − 1` fontes que ensinam outras rotas, nomes, classes e limites de até 5000 | O modelo fica dentro da união das fontes honestas | BK-PM21 |
| CT-04 | Três fontes corroboram um campo mais largo; uma é retirada; depois as três | O campo mais largo sai; o modelo é igual ao aprendido sem a fonte e está dentro do anterior; sobrando poucas fontes, recusa | BK-PM23, BK-PM24 |
| CT-05 | Uma fonte manda 30 valores novos para uma enumeração de três | Continua enumeração de três | BK-PM22 |
| CT-06 | Arquivo de modelo com procedência; procedência malformada | Ida e volta; recusado | BK-PM25 |
| PMT-20 | Janela pronta, com a versão que o modelo cita, com outra, e com um modelo que não cita versão | Promove; `app_changed` com reinício, alarme só a partir de `enforce`; `app_changed` | BK-PM26 |
| PMT-21 | A fonte de um pedido com e sem certificado de cliente, nos dois tipos | O endereço; a impressão; nenhuma | BK-PM27 |
| CT-07 | Uma árvore; a mesma com outros modos, datas e um arquivo numa pasta ignorada; um byte trocado, um arquivo acrescentado, removido, renomeado, dois arquivos trocados entre si | A mesma versão; uma diferente para cada mudança | BK-PM28 |

**Medição** (`go run ./waf/positive/labpoison -lab <captura>`, na captura da quarta medição da §5). A captura não tem fontes, então cada um dos 3640 pedidos de aprendizado recebe, por sorteio com semente, uma de 60 fontes sintéticas, e cada fonte atacante ensina os 54 ataques uma vez, como se o gate e as regras os tivessem deixado passar. Recusas por conteúdo, de 54 ataques:

| Fontes por item `k` | Sem atacante | 1 fonte atacante | 2 | 3 | 5 | Depois de retirá-las |
|---|---|---|---|---|---|---|
| 1 (união) | 43 | 8 | 8 | 8 | 8 | 43 |
| 2 | 43 | 43 | 8 | 8 | 8 | 43 |
| 3 | 43 | 43 | 43 | 8 | 8 | 43 |
| 5 | 43 | 43 | 43 | 43 | 8 | 43 |

Recusas indevidas nos 3640 pedidos de validação: 0 para `k` até 3 com cinco sementes e com 20, 60 e 200 fontes; com `k = 5`, 1 ou 2 em três das sete execuções. Limites: as fontes são atribuídas, não observadas; o atacante recebe o pior caso (todo ataque é aprendido); os ataques e o tráfego são os da §5, com os limites ditos lá. A medição mostra a aritmética da regra sobre formas reais de pedido, não quantas fontes um atacante consegue.

**Medição da regra de versão.** Nos 457 arquivos (2,5 MB) da aplicação de uma imagem do laboratório, fixada por digest, a versão leva cerca de 0,6 s para ser calculada, contando a partida do processo. Em 200 mudanças de um único arquivo, com semente (67 com um bit trocado, 67 com um arquivo acrescentado, 66 com um arquivo removido), a versão mudou 200 vezes e o `positive-evaluate` respondeu `app_changed` com alarme 200 vezes, a partir de `enforce`; desfazer cada mudança devolveu a primeira versão 200 vezes, e um arquivo gravado na pasta de envios ignorada não a mudou. O resultado decorre do hash; o que a execução mostra é que os comandos concordam de ponta a ponta numa árvore real. Ela não diz nada sobre mudanças fora dos arquivos: configuração em banco de dados, outra versão do interpretador.

| ID | Ameaça | Tratamento | Regras | Nível |
|---|---|---|---|---|
| ST-1100 | A aplicação é atualizada e o modelo aprendido na versão anterior continua recusando, ou continua aceitando o que a versão nova não deveria receber | O modelo cita a versão em que foi aprendido; com outra versão instalada ele só observa, com alarme. Residual: o operador precisa passar `-app-version`; sem isso a regra fica desligada | BK-PM26 | Medium |
| ST-1101 | O atacante controla `k` fontes e ensina o que quiser | Com `-source device` a fonte é um certificado de cliente que a borda verificou, então `k` fontes custam `k` aparelhos registrados, e o aparelho flagrado ensinando ataques é retirado e pode ser revogado. Residual: a fonte padrão é o endereço de origem, barato de multiplicar, e rotas sem certificado de cliente não podem usar o aparelho; o mínimo do BK-PM5 e a observação do BK-PM9 continuam valendo | BK-PM20, BK-PM21, BK-PM27 | High |
| ST-1102 | Uma lista de retirada que cita fontes honestas estreita o modelo até usuários reais serem recusados | O modelo depois de uma retirada tem outra impressão digital e observa a janela inteira antes de recusar; as regras de volume recusam um modelo com pouco material; o arquivo registra quantas fontes ficaram de fora e o resumo da lista | BK-PM23, BK-PM25 | Low |

## 9. Instalação: chave, interruptor, aprendizado e promoção

Código: `deploy/container/service-setup.sh` (`ensure positive`), `deploy/hardening/compose/start.sh` e `compose.positive.yaml`, `deploy/container/positive-promote.sh` e o timer `possessio-positive-promote` do `deploy/container/install.sh`. Operação: [docs/pt-BR/self-install.md](../../docs/pt-BR/self-install.md).

| ID | Requisito |
|---|---|
| BK-PM29 | A chave da instalação do BK-PM3 é criada uma vez por `service-setup.sh ensure positive`: 32 bytes do gerador do sistema escritos como 64 caracteres hex, modo 0400, dono o usuário do WAF. Chave que existe nunca é trocada (arquivo vazio conta como ausente; um com menos de 32 bytes é recusado, e a pilha sobe sem o modelo). Fica na pasta dos segredos quando ela sobrevive ao reinício; com os segredos em `/run`, fica em `/etc/possessio/secrets`, a pasta persistente de segredos do instalador. A chave que o operador entregou na pasta dos segredos prevalece. Trocá-la exige aprender de novo (BK-PM13). |
| BK-PM30 | `POSSESSIO_POSITIVE` no `host.env` é `off` (o padrão), `learn` ou `observe`; qualquer outro valor, `enforce` inclusive, recusa subir a pilha. Com `learn` ou `observe`, e só depois de o BK-PM29 dar certo, o `start.sh` soma o `compose.positive.yaml`: o entrypoint de produção do WAF mais `-positive-key`, `-positive-model`, `-positive-state` e `-positive-shapes` (BK-PM34), a chave como segredo de arquivo sob `/etc/possessio` e `${POSSESSIO_DATA_DIR}/positive` (root, grupo do WAF, 0750) só leitura. Com `off` não existe opção, arquivo nem pasta. Sem como preparar a chave, a pilha sobe sem o modelo e avisa. |
| BK-PM31 | `positive-promote.sh run`, de hora em hora pelo timer `possessio-positive-promote` (só depois de a pasta do modelo existir), lê o journal desde o começo da janela e roda o `positive-learn` (só com `learn`, corroborado com `-item-sources 3`, desde o começo do aprendizado; o arquivo de modelo só é trocado quando a impressão digital muda, e o anterior fica em `model.json.prev`) e depois o `positive-evaluate` sobre o modelo em vigor, com a política padrão. Aplica a decisão: restart escreve `observe`, a impressão digital e agora; promote escreve `enforce` mantendo `model` e `observe_since`, e só com `observe` (`learn` nunca promove, porque o modelo dele muda a cada rodada); stay não muda nada. Os dois comandos rodam na imagem do WAF em execução, sem rede, raiz só leitura, sem capability, como o usuário do WAF, com a chave só leitura. Cada passo vai para `/var/lib/possessio-positive-eval/history.log`, só com contagens. Qualquer falha sai com 1 e não muda nada. |
| BK-PM32 | `positive-promote.sh now --reason TEXTO [--yes\|--force]` promove à mão, só a partir de `observe` e com modelo: roda a mesma avaliação, mostra as contagens e a decisão, e pergunta, salvo com `--yes` ou `--force`. Promove quando a decisão é pronto; `--force` promove também acima do teto de recusas indevidas ou durante a trava de um rebaixamento. Nunca promove abaixo dos pisos da política: 72 horas do mesmo modelo, 10 000 pedidos permitidos de 50 origens, a chave com que o modelo foi aprendido, o modelo que o estado cita. A linha do histórico diz `promotion by hand by=<usuário> reason="<texto>"`, com o usuário do `sudo` e o motivo sem caractere de controle, até 200 caracteres. `demote --reason TEXTO` volta a `observe`, reinicia o relógio e segura a promoção automática por 7 dias, com o mesmo tipo de linha. |
| BK-PM33 | `positive-promote.sh undo` devolve o arquivo de estado de antes do último `now` ou `demote`, byte a byte, então o relógio e a trava continuam de onde estavam. Recusa (saída 1) quando o estado mudou depois desse comando, à mão ou pelo timer, porque desfaria isso também; um segundo `undo` não faz nada. Nenhum estado escrito aqui faz o WAF recusar sem as 72 horas do BK-PM8. |
| BK-PM34 | O WAF registra formas enquanto o modelo aprende, também depois do primeiro arquivo de modelo: o `compose.positive.yaml` passa `-positive-shapes=${POSSESSIO_POSITIVE_SHAPES:-false}` e o `start.sh` exporta `true` com `learn` e `false` com `observe`, diga o ambiente o que disser. Com `learn` o modelo em vigor é julgado (só would-refuse, BK-PM8) e as formas continuam alimentando o `positive-learn`, então uma rodada depois do primeiro modelo pode aprender outro; com `observe` nenhuma linha de forma é registrada, então o modelo para de mudar e o journal não cresce. O Compose sem o `start.sh` fica com `false`. |

| ID | Cenário | Esperado | Regras |
|---|---|---|---|
| PMT-22 | O WAF no `compose.production.yaml` e no `compose.positive.yaml`; todos os outros compose | Nenhum `-positive-*` na produção; o overlay é o entrypoint de produção mais as quatro opções, as mesmas opções de segurança, a chave sob `/etc/possessio`, a pasta só leitura; nenhum outro arquivo cita o modelo | BK-PM30 |
| PMT-23 | Ponta a ponta: o WAF aprendendo sem modelo, as linhas de forma no aprendiz corroborado, modelo e chave como arquivos, e cada estado que o `positive-promote.sh` escreve antes de uma promoção carregado pelo `serve` | Nenhuma recusa a mais: todo pedido recebe o veredito do WAF sem o modelo, e os desconhecidos são registrados como would-refuse | BK-PM8, BK-PM29..PM31 |
| PMT-24 | `ensure positive` duas vezes; segredos em `/run`; chave entregue pelo operador; chave curta; `start.sh` com `off`, `learn`, `observe`, `enforce` e chave curta | A mesma chave depois do reinício, 0400, 64 hex; a chave em `/etc/possessio/secrets`; mantida; recusada e mantida; o overlay só com `learn` e `observe` e chave válida, `enforce` recusado | BK-PM29, BK-PM30 |
| PMT-25 | `positive-promote.sh` com o `possessio-waf` de verdade: off, aprendizado abaixo e acima do volume, `learn` pronto, `observe` pronto, 40 origens, modelo novo, recusas indevidas com `now --yes` e `now --force`, `undo` antes e depois de uma mudança, `demote` e o `undo` dele, outra chave | Nada; sem modelo, depois modelo e relógio; sem promoção; promoção; sem promoção nem com `--force`; relógio reiniciado; recusa, depois promoção com a linha; estado de volta byte a byte, depois recusa; trava, depois volta; `key_mismatch` com alarme e sem promoção | BK-PM31..PM33 |
| PMT-26 | `-positive-shapes` como o Compose o interpola com `learn`, `observe` e sem o `start.sh`; `start.sh` com `learn` e `observe`, também com o valor oposto no ambiente; ponta a ponta: o primeiro modelo em vigor, com e sem a opção, e uma segunda rodada de aprendizado com tráfego novo | `true`, `false`, `false`, lidos pelo `serve`; `true` com `learn` e `false` com `observe` sempre; sem a opção nenhuma linha de forma, com ela todo pedido mantém a sua, e o segundo modelo tem outra impressão digital e conhece a rota nova | BK-PM30, BK-PM31, BK-PM34 |

| ID | Ameaça | Tratamento | Regras | Nível |
|---|---|---|---|---|
| ST-1350 | A chave se perde num reinício ou é gerada de novo: nenhum hash aprendido casa, então o modelo nunca pode bloquear e precisa ser aprendido de novo | Criada uma vez numa pasta que sobrevive ao reinício, nunca trocada; um modelo de outra chave só observa e dispara o alarme do BK-PM13 | BK-PM13, BK-PM29 | Low |
| ST-1351 | Uma pessoa promove à mão um modelo que não está pronto, ou ninguém sabe quem fez e por quê: usuários reais são recusados | A promoção à mão mantém todos os pisos da política; quem e por quê vão para o histórico; `undo` devolve o estado exato; o WAF ainda exige 72 horas do mesmo modelo | BK-PM8, BK-PM32, BK-PM33 | Medium |
| ST-1352 | Ligar o modelo quebra o WAF (arquivo da chave ausente, montagem errada, opção que o WAF recusa) e a borda perde o WAF | O overlay só entra depois de a chave existir; sem ela a pilha sobe sem o modelo; o overlay é conferido contra o entrypoint de produção e pelo `check-runtime.sh`. Residual: o segredo de arquivo com destino absoluto não é exercitado num Docker ou Podman de verdade por estes testes | BK-PM30 | Medium |

## 10. Tipos de arquivo dos diretórios estáticos

A chave da rota tem o método, o número de segmentos e o primeiro segmento, então todo arquivo sob `/assets/` era uma rota só. Um tipo de arquivo que ninguém publicou ali (um backup, um modelo 3D, um arquivo de estado) era tão conhecido quanto as imagens, e era servido.

| ID | Requisito |
|---|---|
| BK-PM36 | A forma de um `GET` ou `HEAD` com pelo menos dois segmentos leva dois hashes com chave: o do diretório (os segmentos decodificados antes do último, com identificador como `{id}`) e o da extensão (o que vem depois do último ponto do nome decodificado, em minúsculas; nenhuma sem ponto ou com `@`; um caminho que termina em `/` é o próprio diretório), e se a extensão é de arquivo estático, por uma lista fechada. Nenhum nome de arquivo ou diretório vai ao log. O modelo aprende os tipos que cada diretório serviu, os tipos da rota e os diretórios que também respondem a nomes que não são arquivos; cada um precisa de `k` fontes (BK-PM20). |
| BK-PM37 | É recusado como `unknown_file`: um tipo que o diretório nunca serviu, quando o diretório só serviu arquivos estáticos; e, num diretório nunca visto, um tipo que a rota nunca serviu, quando todo diretório aprendido na rota é estático. Nome sem extensão, listagem e segunda extensão (`a.jpg.stl` é `stl`) seguem a mesma regra. Arquivo novo de tipo conhecido passa. Um diretório que também responde a nomes que não são arquivos é recurso da aplicação e não é julgado aqui. |
| BK-PM38 | Os arquivos são aprendidos só das linhas que têm os campos do BK-PM36, e só são julgados quando essas linhas, sozinhas, cumprem os pisos do BK-PM5 (10.000 pedidos, 50 fontes, nenhuma fonte acima da sua parte). Linhas de uma versão anterior a esta regra, e linhas em que os campos faltam ou não combinam com a rota, ensinam todo o resto e não contam. Até lá, e num modelo aprendido antes desta regra, os arquivos não são julgados, o resto segue em vigor, e o `serve` registra `ALARM positive model <id> does not judge files yet` com quantos pedidos e fontes já há e quantos são precisos (telemetria `waf.POSITIVE_NO_FILE_TYPES`). O modelo que passa a julgá-los é outro modelo, então as 72 horas dele recomeçam (BK-PM8). O formato não muda, e uma versão anterior lê o arquivo novo e ignora o que não conhece: voltar a versão do produto não exige modelo novo. |

Um diretório que perde o apoio numa retirada é julgado como nunca visto: os tipos que a rota ainda serve passam nele. É a única exceção ao BK-PM24, e não admite tipo que tenha saído da rota. São registrados até 1024 diretórios por rota; os que passam disso são julgados como nunca vistos.

Deve disparar: `/assets/images/part.stl` onde só `jpg` e `png` foram servidos. Não deve disparar: `/assets/images/novo.jpg`. Recusas falsas esperadas: uma versão que publica um tipo novo num diretório conhecido; a observação do BK-PM9 mostra isso como `unknown_file` antes de qualquer recusa, e uma versão nova já pede um modelo novo (BK-PM26). Para desligar sem deploy, volte o estado para `observe`.

| ID | Cenário | Esperado | Regras |
|---|---|---|---|
| PMT-31 | Num diretório estático: arquivo novo de tipo conhecido, em maiúsculas, em percent-encoding; tipo nunca servido, também em maiúsculas, codificado uma e duas vezes, como segunda extensão, sem extensão, a listagem; diretório nunca visto, um por usuário, um da API | Os tipos conhecidos passam; os outros são `unknown_file`; a API não é julgada | BK-PM36, BK-PM37 |
| PMT-32 | Modelo e log de aprendizado de antes, sozinhos e misturados; modelo antigo em `enforce` no `serve`; ida e volta e campos malformados | Arquivos não julgados, o resto julgado, alarme; recusado quando malformado | BK-PM38 |
| PMT-35 | Log de aprendizado com linhas de antes e de depois da atualização: só antigas, só novas, misturadas abaixo de cada piso e no piso, nas duas ordens; linha marcada sem os campos, com hash de outra forma, com campos que a rota não tem, e com campo desconhecido | Arquivos julgados só quando as linhas novas, sozinhas, cumprem os pisos; o que as antigas ensinaram fica; o texto do que falta some exatamente quando um arquivo é recusado | BK-PM38 |
| PMT-33 | Um tipo e um nome que não é arquivo ensinados por uma fonte, com `k = 2`; por duas | Recusados; em vigor | BK-PM36 |

| ID | Ameaça | Tratamento | Regras | Nível |
|---|---|---|---|---|
| ST-1362 | Um arquivo que não devia estar ali (backup, dump, arquivo de estado, fonte) fica num diretório estático e é servido, porque a rota dele é conhecida | Os tipos de cada diretório estático são aprendidos e qualquer outro é recusado. Residual: um arquivo de tipo que o diretório serve, como um `.jpg` nunca visto, ainda passa; também passa um arquivo aprendido como normal; uma segunda extensão forçada (`x.php.jpg`) conta como `jpg` | BK-PM36, BK-PM37 | Medium |
| ST-1363 | Depois de uma atualização, um modelo sem tipos de arquivo recusa todo arquivo estático, ou protege menos do que a versão diz sem avisar | Não julgado e dito: alarme a cada carga, com o que falta, até os arquivos serem julgados. Linhas de antes da atualização não seguram isso | BK-PM38 | Medium |

## 11. Arquivos conhecidos pelo caminho exato

Um arquivo legítimo pode ter um nome que se lê como uma chamada PHP por nome de variável: um `$`, caracteres combinantes e algo entre parênteses. A regra 933180 do CRS (nível de paranoia 1, ligada por padrão) toma qualquer byte acima de 0x7f como parte de um nome de variável, e por isso casa com o caminho decodificado. A normalização Unicode não ajuda: um nome assim não tem forma composta, e os bytes depois do `$` seguem acima de 0x7f em NFC, NFD, NFKC e NFKD. O modelo também não conhecia o nome, porque pedido marcado não ensina (BK-PM4).

| ID | Requisito |
|---|---|
| BK-PM50 | Um arquivo pode ser aprendido pelo caminho exato. Precisa ser um `GET` ou `HEAD` com diretório, sem query, fragmento ou corpo, de tipo passivo (imagem de pontos, fonte, áudio, vídeo; não SVG, marcação, script, documento ou pacote), em UTF-8 válido, com um `$` no nome, e com todo `$` do caminho seguido de um nome sem letra, dígito ou `_` ASCII. Nenhum segmento pode ser vazio, `.` ou `..`, nem ter separador, `%`, `;` ou byte de controle depois de decodificado. A forma leva um hash com chave do caminho inteiro como a aplicação o recebe, então outra codificação do mesmo nome é outro arquivo. Ele ensina esse hash e mais nada (nem classe de caractere, nem tamanho, nem cabeçalho), não conta para os pisos do BK-PM5 e só vigora quando pelo menos 3 origens o mostraram, diga o que disser `-item-sources`. Só nesta conta, a fonte que é um endereço IPv6 vale pelo /64 dele, o IPv4 mapeado em IPv6 vale como o IPv4, e a fonte que não é um endereço não conta; com `-source device`, cada aparelho é uma origem. Só pode ensinar marcado se a 933180 for a única regra que casou, e só no caminho: quando ela casa também num cookie, por exemplo, o WAF não registra a forma. O modelo então não julga classe, tamanho e enumeração desse nome nesse caminho; site, rota, cabeçalhos, tipo de mídia e tipo de arquivo são julgados como antes. No máximo 256 por rota e fonte. |
| BK-WAF74 | Depois que o modelo tem um arquivo do BK-PM50, a regra 933180 não lê o caminho desse arquivo quando o modelo deixa passar o pedido inteiro, com o modelo observando ou recusando: o WAF e o modelo aceitam o mesmo pedido, e nenhum dos dois o conta como recusa falsa. Os outros alvos da regra (cookies, parâmetros, corpo) e todas as outras regras ficam. As regras da exceção são um segundo motor do CRS, compilado só quando o modelo tem um arquivo assim; se ele não compilar, a regra fica em todo caminho, com alarme. A versão do conjunto de regras é `possessio-8`, então um `monitor` em andamento recomeça a contagem (BK-WAF36). |
| BK-WAF75 | `possessio-waf evaluate -positive-model` deixa fora das recusas falsas (BK-WAF31) o pedido que só a regra 933180 marcou e cuja forma registrada é um arquivo que o modelo em uso conhece pelo caminho exato. A forma é a prova de que é o mesmo caminho. Sem essa forma, com qualquer outra regra, ou com o modelo desligado, ausente ou ilegível, o pedido conta. O `waf-promote.sh` passa o modelo quando `POSSESSIO_POSITIVE` não é `off`. As 72 horas e os outros pisos ficam. |

Um modelo aprendido antes desta regra continua válido, com a mesma impressão digital e o tempo já observado, e continua recusando o arquivo. Para conhecer o arquivo é preciso um modelo novo, que observa as próprias 72 horas. Com o WAF em `enforce` o arquivo é recusado e não pode ser aprendido: ele é aprendido com o WAF em `monitor`. O que o WAF registrou antes para ele sai da conta do WAF quando o modelo passa a conhecê-lo (BK-WAF75).

Deve disparar: `/assets/img/a$x(id).jpg` e qualquer nome que não foi aprendido. Não deve disparar: o caminho aprendido, byte a byte. Recusas falsas esperadas: um arquivo novo com nome assim, até ser aprendido. Para desligar sem deploy, use `POSSESSIO_POSITIVE=off` ou volte a um modelo sem o arquivo.

| ID | Cenário | Esperado | Regras |
|---|---|---|---|
| PMT-40 | Formas que são e que não são arquivo exato; duas e três fontes, e uma que insiste; dois e três endereços do mesmo /64, três /64, IPv4 mapeado, fonte que não é endereço; outro nome com os mesmos caracteres, outro diretório, outro site, cabeçalho desconhecido; ida e volta do modelo e da linha de log; hash malformado; outras regras casando junto | Conhecido só a partir de três origens, só aquele caminho, nenhuma classe aberta; a linha malformada não ensina nada; outra regra, ou uma chamada num cookie, impede o aprendizado | BK-PM50 |
| PMT-41 | O arquivo aprendido sem modelo, com o modelo observando e recusando; `HEAD` aprendido e não aprendido; ponto final; com query, corpo, `POST`, outro nome, diretório ou tipo, codificado duas vezes, outro site, uma chamada ou SQL num cookie | Passa com o modelo observando ou recusando; os outros casos são recusados; nas janelas dos dois, o arquivo conta zero e um parecido conta um; as recusas de antes do modelo saem da conta do WAF só para o arquivo aprendido | BK-WAF74, BK-WAF75 |

| ID | Ameaça | Tratamento | Regras | Nível |
|---|---|---|---|---|
| ST-1423 | Um atacante usa a exceção para nomes de arquivo incomuns para passar um ataque pela regra 933180, ou envenena o aprendizado com um nome escolhido por ele | Só um caminho exato, mostrado por 3 origens (um /64 de IPv6 é uma) e respondido abaixo de 400, de tipo passivo, sem nome de variável ASCII depois de `$`; todas as outras regras e alvos ficam. Residual: quem controla 3 origens durante o aprendizado, numa aplicação que responde abaixo de 400 a qualquer caminho, fixa um caminho dessa forma; ele só nomeia uma variável sem nenhum caractere ASCII e não abre passagem para outro pedido. O tipo da resposta não é conferido: o log da borda não o traz | BK-PM50, BK-WAF74, BK-WAF75 | Low |
